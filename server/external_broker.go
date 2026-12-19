package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server/internal/external"
	"github.com/Autumn-27/artex/server/perm"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) registerExternalRoutes(mux *apiMux) {
	// A client must probe this before creating an external task. Older servers
	// ignore control_mode on POST /api/tasks and may start the internal planner.
	s.handle(mux, "GET /api/external/capabilities", perm.Authenticated, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"control_mode": "external", "broker_protocol": 1})
	})
	var pg *sql.DB
	if s.m != nil && s.m.pg != nil {
		pg = s.m.pg.DB
	}
	broker := external.New(s.ctx, pg, s.externalEchoGate)
	broker.LoadWorker = s.externalWorker
	broker.Register(func(pattern string, operator bool, h func(http.ResponseWriter, *http.Request, string)) {
		p := perm.Controller
		if operator {
			p = perm.Authenticated
		}
		s.handle(mux, pattern, p, func(w http.ResponseWriter, r *http.Request) {
			actor := ""
			if operator {
				pr, ok := requestPrincipal(r)
				if !ok || pr.Method != AuthPassword || pr.SessionID == "" || pr.UserID <= 0 {
					writeErr(w, 403, "operator session required")
					return
				}
				actor = strconv.FormatInt(pr.UserID, 10)
			}
			h(w, r, actor)
		})
	})
}

// Never use AugmentTools here. It can inject host tools and pass through
// code defaults when the bindings database cannot be read.
func (s *Server) externalWorker(ctx context.Context, taskID int64, target string) *external.Worker {
	ex := agent.CurrentSandboxExecutor()
	if ctx.Err() != nil || s.m == nil || s.m.pg == nil || s.sandboxMode != sandbox.ModeRequired ||
		ex == nil || ex.Mode != sandbox.ModeRequired || ex.Runner != s.sandboxClient || s.checkSandboxReady(ctx) != nil {
		return nil
	}
	id := strconv.FormatInt(taskID, 10)
	t, ok := s.m.Task(id)
	if !ok || t.ID != id || t.ControlMode != db.ControlModeExternal || t.Guard == nil || t.interceptor == nil || !t.targetGate.Load() || t.turbo.Load() {
		return nil
	}
	state := t.lifecycleSnapshot()
	if state.Paused || state.Queued || db.IsTerminal(state.Status) {
		return nil
	}
	info, err := taskSandboxRunInfoChecked(s.m.pg, s.m.dir, id)
	if err != nil || !slices.Contains(info.ScopeDomains, target) && !slices.Contains(info.ScopeCIDRs, target) {
		return nil
	}
	// The task can contain several approved roots, but this worker's intent
	// authorizes exactly one. Refresh the grant at every runner request so a
	// revocation cannot fall back to the earlier snapshot.
	info.RefreshScope = func(callCtx context.Context) ([]string, []string, error) {
		if err := callCtx.Err(); err != nil {
			return nil, nil, err
		}
		fresh, err := taskSandboxRunInfoChecked(s.m.pg, s.m.dir, id)
		return fresh.ScopeDomains, fresh.ScopeCIDRs, err
	}
	info.ResolveDeny = func(callCtx context.Context) ([]sandbox.DenyRule, error) {
		if err := callCtx.Err(); err != nil {
			return nil, err
		}
		fresh, err := taskSandboxRunInfoChecked(s.m.pg, s.m.dir, id)
		return fresh.DenyRules, err
	}
	mcpInfo, mcpEligible := externalMCPIntentInfo(info, target)
	block, _, err := s.m.pg.Assets().TaskInterceptRulesSplit(taskID)
	if err != nil {
		return nil
	}
	global, err := s.m.pg.ListAssetInterceptRules()
	if err != nil {
		return nil
	}
	if _, _, hit := db.MatchAssetInterceptRules(append(global, block...), []string{target}, []string{target}, nil); hit {
		return nil
	}
	worker := &external.Worker{
		Sandbox: info, Scope: t.targetScope(0), Guard: t.Guard,
		Stateful: s.engine.statefulGuardForTask(), Binding: s.m.pg.GetTool,
		NativeTools: func(callCtx context.Context, intentID int64) ([]actool.CoreTool, func(), error) {
			return s.externalNativeTools(callCtx, taskID, intentID, target)
		},
	}
	if mcpEligible {
		worker.Sandbox = mcpInfo
		if len(mcpInfo.ScopeDomains) == 1 && len(mcpInfo.ScopeCIDRs) == 0 &&
			s.externalSandboxExactDomain(ctx, taskID, target) {
			worker.SandboxTool = func(callCtx context.Context) actool.CoreTool {
				return s.externalSandboxExecTool(callCtx, taskID, target)
			}
		}
		worker.MCPTools = func(callCtx context.Context) ([]actool.CoreTool, func(), error) {
			return s.externalMCPTools(callCtx, mcpInfo, t.targetScope(0))
		}
		worker.HTTPTool = func(callCtx context.Context) (actool.CoreTool, error) {
			if err := callCtx.Err(); err != nil {
				return nil, err
			}
			if s.m.Traffic() == nil || !s.m.TrafficEnabled() {
				return nil, errors.New("external HTTP recorder unavailable")
			}
			row, err := s.m.pg.GetTool(external.HTTPGet)
			if err != nil || !external.HTTPGetBound(row) {
				return nil, errors.New("external HTTP worker binding unavailable")
			}
			return s.externalHTTPGetTool(taskID, target), nil
		}
	}
	return worker
}

func externalMCPIntentInfo(info agent.SandboxRunInfo, target string) (agent.SandboxRunInfo, bool) {
	// The runner has one mutable proxy and persistent MCP processes per task.
	// Until those resources are isolated by intent, switching the proxy among
	// several approved roots would let one intent use another intent's grant.
	root := func(domains, cidrs []string) bool {
		return len(domains)+len(cidrs) == 1 && (slices.Contains(domains, target) || slices.Contains(cidrs, target))
	}
	if !root(info.ScopeDomains, info.ScopeCIDRs) || info.RefreshScope == nil && info.ResolveScope == nil {
		return agent.SandboxRunInfo{}, false
	}
	refresh, resolve := info.RefreshScope, info.ResolveScope
	info.RefreshScope = func(ctx context.Context) ([]string, []string, error) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		currentDomains, currentCIDRs := info.ScopeDomains, info.ScopeCIDRs
		if refresh != nil {
			var err error
			currentDomains, currentCIDRs, err = refresh(ctx)
			if err != nil {
				return nil, nil, err
			}
		} else if resolve != nil {
			currentDomains, currentCIDRs = resolve()
		}
		if !root(currentDomains, currentCIDRs) {
			return nil, nil, errors.New("external MCP requires a single unchanged task scope root")
		}
		return currentDomains, currentCIDRs, nil
	}
	info.ResolveScope = nil
	return info, true
}

// Only explicitly worker-visible stdio servers run in the task sandbox.
// A visible skill's MCP remains locked until the external contract gains a
// durable skill-unlock operation. HTTP MCPs execute on the panel host and are
// intentionally not eligible for this bridge.
func (s *Server) externalMCPTools(ctx context.Context, info agent.SandboxRunInfo, scope intercept.TargetScope) ([]actool.CoreTool, func(), error) {
	// A server binding alone cannot authorize an entire third-party catalog.
	// This operator-owned allowlist names the reviewed tool entry points.
	allow := externalMCPAllow(os.Getenv("ARTEX_EXTERNAL_MCP_TOOLS"))
	if len(allow) == 0 {
		return nil, func() {}, nil
	}
	pg := s.m.pg
	a, err := pg.GetAgentByKey("worker")
	if err != nil || a == nil {
		return nil, nil, err
	}
	ids, err := pg.AgentVisible(a.ID, "mcp")
	if err != nil {
		return nil, nil, err
	}
	want := make(map[int64]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	gated := map[string]bool{}
	if names, err := pg.AgentSkillNames(a.ID); err != nil {
		return nil, nil, err
	} else if len(names) > 0 {
		reg, err := loadSkillsConfined(s.skillDir)
		if err != nil {
			return nil, nil, err
		}
		if reg == nil {
			return nil, nil, nil
		}
		for _, sk := range reg.List() {
			if sk.Dir == "" || !slices.Contains(names, filepath.Base(sk.Dir)) {
				continue
			}
			for _, name := range sk.MCPs {
				gated[name] = true
			}
		}
	}
	rows, err := pg.ListMCP()
	if err != nil {
		return nil, nil, err
	}
	ctx = agent.WithSandboxRunInfo(ctx, info)
	ctx = intercept.WithTargetScope(ctx, scope)
	var tools []actool.CoreTool
	for _, m := range rows {
		if !want[m.ID] || !m.Enabled || m.Transport != "stdio" || strings.Contains(m.Name, "__") ||
			gated[m.Name] || !externalMCPAllowsServer(m.Name, allow) {
			continue
		}
		cl, err := connectTaskMCP(ctx, m)
		if err != nil {
			return nil, nil, err
		}
		found, err := cl.Tools(ctx)
		if err != nil {
			return nil, nil, err
		}
		tools = append(tools, filterExternalMCPTools(found, allow)...)
	}
	return tools, func() {}, nil
}

func externalMCPAllow(value string) map[string]bool {
	allow := map[string]bool{}
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		if strings.HasPrefix(name, "mcp__") {
			allow[name] = true
		}
	}
	return allow
}

func externalMCPAllowsServer(serverName string, allow map[string]bool) bool {
	prefix := "mcp__" + serverName + "__"
	for toolName := range allow {
		if strings.HasPrefix(toolName, prefix) {
			return true
		}
	}
	return false
}

func filterExternalMCPTools(found []actool.CoreTool, allow map[string]bool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(found))
	for _, tool := range found {
		if tool != nil && allow[tool.Name()] {
			out = append(out, tool)
		}
	}
	return out
}

func (s *Server) externalEchoGate(ctx context.Context, taskID int64, target, name string, input []byte) (func([]byte), bool) {
	// Unknown tool names are scanned for declared targets by the guard.
	// Reject target-bearing fixture text before the guard could initiate DNS.
	if name != "echo" || len(intercept.ExtractTargets(name, input)) != 0 {
		return nil, false
	}
	w := s.externalWorker(ctx, taskID, target)
	if w == nil || w.Scope.Interceptor.IsToolEnabled(name) {
		return nil, false
	}
	ctx = intercept.WithTaskContext(guard.WithoutModelJudge(ctx), w.Scope.TaskID, "worker", nil)
	ctx = intercept.WithTargetScope(ctx, w.Scope)
	hooks := w.Guard.Hooks()
	blocked, _, rewrite := hooks.PreToolUse(ctx, name, input)
	if blocked || rewrite != nil || ctx.Err() != nil {
		return nil, false
	}
	return func(output []byte) { hooks.PostToolUse(ctx, name, input, output, false) }, true
}
