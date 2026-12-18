package server

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server/internal/external"
	"github.com/Autumn-27/artex/server/perm"
)

func (s *Server) registerExternalRoutes(mux *apiMux) {
	var pg *sql.DB
	if s.m != nil && s.m.pg != nil {
		pg = s.m.pg.DB
	}
	broker := external.New(s.ctx, pg, s.externalEchoGate)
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

// The only available operation is synthetic. Still require a healthy runner,
// checked egress configuration and the worker's hooks. Never resolve from
// AugmentTools: that path can inject host tools and pass through on DB errors.
func (s *Server) externalEchoGate(ctx context.Context, taskID int64, target, name string, input []byte) (func([]byte), bool) {
	// Unknown tool names are scanned for declared targets by the guard.
	// Reject target-bearing fixture text before the guard could initiate DNS.
	if name != "echo" || len(intercept.ExtractTargets(name, input)) != 0 || s.m == nil || s.m.pg == nil || s.sandboxMode != sandbox.ModeRequired || s.checkSandboxReady(ctx) != nil {
		return nil, false
	}
	id := strconv.FormatInt(taskID, 10)
	t, ok := s.m.Task(id)
	if !ok || t.Guard == nil || t.interceptor == nil || !t.targetGate.Load() || t.turbo.Load() {
		return nil, false
	}
	state := t.lifecycleSnapshot()
	if state.Paused || state.Queued || db.IsTerminal(state.Status) {
		return nil, false
	}
	info, err := taskSandboxRunInfoChecked(s.m.pg, s.m.dir, id)
	if err != nil || !slices.Contains(info.ScopeDomains, target) && !slices.Contains(info.ScopeCIDRs, target) {
		return nil, false
	}
	block, _, err := s.m.pg.Assets().TaskInterceptRulesSplit(taskID)
	if err != nil {
		return nil, false
	}
	global, err := s.m.pg.ListAssetInterceptRules()
	if err != nil {
		return nil, false
	}
	if _, _, hit := db.MatchAssetInterceptRules(append(global, block...), []string{target}, []string{target}, nil); hit {
		return nil, false
	}
	// An intercept-enabled tool may enter the internal LLM judge. This
	// synthetic operation has no such binding; refuse a conflicting setting.
	if t.interceptor.IsToolEnabled(name) {
		return nil, false
	}
	ctx = intercept.WithTaskContext(guard.WithoutModelJudge(ctx), id, "worker", nil)
	ctx = intercept.WithTargetScope(ctx, t.targetScope(0))
	hooks := t.Guard.Hooks()
	blocked, _, rewrite := hooks.PreToolUse(ctx, name, input)
	if blocked || rewrite != nil || ctx.Err() != nil {
		return nil, false
	}
	return func(output []byte) { hooks.PostToolUse(ctx, name, input, output, false) }, true
}
