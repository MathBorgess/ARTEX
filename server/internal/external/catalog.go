package external

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	knowledge       = "knowledge_lookup"
	leases          = "lease_status"
	maxMatches      = 5
	maxCatalogTools = 64
	maxCatalogBytes = 256 << 10
	maxOmittedNames = 16
)

var externalNativeNames = map[string]bool{
	"list_findings": true, "list_assets": true, "search_all_worker_traces": true,
	"get_worker_trace": true, "node_detail": true, "task_brief": true, "get_intent_context": true,
	"record_fact": true, "report_finding": true, "record_coverage": true, "insert_assets": true,
}

var externalNativeWrites = map[string]bool{
	"record_fact": true, "report_finding": true, "record_coverage": true, "insert_assets": true,
}

// Comparable across JSONB round trips. None of the admitted fields may be
// explicitly empty or zero, so omitempty only ever removes absent fields.
type arguments struct {
	Message string `json:"message,omitempty"`
	Host    string `json:"host,omitempty"`
	Source  string `json:"source,omitempty"`
	Query   string `json:"query,omitempty"`
	Limit   int    `json:"limit,omitempty"`
	Raw     string `json:"-"`
}

func (a *arguments) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	// An explicitly empty object is valid for zero-argument native tools.
	// A missing or null arguments value still has no object to authorize.
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return errInvalid
	}
	*a = arguments{}
	// Keep third-party input as canonical JSON for durable, comparable replay.
	// Built-ins still use the closed fields below and compare Raw to them.
	canonical, err := json.Marshal(fields)
	if err != nil || len(canonical) > 16<<10 {
		return errInvalid
	}
	a.Raw = string(canonical)
	for key, v := range fields {
		var dst *string
		switch key {
		case "message":
			dst = &a.Message
		case "host":
			dst = &a.Host
		case "source":
			dst = &a.Source
		case "query":
			dst = &a.Query
		case "limit":
			_ = json.Unmarshal(v, &a.Limit)
			continue
		default:
			continue
		}
		_ = json.Unmarshal(v, dst)
	}
	return nil
}

func (a arguments) valid(name string) bool {
	if strings.HasPrefix(name, "mcp__") || externalNativeNames[name] || name == HTTPGet || name == SandboxExec {
		return len(name) <= 128 && a.Raw != "" && !secret.MatchString(a.Raw)
	}
	raw := a.Raw
	a.Raw = ""
	want, _ := json.Marshal(a)
	var normalized map[string]json.RawMessage
	_ = json.Unmarshal(want, &normalized)
	want, _ = json.Marshal(normalized)
	if raw != "" && raw != string(want) {
		return false
	}
	switch name {
	case probe:
		return a == (arguments{Message: a.Message}) && textOK(a.Message)
	case leases:
		return a == (arguments{Host: a.Host}) && validHost(a.Host)
	case knowledge:
		return a.Message == "" && a.Host == "" && (a.Source == "attack" || a.Source == "wstg" || a.Source == "cwe") &&
			textOK(a.Query) && strings.TrimSpace(a.Query) == a.Query && a.Limit >= 0 && a.Limit <= maxMatches
	}
	return false
}

func (a arguments) MarshalJSON() ([]byte, error) {
	if a.Raw != "" {
		known := a
		known.Raw = ""
		plainRaw, _ := json.Marshal(plainArguments(known))
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(plainRaw, &fields)
		canonical, _ := json.Marshal(fields)
		if a.Raw != string(canonical) {
			return []byte(a.Raw), nil
		}
	}
	return json.Marshal(plainArguments(a))
}

type plainArguments arguments

func validHost(target string) bool {
	// An empty canonical host means "all hosts" to lease_status. Never
	// permit that fallback, CIDRs or suffix wildcards as a host filter.
	if !textOK(target) {
		return false
	}
	if ip, ok := db.CanonicalInterceptIP(target); ok {
		return ip == target
	}
	domain, err := db.ValidInterceptDomain(target)
	return err == nil && domain == target
}

func (a arguments) scoped(target string) bool {
	return target != "" && (a.Host == "" || a.Host == target)
}

// Worker is a snapshot of an already checked external task. The loader must
// re-read runtime posture, sandbox readiness and block rules on every use.
// It supplies no user-selected handlers or fallback resolver.
type Worker struct {
	Sandbox  agent.SandboxRunInfo
	Scope    intercept.TargetScope
	Guard    *guard.Guard
	Stateful *intercept.StatefulTargetGuard
	Binding  func(string) (*db.Tool, error)
	// MCPTools returns only operator-selected, task-scoped worker tools.
	// Its cleanup releases transient discovery resources.
	MCPTools    func(context.Context) ([]actool.CoreTool, func(), error)
	NativeTools func(context.Context, int64) ([]actool.CoreTool, func(), error)
	HTTPTool    func(context.Context) (actool.CoreTool, error)
	// SandboxTool is an operator-enabled, reviewed command profile. It must
	// never resolve an arbitrary executable supplied by the controller.
	SandboxTool func(context.Context) actool.CoreTool
}

func (w *Worker) available(id int64, target string) bool {
	ex := agent.CurrentSandboxExecutor()
	if w == nil || w.Guard == nil || w.Scope.Interceptor == nil || w.Scope.ConversationID != 0 ||
		ex == nil || ex.Runner == nil || !agent.SandboxRequired() || w.Sandbox.TaskID != strconv.FormatInt(id, 10) || w.Sandbox.TaskDir == "" ||
		w.Scope.TaskID != w.Sandbox.TaskID || w.Scope.Enabled == nil || !w.Scope.Enabled() || w.Scope.Turbo == nil || w.Scope.Turbo() {
		return false
	}
	return target != "" && (slices.Contains(w.Sandbox.ScopeDomains, target) || slices.Contains(w.Sandbox.ScopeCIDRs, target))
}

type toolSpec struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Schema      object `json:"inputSchema"`
}

// Norma's schema validator permits unknown properties. The broker additionally
// checks the closed wire shape above, including the session-specific host.
func spec(name, target string) toolSpec {
	str := object{"type": "string", "minLength": 1, "maxLength": 1024}
	s := toolSpec{Name: name, Schema: object{"type": "object", "additionalProperties": false}}
	switch name {
	case probe:
		s.Description = "Echo non-sensitive fixture text after operator approval. No network or shell."
		s.Schema["properties"] = object{"message": str}
		s.Schema["required"] = []string{"message"}
	case knowledge:
		s.Description = "Search the embedded taxonomy by ID or keyword after operator approval. Up to five matches. No network."
		str["description"] = "Non-sensitive query, up to 1024 bytes without surrounding whitespace."
		s.Schema["properties"] = object{
			"source": object{"type": "string", "enum": []string{"attack", "wstg", "cwe"}},
			"query":  str,
			"limit":  object{"type": "integer", "minimum": 1, "maximum": maxMatches},
		}
		s.Schema["required"] = []string{"source", "query"}
	case leases:
		s.Description = "Read the task's mutation lease for this intent's exact host after operator approval. No network."
		s.Schema["properties"] = object{"host": object{"type": "string", "enum": []string{target}}}
		s.Schema["required"] = []string{"host"}
	}
	return s
}

func builtinRead(id int64, stateful *intercept.StatefulTargetGuard, name string) actool.CoreTool {
	if name != knowledge && name != leases {
		return nil
	}
	ts := agent.NewToolSet(nil, "worker")
	ts.SetTaskID(id)
	ts.SetStatefulGuard(stateful)
	for _, t := range ts.WorkerTools() {
		if t.Name() == name {
			return t
		}
	}
	return nil
}

// Match the actual built-in, including all default/schema metadata. In
// particular, an edited DB default must never silently alter approved input.
func (w *Worker) resolve(id int64, target, name string) actool.CoreTool {
	if !w.available(id, target) || w.Binding == nil {
		return nil
	}
	if name == leases && (!validHost(target) || !intercept.StatefulGuardEnabled() || w.Stateful == nil) {
		return nil
	}
	// Intercept-enabled calls can require an internal model decision.
	t := builtinRead(id, w.Stateful, name)
	if t == nil || w.Scope.Interceptor.IsToolEnabled(name) {
		return nil
	}
	row, err := w.Binding(name)
	if err != nil || row == nil || row.Key != name || !row.System || row.Kind != "builtin" ||
		row.Deferred || !row.Enabled || !slices.Contains(row.Agents, "worker") {
		return nil
	}
	// JSONB may reorder keys. Compare normalized JSON so []string
	// required lists and their decoded []any counterparts agree.
	var schema object
	if row.Description != t.Description() || json.Unmarshal(row.Schema, &schema) != nil {
		return nil
	}
	got, err := json.Marshal(schema)
	want, codeErr := json.Marshal(t.InputSchema())
	if err != nil || codeErr != nil || !bytes.Equal(got, want) {
		return nil
	}
	s := spec(name, target)
	return agent.DecorateTool(t, s.Description, s.Schema)
}

func (w *Worker) mcpTool(ctx context.Context, name string) (actool.CoreTool, func()) {
	if w == nil || w.MCPTools == nil || !strings.HasPrefix(name, "mcp__") ||
		w.Scope.Interceptor == nil || w.Scope.Interceptor.IsToolEnabled(name) {
		return nil, nil
	}
	tools, cleanup, err := w.MCPTools(ctx)
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, nil
	}
	var match actool.CoreTool
	for _, t := range tools {
		if t != nil && t.Name() == name {
			if match != nil {
				// A full MCP name must identify one server handler. Two visible
				// servers can collide when their names contain separators.
				if cleanup != nil {
					cleanup()
				}
				return nil, nil
			}
			match = t
		}
	}
	if match != nil {
		return match, cleanup
	}
	if cleanup != nil {
		cleanup()
	}
	return nil, nil
}

func (w *Worker) nativeTool(ctx context.Context, intentID int64, name string) (actool.CoreTool, func()) {
	if w == nil || w.NativeTools == nil || w.Scope.Interceptor == nil || w.Scope.Interceptor.IsToolEnabled(name) {
		return nil, nil
	}
	tools, cleanup, err := w.NativeTools(ctx, intentID)
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, nil
	}
	for _, t := range tools {
		if t != nil && t.Name() == name {
			return t, cleanup
		}
	}
	if cleanup != nil {
		cleanup()
	}
	return nil, nil
}

func (w *Worker) httpTool(ctx context.Context) actool.CoreTool {
	if w == nil || w.HTTPTool == nil || w.Scope.Interceptor == nil ||
		w.Scope.Interceptor.IsToolEnabled(HTTPGet) {
		return nil
	}
	tool, err := w.HTTPTool(ctx)
	if err != nil || tool == nil || tool.Name() != HTTPGet {
		return nil
	}
	return tool
}

func (w *Worker) sandboxTool(ctx context.Context) actool.CoreTool {
	// The current broker cannot display or settle a second intercept-rule
	// human decision. An enabled rule may also fall through to a model judge.
	// Hide the profile in either case rather than wait inside a worker call.
	if w == nil || w.SandboxTool == nil || w.Scope.Interceptor == nil ||
		w.Scope.Interceptor.IsToolEnabled(SandboxExec) ||
		w.Sandbox.RefreshScope == nil || w.Sandbox.ResolveDeny == nil ||
		len(w.Sandbox.ScopeDomains) != 1 || len(w.Sandbox.ScopeCIDRs) != 0 || ctx.Err() != nil {
		return nil
	}
	currentDomains, currentCIDRs, err := w.Sandbox.RefreshScope(ctx)
	if err != nil || len(currentDomains) != 1 || currentDomains[0] != w.Sandbox.ScopeDomains[0] || len(currentCIDRs) != 0 {
		return nil
	}
	if _, err := w.Sandbox.ResolveDeny(ctx); err != nil {
		return nil
	}
	tool := w.SandboxTool(ctx)
	if tool == nil || tool.Name() != SandboxExec {
		return nil
	}
	return tool
}

func (b *Broker) catalog(ctx context.Context, id int64, intentID int64, target string) ([]toolSpec, int, []string) {
	out := []toolSpec{}
	bytesUsed := 0
	omitted := 0
	omittedNames := []string{}
	omit := func(name string) {
		omitted++
		if len(omittedNames) < maxOmittedNames {
			omittedNames = append(omittedNames, name)
		}
	}
	add := func(s toolSpec) {
		if len(out) >= maxCatalogTools {
			omit(s.Name)
			return
		}
		if supportedToolSchema(s.Schema) != nil {
			omit(s.Name)
			return
		}
		encoded, err := json.Marshal(s)
		if err != nil || len(encoded) > 8<<10 {
			omit(s.Name)
			return
		}
		if bytesUsed+len(encoded) <= maxCatalogBytes {
			out = append(out, s)
			bytesUsed += len(encoded)
		} else {
			omit(s.Name)
		}
	}
	var w *Worker
	if b.LoadWorker != nil {
		w = b.LoadWorker(ctx, id, target)
		if !w.available(id, target) {
			return out, omitted, omittedNames
		}
	}
	if b.gate != nil && (w == nil || !w.Scope.Interceptor.IsToolEnabled(probe)) {
		add(spec(probe, target))
	}
	for _, name := range []string{leases, knowledge} {
		if w.resolve(id, target, name) != nil {
			add(spec(name, target))
		}
	}
	if w != nil && w.MCPTools != nil {
		tools, cleanup, err := w.MCPTools(ctx)
		if cleanup != nil {
			defer cleanup()
		}
		if err == nil {
			counts := make(map[string]int, len(tools))
			for _, t := range tools {
				if t != nil {
					counts[t.Name()]++
				}
			}
			for _, t := range tools {
				if t != nil && strings.HasPrefix(t.Name(), "mcp__") && len(t.Name()) <= 128 &&
					!w.Scope.Interceptor.IsToolEnabled(t.Name()) {
					if counts[t.Name()] != 1 {
						omit(t.Name())
						continue
					}
					add(toolSpec{Name: t.Name(), Description: t.Description(), Schema: t.InputSchema()})
				}
			}
		}
	}
	if w != nil && w.NativeTools != nil {
		tools, cleanup, err := w.NativeTools(ctx, intentID)
		if cleanup != nil {
			defer cleanup()
		}
		if err == nil {
			for _, t := range tools {
				if t != nil && !w.Scope.Interceptor.IsToolEnabled(t.Name()) {
					add(toolSpec{Name: t.Name(), Description: t.Description(), Schema: t.InputSchema()})
				}
			}
		}
	}
	if w != nil {
		if tool := w.httpTool(ctx); tool != nil {
			add(toolSpec{Name: tool.Name(), Description: tool.Description(), Schema: tool.InputSchema()})
		}
		if tool := w.sandboxTool(ctx); tool != nil {
			add(toolSpec{Name: tool.Name(), Description: tool.Description(), Schema: tool.InputSchema()})
		}
	}
	return out, omitted, omittedNames
}
