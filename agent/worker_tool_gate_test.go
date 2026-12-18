package agent

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func TestGuardWorkerToolsInvalidSetup(t *testing.T) {
	ctx := labelSandbox(t)
	label := actool.Build(actool.Spec{Name: "Label", Schema: map[string]any{"type": "object"}})
	gate := func(context.Context, string, json.RawMessage) (bool, error) { return true, nil }
	tools := []actool.CoreTool{label}
	var typedNil *overriddenTool
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		tools []actool.CoreTool
		gate  WorkerToolGate
	}{
		{"missing gate", ctx, tools, nil},
		{"missing sandbox", t.Context(), tools, gate},
		{"nil context", nil, tools, gate},
		{"nil catalog", ctx, nil, gate},
		{"nil entry", ctx, []actool.CoreTool{label, nil}, gate},
		{"typed nil entry", ctx, []actool.CoreTool{typedNil}, gate},
		{"duplicate", ctx, []actool.CoreTool{label, label}, gate},
		{"blank name", ctx, []actool.CoreTool{actool.Build(actool.Spec{Name: " "})}, gate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if p, err := GuardWorkerTools(tc.ctx, tc.tools, tc.gate, nil); err == nil || p != nil {
				t.Fatalf("unsafe catalog returned: %v, %v", p, err)
			}
		})
	}
	for _, ex := range []*SandboxExecutor{
		nil,
		{Mode: sandbox.ModeOff, Runner: &countingRunner{}},
		{Mode: sandbox.ModeRequired},
		{Mode: sandbox.ModeRequired, Runner: (*countingRunner)(nil)},
	} {
		SetSandboxExecutor(ex)
		if p, err := GuardWorkerTools(ctx, tools, gate, nil); err == nil || p != nil {
			t.Errorf("accepted unavailable sandbox %+v", ex)
		}
	}
}

// Even a caller holding the wrapper must not reach the handler by invoking
// Call on its own, changing input after a check or retaining a revoked grant.
func TestGuardWorkerToolsDirectCall(t *testing.T) {
	for _, name := range []string{
		"unchecked", "approval pending", "different argument", "outside", "revoked", "ignored tool edit",
		"gate error", "task changed", "policy unavailable", "sandbox disabled", "canceled",
	} {
		t.Run(name, func(t *testing.T) {
			ctx := labelSandbox(t)
			info, _ := SandboxRunInfoFromContext(ctx)
			input := json.RawMessage(`{"label":"first"}`)
			gates, calls := 0, 0
			gate := func(_ context.Context, _ string, raw json.RawMessage) (bool, error) {
				gates++
				if gates == 2 && name == "gate error" {
					return true, errors.New("lease read failed")
				}
				if gates == 2 && name == "revoked" {
					return false, nil
				}
				return string(raw) != `{"label":"outside"}`, nil
			}
			label := actool.Build(actool.Spec{
				Name: "Label", Schema: map[string]any{"type": "object"},
				Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
					if name == "ignored tool edit" {
						return permission.Decision{Behavior: permission.Allow, UpdatedInput: json.RawMessage(`{"label":"second"}`)}
					}
					if name == "approval pending" {
						return permission.AskUser("confirm")
					}
					return permission.Allowed()
				},
				Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
					calls++
					return actool.Text("unexpected"), nil
				},
			})
			p, err := GuardWorkerTools(ctx, []actool.CoreTool{label}, gate, nil)
			if err != nil {
				t.Fatal(err)
			}
			tool := p.Tools[0]
			if name != "unchecked" {
				decision := tool.CheckPermissions(ctx, input, permission.Context{})
				if decision.Behavior == permission.Deny {
					t.Fatal("fixture was denied before the change")
				}
			}
			switch name {
			case "different argument":
				input = json.RawMessage(`{"label":"second"}`)
			case "outside":
				input = json.RawMessage(`{"label":"outside"}`)
			case "task changed":
				info.TaskID = "other"
				ctx = WithSandboxRunInfo(ctx, info)
			case "policy unavailable":
				info.ResolveDeny = func(context.Context) ([]sandbox.DenyRule, error) {
					return nil, errors.New("unavailable")
				}
				ctx = WithSandboxRunInfo(ctx, info)
			case "sandbox disabled":
				SetSandboxExecutor(nil)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			result, err := tool.Call(ctx, input, &actool.ToolContext{ToolUseID: "fixture", WorkingDir: info.TaskDir})
			if err != nil || !result.IsError || result.Flatten() != workerToolDenied || calls != 0 {
				t.Fatalf("result=%+v err=%v calls=%d", result, err, calls)
			}
			if (name == "revoked" || name == "gate error") && gates != 2 {
				t.Fatalf("expected a fresh gate check before use, got %d checks", gates)
			}
		})
	}
}

func TestGuardWorkerToolsRejectsLateDefaults(t *testing.T) {
	ctx := labelSandbox(t)
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"label": map[string]any{"type": "string", "default": "other-project"},
		},
	}
	label := DecorateTool(actool.Build(actool.Spec{Name: "Label"}), "", schema)
	gate := func(context.Context, string, json.RawMessage) (bool, error) { return true, nil }
	for _, input := range []string{`{}`, `{"label":""}`, `{"label":null}`} {
		p, err := GuardWorkerTools(ctx, []actool.CoreTool{guardPanic(label)}, gate, nil)
		if err != nil {
			t.Fatal(err)
		}
		if d := p.Tools[0].CheckPermissions(ctx, json.RawMessage(input), permission.Context{}); d.Behavior != permission.Deny {
			t.Errorf("late default allowed for %s: %+v", input, d)
		}
	}
}

func TestGuardWorkerToolsRejectedEditConsumesApproval(t *testing.T) {
	ctx := labelSandbox(t)
	input := json.RawMessage(`{"label":"first"}`)
	edit := json.RawMessage(`{"label":"second"}`)
	allowEdit := false
	gate := func(_ context.Context, _ string, raw json.RawMessage) (bool, error) {
		return string(raw) == string(input) || allowEdit, nil
	}
	approve := func(context.Context, string, json.RawMessage, permission.Context) permission.Decision {
		return permission.Decision{Behavior: permission.Allow, UpdatedInput: edit}
	}
	tool := actool.Build(actool.Spec{
		Name: "Label", Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			t.Error("stale approval reached handler")
			return actool.Text("unexpected"), nil
		},
	})
	p, err := GuardWorkerTools(ctx, []actool.CoreTool{tool}, gate, approve)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := p.Tools[0]
	pc := permission.Context{}
	if d := wrapped.CheckPermissions(ctx, input, pc); d.Behavior != permission.Ask {
		t.Fatalf("expected approval request: %+v", d)
	}
	d := p.CanUseTool(ctx, "Label", input, pc)
	if d.Behavior != permission.Allow || string(d.UpdatedInput) != string(edit) {
		t.Fatalf("missing approval edit: %+v", d)
	}
	if d := wrapped.CheckPermissions(ctx, edit, pc); d.Behavior != permission.Deny {
		t.Fatalf("disallowed edit accepted: %+v", d)
	}
	allowEdit = true
	if d := wrapped.CheckPermissions(ctx, edit, pc); d.Behavior != permission.Deny {
		t.Errorf("reused a rejected request: %+v", d)
	}
	if result, err := wrapped.Call(ctx, edit, &actool.ToolContext{ToolUseID: "fixture"}); err != nil || !result.IsError {
		t.Fatalf("replayed stale approval: %+v, %v", result, err)
	}
}
