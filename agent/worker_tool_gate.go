package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// WorkerToolGate is a veto, never a substitute for operator approval. It must
// resolve the effective arguments with the tool's own semantics and check the
// live task, lease, binding and target. Return false for unsupported tools or
// ambiguous/missing targets. Errors deny and are not copied into tool output.
// The gate must tolerate repeated checks and must not itself perform the action.
type WorkerToolGate func(ctx context.Context, name string, input json.RawMessage) (bool, error)

const workerToolDenied = "worker tool authorization denied"

// WorkerToolPolicy pairs a single-use catalog with its approval callback.
// All fields belong to the same Norma operation.
type WorkerToolPolicy struct {
	Tools      []actool.CoreTool
	CanUseTool permission.CanUseTool
	// BeforeCall optionally commits a durable start after the last veto,
	// immediately before entering the handler. Set it before giving the
	// policy to Norma. An uncertain commit must return false.
	BeforeCall func(context.Context) bool
	returned   atomic.Bool
}

// Returned distinguishes a handler receipt (including a tool error) from
// Norma's synthetic errors on denial, panic or interruption.
func (p *WorkerToolPolicy) Returned() bool { return p.returned.Load() }

// GuardWorkerTools adds a mandatory, live check to an already resolved,
// sandboxed worker catalog for one operation. Only use the returned tools
// through Norma with the worker hooks, approval policy and output framing.
// Discard the policy after every operation, including cancellation or error.
// A nil approve callback leaves interactive requests denied.
func GuardWorkerTools(ctx context.Context, resolved []actool.CoreTool, gate WorkerToolGate, approve permission.CanUseTool) (*WorkerToolPolicy, error) {
	if gate == nil || len(resolved) == 0 {
		return nil, errors.New("worker tools require a gate and a resolved catalog")
	}
	binding, ok := workerSandbox(ctx)
	if !ok {
		return nil, errors.New("worker tools require a live task sandbox")
	}
	seen := make(map[string]bool, len(resolved))
	policy := &WorkerToolPolicy{Tools: make([]actool.CoreTool, 0, len(resolved))}
	next := new(atomic.Pointer[workerToolStep])
	next.Store(&workerToolStep{phase: initialCheck})
	for _, t := range resolved {
		if nilWorkerDependency(t) {
			return nil, errors.New("nil worker tool")
		}
		name := t.Name()
		if name == "" || strings.TrimSpace(name) != name || seen[name] {
			return nil, errors.New("invalid or duplicate worker tool name")
		}
		seen[name] = true
		policy.Tools = append(policy.Tools, guardPanic(&gatedWorkerTool{
			CoreTool: t, name: name, binding: binding, gate: gate, next: next, policy: policy,
		}))
	}
	if approve != nil {
		policy.CanUseTool = func(ctx context.Context, name string, input json.RawMessage, pc permission.Context) permission.Decision {
			step := next.Swap(nil)
			if step == nil || step.phase != awaitApproval || !step.matches(name, input) || !binding.current(ctx) {
				return permission.Denied(workerToolDenied)
			}
			decision := approve(ctx, name, bytes.Clone(input), pc)
			if decision.Behavior != permission.Allow {
				return decision
			}
			if !binding.current(ctx) {
				return permission.Denied(workerToolDenied)
			}
			if len(decision.UpdatedInput) > 0 {
				decision.UpdatedInput = bytes.Clone(decision.UpdatedInput)
				next.Store(&workerToolStep{recheckApprovalEdit, name, string(decision.UpdatedInput)})
			} else {
				next.Store(&workerToolStep{readyToCall, name, step.input})
			}
			return decision
		}
	}
	return policy, nil
}

// Interfaces containing typed nil pointers are not valid bindings either.
func nilWorkerDependency(v any) bool {
	switch value := reflect.ValueOf(v); value.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	}
	return false
}

type workerSandboxBinding struct {
	executor        *SandboxExecutor
	taskID, taskDir string
}

func workerSandbox(ctx context.Context) (workerSandboxBinding, bool) {
	ex := CurrentSandboxExecutor()
	if ctx == nil || ctx.Err() != nil || ex == nil || ex.Mode != sandbox.ModeRequired || nilWorkerDependency(ex.Runner) {
		return workerSandboxBinding{}, false
	}
	info, err := CurrentSandboxRunInfo(ctx)
	if err != nil || strings.TrimSpace(info.TaskID) == "" || strings.TrimSpace(info.TaskDir) == "" {
		return workerSandboxBinding{}, false
	}
	return workerSandboxBinding{ex, info.TaskID, info.TaskDir}, ctx.Err() == nil && CurrentSandboxExecutor() == ex
}

func (b workerSandboxBinding) current(ctx context.Context) bool {
	current, ok := workerSandbox(ctx)
	return ok && current == b
}

// The entire catalog shares one expected next step. Taking it before doing
// any work consumes the previous grant. A denial, panic, unexpected call or
// completed invocation leaves no grant, even for another tool in the catalog.
// No lock is held across a hook, approval wait or tool call.
type workerToolPhase uint8

const (
	initialCheck workerToolPhase = iota
	awaitApproval
	recheckApprovalEdit
	recheckToolEdit
	readyToCall
)

type workerToolStep struct {
	phase       workerToolPhase
	name, input string
}

func (s *workerToolStep) matches(name string, input json.RawMessage) bool {
	return s.name == name && s.input == string(input)
}

func (s *workerToolStep) canCheck(name string, input json.RawMessage) bool {
	if s == nil {
		return false
	}
	switch s.phase {
	case initialCheck:
		return true
	case recheckApprovalEdit, recheckToolEdit:
		return s.matches(name, input)
	}
	return false
}

type gatedWorkerTool struct {
	actool.CoreTool
	name    string
	binding workerSandboxBinding
	gate    WorkerToolGate
	next    *atomic.Pointer[workerToolStep]
	policy  *WorkerToolPolicy
}

// Pin the name used for the binding and for the gate. Intentionally do not
// forward the optional AcceptsRawInput bypass to Norma.
func (t *gatedWorkerTool) Name() string { return t.name }

func (t *gatedWorkerTool) permitted(ctx context.Context, input json.RawMessage) bool {
	if !t.binding.current(ctx) || t.gate == nil || t.CoreTool.Name() != t.name {
		return false
	}
	// DecorateTool can inject scalar defaults inside Call, after the gate.
	// Require those values explicitly so the handler sees the reviewed input.
	schema := t.InputSchema()
	if schema == nil || schema["type"] != "object" || !json.Valid(input) ||
		actool.ValidateInput(schema, input) != nil || !bytes.Equal(input, injectDefaults(input, schema)) {
		return false
	}
	allowed, err := t.gate(ctx, t.name, bytes.Clone(input))
	return err == nil && allowed && ctx.Err() == nil && CurrentSandboxExecutor() == t.binding.executor
}

func (t *gatedWorkerTool) CheckPermissions(ctx context.Context, input json.RawMessage, pc permission.Context) (decision permission.Decision) {
	step := t.next.Swap(nil)
	// Norma runs permission checks on its executor goroutine. A failing
	// live dependency must not crash the process or leave a grant behind.
	defer func() {
		if recover() != nil {
			t.next.Store(nil)
			decision = permission.Denied(workerToolDenied)
		}
	}()
	if !step.canCheck(t.name, input) || !t.permitted(ctx, input) {
		// Norma only honors hard denials when rechecking an approval edit.
		return permission.Denied(workerToolDenied)
	}
	decision = t.CoreTool.CheckPermissions(ctx, bytes.Clone(input), pc)
	switch {
	case decision.Behavior == permission.Deny:
		return decision
	case len(decision.UpdatedInput) > 0:
		// Norma permits one rewrite. A second edit would never be reviewed.
		if step.phase != initialCheck || decision.Behavior != permission.Allow {
			return permission.Denied(workerToolDenied)
		}
		decision.UpdatedInput = bytes.Clone(decision.UpdatedInput)
		t.next.Store(&workerToolStep{recheckToolEdit, t.name, string(decision.UpdatedInput)})
	case decision.Behavior == permission.Ask && step.phase == initialCheck:
		t.next.Store(&workerToolStep{awaitApproval, t.name, string(input)})
	case decision.Behavior == permission.Allow || (decision.Behavior == permission.Ask && step.phase == recheckApprovalEdit):
		t.next.Store(&workerToolStep{readyToCall, t.name, string(input)})
	default:
		return permission.Denied(workerToolDenied)
	}
	return decision
}

func (t *gatedWorkerTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	step := t.next.Swap(nil)
	effective := bytes.Clone(input)
	if step == nil || step.phase != readyToCall || !step.matches(t.name, effective) ||
		tc == nil || tc.ToolUseID == "" || tc.Tasks != nil || !t.permitted(ctx, effective) {
		return actool.Errorf(workerToolDenied), nil
	}
	if start := t.policy.BeforeCall; start != nil && (!start(ctx) || !t.binding.current(ctx)) {
		return actool.Errorf(workerToolDenied), nil
	}
	result, err := t.CoreTool.Call(ctx, effective, tc)
	t.policy.returned.Store(true)
	return result, err
}
