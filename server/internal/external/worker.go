package external

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// Norma generally accepts pre-hook rewrites. A new external proposal always
// needs its own key and approval, even when the rewrite would be in scope.
type exactHooks struct{ harness.HookRunner }

type uncertainTool struct {
	actool.CoreTool
	failed *atomic.Bool
}

func (t uncertainTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	result, err := t.CoreTool.Call(ctx, input, tc)
	if err != nil {
		t.failed.Store(true)
	}
	return result, err
}

func (h exactHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	blocked, _, edit := h.HookRunner.PreToolUse(ctx, name, input)
	return blocked || edit != nil, "external worker veto", nil
}

func (b *Broker) runWorker(ctx context.Context, id int64, c call, input []byte, live, start func(context.Context) bool) (string, string) {
	isMCP := strings.HasPrefix(c.Tool, "mcp__")
	isHTTP := c.Tool == HTTPGet
	isSandbox := c.Tool == SandboxExec
	if b.LoadWorker == nil || !isMCP && !isHTTP && len(intercept.ExtractTargets(c.Tool, input)) != 0 {
		return "", denied
	}
	if isMCP || isHTTP {
		for _, target := range intercept.ExtractTargets(c.Tool, input) {
			if target.Host != c.Target {
				return "", denied
			}
		}
	}
	w := b.LoadWorker(ctx, id, c.Target)
	if w == nil {
		return "", denied
	}
	tool := w.resolve(id, c.Target, c.Tool)
	isNative := !isMCP && !isHTTP && !isSandbox && tool == nil
	var uncertain atomic.Bool
	if isMCP {
		var cleanup func()
		tool, cleanup = w.mcpTool(ctx, c.Tool)
		if cleanup != nil {
			defer cleanup()
		}
		if tool != nil {
			tool = uncertainTool{tool, &uncertain}
		}
	}
	if isHTTP {
		tool = w.httpTool(ctx)
		if tool != nil {
			tool = uncertainTool{tool, &uncertain}
		}
	}
	if isSandbox {
		tool = w.sandboxTool(ctx)
		if tool != nil {
			tool = uncertainTool{tool, &uncertain}
		}
	}
	if isNative {
		var cleanup func()
		tool, cleanup = w.nativeTool(ctx, c.IntentID, c.Tool)
		if cleanup != nil {
			defer cleanup()
		}
	}
	if tool == nil || !isMCP && !isNative && !isHTTP && !isSandbox && !tool.IsReadOnly(input) || validateToolInput(tool.InputSchema(), input) != nil ||
		isSandbox && sandboxExecInputInvalid(input) {
		return "", denied
	}
	if encoded, err := json.Marshal(tool.InputSchema()); err != nil || c.SchemaHash == "" || digest(string(encoded)) != c.SchemaHash {
		return "", denied
	}
	ctx = agent.WithSandboxRunInfo(ctx, w.Sandbox)
	ctx = intercept.WithTaskContext(guard.WithoutModelJudge(ctx), w.Scope.TaskID, "worker", nil)
	ctx = intercept.WithTargetScope(ctx, w.Scope)
	// The ledger's external intent is not an exploration node. Never touch an
	// internal worker's heartbeat or adopt an ambient task's actor.
	ctx = intercept.WithStatefulActor(ctx, w.Scope.TaskID, 0)
	gate := func(ctx context.Context, name string, effective json.RawMessage) (bool, error) {
		if name != c.Tool || !bytes.Equal(input, effective) {
			return false, nil
		}
		fresh := b.LoadWorker(ctx, id, c.Target)
		if fresh == nil {
			return false, nil
		}
		var bound actool.CoreTool
		if isMCP {
			var cleanup func()
			bound, cleanup = fresh.mcpTool(ctx, name)
			if cleanup != nil {
				defer cleanup()
			}
		} else if isHTTP {
			bound = fresh.httpTool(ctx)
		} else if isSandbox {
			bound = fresh.sandboxTool(ctx)
		} else if isNative {
			var cleanup func()
			bound, cleanup = fresh.nativeTool(ctx, c.IntentID, name)
			if cleanup != nil {
				defer cleanup()
			}
		} else {
			bound = fresh.resolve(id, c.Target, name)
		}
		if bound == nil || fresh.Guard != w.Guard || fresh.Stateful != w.Stateful ||
			fresh.Scope.Interceptor != w.Scope.Interceptor || fresh.Sandbox.TaskDir != w.Sandbox.TaskDir {
			return false, nil
		}
		encoded, err := json.Marshal(bound.InputSchema())
		if err != nil || digest(string(encoded)) != c.SchemaHash {
			return false, nil
		}
		return live(ctx), nil
	}
	// These built-in reads require the broker's human decision and must
	// independently allow the input. No fallback approval for an unexpected Ask.
	var approve permission.CanUseTool
	if isMCP || isNative || isHTTP || isSandbox {
		approve = func(context.Context, string, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		}
	}
	policy, err := agent.GuardWorkerTools(ctx, []actool.CoreTool{tool}, gate, approve)
	if err != nil {
		return "", denied
	}
	policy.BeforeCall = start
	callID := strconv.FormatInt(c.ID, 10)
	// Norma's single-call executor is private. Feed the immutable external
	// tool-use block into its one-turn synchronous adapter. No provider,
	// prompt, model client, background tasks, extra tools or settlement.
	in := harness.QueryInput{
		NonStreaming: true, MaxTurns: 1, MaxConcurrency: 1,
		Tools: actool.NewRegistry(policy.Tools...), Hooks: exactHooks{w.Guard.Hooks()},
		PermissionMode: permission.ModeDefault, CanUseTool: policy.CanUseTool,
		WorkingDir: w.Sandbox.TaskDir, AgentID: "external:" + strconv.FormatInt(c.WorkerID, 10),
		MaxToolOutputChars: 2 * maxOutput, UntrustedOutputBoundary: true,
	}
	sent := false
	deps := harness.QueryDeps{CallModelSync: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if sent {
			return llm.Message{}, "", llm.Usage{}, errors.New("external call already consumed")
		}
		sent = true
		block := llm.ContentBlock{Type: llm.BlockToolUse, ID: callID, Name: c.Tool, Input: bytes.Clone(input)}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{block}}, "tool_use", llm.Usage{}, nil
	}}
	var result *llm.ContentBlock
	var complete bool
	for ev, err := range harness.Query(ctx, in, deps) {
		if err != nil {
			return "", unknown
		}
		switch ev.Kind {
		case harness.KindToolResult:
			if result != nil || ev.ToolResult == nil || ev.ToolResult.ToolUseID != callID {
				return "", unknown
			}
			result = ev.ToolResult
		case harness.KindResult:
			complete = ev.Terminal != nil && ev.Terminal.Err == nil && ev.Terminal.Reason == harness.ReasonMaxTurns
		}
	}
	if !complete || result == nil || ctx.Err() != nil {
		return "", unknown
	}
	if !policy.Returned() {
		// Only checking -> denied is legal. If start committed but there
		// was no handler receipt the durable state stays running -> unknown.
		return "", denied
	}
	if result.IsError || len(result.Content) != 1 || result.Content[0].Type != llm.BlockText {
		if uncertain.Load() {
			return "", unknown
		}
		// A native write can commit some rows before returning IsError (for
		// example, one successful fact in a partially rejected batch). With
		// no complete receipt, quarantine its replay instead of calling it a
		// safely failed operation.
		if isNative && externalNativeWrites[c.Tool] {
			return "", unknown
		}
		return "", failed
	}
	return result.Content[0].Text, succeeded
}
