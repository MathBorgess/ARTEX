package external

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"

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

func (h exactHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	blocked, _, edit := h.HookRunner.PreToolUse(ctx, name, input)
	return blocked || edit != nil, "external worker veto", nil
}

func (b *Broker) runWorker(ctx context.Context, id int64, c call, input []byte, live, start func(context.Context) bool) (string, string) {
	if b.LoadWorker == nil || len(intercept.ExtractTargets(c.Tool, input)) != 0 {
		return "", denied
	}
	w := b.LoadWorker(ctx, id, c.Target)
	tool := w.resolve(id, c.Target, c.Tool)
	if tool == nil || !tool.IsReadOnly(input) || actool.ValidateInput(tool.InputSchema(), input) != nil {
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
		if fresh.resolve(id, c.Target, name) == nil || fresh.Guard != w.Guard || fresh.Stateful != w.Stateful ||
			fresh.Scope.Interceptor != w.Scope.Interceptor || fresh.Sandbox.TaskDir != w.Sandbox.TaskDir {
			return false, nil
		}
		return live(ctx), nil
	}
	// These built-in reads require the broker's human decision and must
	// independently allow the input. No fallback approval for an unexpected Ask.
	policy, err := agent.GuardWorkerTools(ctx, []actool.CoreTool{tool}, gate, nil)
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
		// Only checking -> denied is legal. The finalizer quarantines any
		// committed start without a handler receipt.
		return "", denied
	}
	return workerResult(c.Tool, result)
}

// Only the two in-process reads have a complete receipt in the text block.
// Even successful WebFetch text can be a truncated body or a proxy response.
func workerResult(tool string, result *llm.ContentBlock) (string, string) {
	if tool != knowledge && tool != leases {
		return "", unknown
	}
	if result == nil || len(result.Content) != 1 || result.Content[0].Type != llm.BlockText {
		return "", unknown
	}
	if result.IsError {
		return "", failed
	}
	return result.Content[0].Text, succeeded
}
