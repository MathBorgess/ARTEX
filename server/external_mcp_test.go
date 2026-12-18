package server

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func TestExternalMCPToolSelection(t *testing.T) {
	found := []actool.CoreTool{
		stubCoreTool("mcp__bughunter__bughunter_recon", "composite"),
		stubCoreTool("mcp__bughunter__bughunter_get_finding", "single tool"),
	}
	for _, tc := range []struct{ setting, want string }{
		{"", ""},
		{"mcp__unknown__tool", ""},
		{"mcp__bughunter__bughunter_get_finding", "mcp__bughunter__bughunter_get_finding"},
	} {
		got := filterExternalMCPTools(found, externalMCPAllow(tc.setting))
		if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || got[0].Name() != tc.want) {
			t.Fatalf("setting %q exposed %+v", tc.setting, got)
		}
	}
	allow := externalMCPAllow("mcp__bughunter__bughunter_get_finding")
	if !externalMCPAllowsServer("bughunter", allow) || externalMCPAllowsServer("unrelated", allow) {
		t.Fatal("unselected MCP server would be discovered")
	}
}

func TestExternalMCPRunnerReceivesOnlyIntentScope(t *testing.T) {
	current := []string{"a.lab.invalid"}
	if _, allowed := externalMCPIntentInfo(agent.SandboxRunInfo{
		TaskID: "17", ScopeDomains: []string{"a.lab.invalid", "b.lab.invalid"},
		RefreshScope: func(context.Context) ([]string, []string, error) { return current, nil, nil },
	}, "a.lab.invalid"); allowed {
		t.Fatal("multi-root task exposed generic MCP")
	}
	info, ok := externalMCPIntentInfo(agent.SandboxRunInfo{
		TaskID: "17", ScopeDomains: current,
		RefreshScope: func(context.Context) ([]string, []string, error) { return current, nil, nil },
	}, "a.lab.invalid")
	if !ok || !reflect.DeepEqual(info.ScopeDomains, []string{"a.lab.invalid"}) || len(info.ScopeCIDRs) != 0 {
		t.Fatalf("intent scope was not narrowed: %+v", info)
	}
	// Bare domains do not count as declared targets to the generic extractor.
	// The sandbox grant must therefore remain narrow even for this input.
	input := json.RawMessage(`{"domain":"b.lab.invalid"}`)
	if targets := intercept.ExtractTargets("mcp__fixture__read", input); len(targets) != 0 {
		t.Fatalf("fixture unexpectedly has declared targets: %+v", targets)
	}
	r := &testTaskMCPRunner{}
	r.respond = func(context.Context) (sandbox.MCPResponse, error) {
		if r.requests[len(r.requests)-1].Method == "list" {
			return sandbox.MCPResponse{Tools: []sandbox.MCPTool{{Name: "mcp__fixture__read", Schema: map[string]any{"type": "object"}}}}, nil
		}
		result, _ := json.Marshal(actool.Text("ok"))
		return sandbox.MCPResponse{Result: result}, nil
	}
	ctx := agent.WithSandboxRunInfo(t.Context(), info)
	client := &taskMCPClient{runner: r, taskID: "17", name: "fixture", timeout: 1000}
	tools, err := client.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%v error=%v", tools, err)
	}
	if _, err := tools[0].Call(ctx, input, nil); err != nil {
		t.Fatal(err)
	}
	if len(r.requests) != 2 {
		t.Fatalf("runner request count=%d", len(r.requests))
	}
	for _, req := range r.requests {
		if !reflect.DeepEqual(req.ScopeDomains, []string{"a.lab.invalid"}) || len(req.ScopeCIDRs) != 0 {
			t.Fatalf("runner received task-wide scope: %+v", req)
		}
	}
	current = []string{"a.lab.invalid", "b.lab.invalid"}
	if _, err := tools[0].Call(ctx, input, nil); err == nil || len(r.requests) != 2 {
		t.Fatalf("new task root reached runner: error=%v requests=%+v", err, r.requests)
	}
	current = []string{"b.lab.invalid"}
	if _, err := tools[0].Call(ctx, input, nil); err == nil || len(r.requests) != 2 {
		t.Fatalf("revoked intent reached runner: error=%v requests=%+v", err, r.requests)
	}
}
