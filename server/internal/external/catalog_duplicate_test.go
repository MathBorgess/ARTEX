package external

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestExternalMCPDuplicateNameFailsClosedAtDiscoveryAndDispatch(t *testing.T) {
	f, w, _ := setupWorker(t)
	const name = "mcp__x__y__z"
	var duplicate atomic.Bool
	var calls atomic.Int32
	w.MCPTools = func(context.Context) ([]actool.CoreTool, func(), error) {
		makeTool := func() actool.CoreTool {
			return actool.Build(actool.Spec{
				Name: name, Description: "ambiguous MCP name", Schema: map[string]any{"type": "object"},
				Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
					calls.Add(1)
					return actool.Text("unexpected"), nil
				},
			})
		}
		tools := []actool.CoreTool{makeTool()}
		if duplicate.Load() {
			tools = append(tools, makeTool())
		}
		return tools, nil, nil
	}
	duplicate.Store(true)
	raw := f.req(200, f.token, "GET", api+f.work+"/tools?"+f.query+fmt.Sprintf("&intent_id=%d", f.intent), "")
	if strings.Contains(raw, `"name":"`+name+`"`) || !strings.Contains(raw, `"omitted_count":2`) ||
		!strings.Contains(raw, `"truncated":true`) {
		t.Fatalf("duplicate name advertised or silently omitted: %s", raw)
	}
	f.post(403, f.work+"/calls", f.proposal(name, `{}`))
	duplicate.Store(false)
	id := field[int64](t, f.post(202, f.work+"/calls", f.proposal(name, `{}`)), "call_id")
	duplicate.Store(true)
	f.req(202, "operator", "POST", decision(id), approve)
	f.wait(denied)
	if calls.Load() != 0 {
		t.Fatal("ambiguous MCP handler was called after approval")
	}
}
