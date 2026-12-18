package external

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestExternalCatalogFitsTwentyFiveMCPAndNativeReads(t *testing.T) {
	f, w, _ := setupWorker(t)
	w.MCPTools = func(context.Context) ([]actool.CoreTool, func(), error) {
		tools := make([]actool.CoreTool, 0, 25)
		for i := range 25 {
			tools = append(tools, actool.Build(actool.Spec{
				Name: fmt.Sprintf("mcp__bughunter__tool_%02d", i), Description: strings.Repeat("x", 3<<10),
				Schema: map[string]any{"type": "object"},
			}))
		}
		return tools, nil, nil
	}
	w.NativeTools = func(context.Context, int64) ([]actool.CoreTool, func(), error) {
		tools := make([]actool.CoreTool, 0, len(externalNativeNames))
		for name := range externalNativeNames {
			tools = append(tools, actool.Build(actool.Spec{Name: name, Description: "task read", Schema: map[string]any{"type": "object"}}))
		}
		return tools, nil, nil
	}
	raw := f.req(200, f.token, "GET", api+f.work+"/tools?"+f.query+fmt.Sprintf("&intent_id=%d", f.intent), "")
	var catalog struct {
		Tools        []toolSpec `json:"tools"`
		OmittedCount int        `json:"omitted_count"`
		Truncated    bool       `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(raw), &catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog.Tools) != 3+25+len(externalNativeNames) || catalog.OmittedCount != 0 || catalog.Truncated || len(raw) <= 32<<10 {
		t.Fatalf("25 MCP + native tools + 3 builtins not all visible: count=%d omitted=%d truncated=%v bytes=%d", len(catalog.Tools), catalog.OmittedCount, catalog.Truncated, len(raw))
	}
	seen := make(map[string]bool, len(catalog.Tools))
	for _, tool := range catalog.Tools {
		seen[tool.Name] = true
	}
	for name := range externalNativeNames {
		if !seen[name] {
			t.Fatalf("native tool %s was omitted", name)
		}
	}
	for i := range 25 {
		if name := fmt.Sprintf("mcp__bughunter__tool_%02d", i); !seen[name] {
			t.Fatalf("MCP tool %s was omitted", name)
		}
	}
}

func TestExternalCatalogReportsOmittedTools(t *testing.T) {
	f, w, _ := setupWorker(t)
	w.MCPTools = func(context.Context) ([]actool.CoreTool, func(), error) {
		tools := make([]actool.CoreTool, 0, 70)
		for i := range 70 {
			desc := "small"
			if i == 0 {
				desc = strings.Repeat("x", 9<<10)
			}
			tools = append(tools, actool.Build(actool.Spec{
				Name: fmt.Sprintf("mcp__fixture__tool_%02d", i), Description: desc,
				Schema: map[string]any{"type": "object"},
			}))
		}
		return tools, nil, nil
	}
	raw := f.req(200, f.token, "GET", api+f.work+"/tools?"+f.query+fmt.Sprintf("&intent_id=%d", f.intent), "")
	var catalog struct {
		Tools        []toolSpec `json:"tools"`
		OmittedCount int        `json:"omitted_count"`
		OmittedNames []string   `json:"omitted_names"`
		Truncated    bool       `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(raw), &catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog.Tools) != maxCatalogTools || catalog.OmittedCount != 9 || !catalog.Truncated ||
		len(catalog.OmittedNames) != 9 || catalog.OmittedNames[0] != "mcp__fixture__tool_00" || len(raw) > maxCatalogBytes+2<<10 {
		t.Fatalf("omissions were silent or unbounded: count=%d omitted=%d names=%v truncated=%v bytes=%d", len(catalog.Tools), catalog.OmittedCount, catalog.OmittedNames, catalog.Truncated, len(raw))
	}
}
