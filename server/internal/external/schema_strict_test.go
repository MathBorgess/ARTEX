package external

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

func TestStrictToolSchemaValidation(t *testing.T) {
	schema := map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": map[string]any{
			"target": map[string]any{"type": "string", "enum": []string{"lab.invalid"}, "maxLength": 32},
			"ports": map[string]any{"type": "array", "maxItems": 2, "items": map[string]any{
				"type": "integer", "minimum": 1, "maximum": 65535,
			}},
		},
		"required": []string{"target"},
	}
	for _, tc := range []struct {
		name, input string
		valid       bool
	}{
		{"valid", `{"target":"lab.invalid","ports":[80,443]}`, true},
		{"extra recursive", `{"target":"lab.invalid","recursive":true}`, false},
		{"missing required", `{"ports":[80]}`, false},
		{"wrong enum", `{"target":"other.invalid"}`, false},
		{"array bound", `{"target":"lab.invalid","ports":[80,443,8080]}`, false},
		{"numeric bound", `{"target":"lab.invalid","ports":[0]}`, false},
		{"trailing object", `{"target":"lab.invalid"} {}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateToolInput(schema, []byte(tc.input)); (err == nil) != tc.valid {
				t.Fatalf("validation=%v want valid=%t", err, tc.valid)
			}
		})
	}
	if err := supportedToolSchema(map[string]any{"type": "object", "$ref": "#/definitions/hidden"}); err == nil {
		t.Fatal("unsupported schema keyword admitted")
	}
	if err := supportedToolSchema(map[string]any{"type": "object", "properties": map[string]any{
		"hidden": map[string]any{"type": "object", "unevaluatedProperties": false},
	}}); err == nil {
		t.Fatal("unsupported nested schema keyword admitted")
	}
}

func TestStrictToolSchemaUsesExactNumbers(t *testing.T) {
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"value": map[string]any{"type": "integer", "maximum": json.Number("9007199254740992")},
	}, "required": []string{"value"}}
	if err := validateToolInput(schema, []byte(`{"value":9007199254740992}`)); err != nil {
		t.Fatalf("exact bound refused: %v", err)
	}
	if err := validateToolInput(schema, []byte(`{"value":9007199254740993}`)); err == nil {
		t.Fatal("integer above exact bound admitted through float rounding")
	}
}

func TestStrictSchemaSupportsAdmittedNativeTools(t *testing.T) {
	for _, tool := range agent.NewToolSet(nil, "worker").WorkerTools() {
		if !externalNativeNames[tool.Name()] && tool.Name() != knowledge && tool.Name() != leases {
			continue
		}
		if err := supportedToolSchema(tool.InputSchema()); err != nil {
			t.Errorf("%s: %v", tool.Name(), err)
		}
	}
	if err := supportedToolSchema(HTTPGetSchema()); err != nil {
		t.Errorf("http_get: %v", err)
	}
}

func TestExternalMCPExtraArgumentCannotReachRunner(t *testing.T) {
	f, worker, _ := setupWorker(t)
	const name = "mcp__fixture__inspect"
	schema := map[string]any{"type": "object", "additionalProperties": false,
		"properties": map[string]any{"target": map[string]any{"type": "string", "enum": []string{"lab.invalid"}}},
		"required":   []string{"target"}}
	var calls atomic.Int32
	worker.MCPTools = func(context.Context) ([]actool.CoreTool, func(), error) {
		return []actool.CoreTool{actool.Build(actool.Spec{
			Name: name, Schema: schema,
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				calls.Add(1)
				return actool.Text("called"), nil
			},
		})}, nil, nil
	}
	if got := f.post(400, f.work+"/calls", f.proposal(name, `{"target":"lab.invalid","recursive":true}`)); !strings.Contains(got, "invalid request") {
		t.Fatalf("invalid proposal not rejected: %s", got)
	}
	if calls.Load() != 0 {
		t.Fatal("invalid proposal reached MCP runner")
	}
	encoded, _ := json.Marshal(schema)
	b := New(context.Background(), nil, nil)
	b.LoadWorker = func(context.Context, int64, string) *Worker { return worker }
	input := []byte(`{"target":"lab.invalid","recursive":true}`)
	c := call{proposal: proposal{Tool: name}, Target: "lab.invalid", SchemaHash: digest(string(encoded))}
	if _, state := b.runWorker(context.Background(), 7, c, input, func(context.Context) bool { return true }, func(context.Context) bool { return true }); state != denied || calls.Load() != 0 {
		t.Fatalf("invalid input bypassed dispatch gate: state=%s calls=%d", state, calls.Load())
	}
}
