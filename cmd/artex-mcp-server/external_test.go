package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testToken = "scoped-token-123"

func TestCatalogDescribesObservedEffects(t *testing.T) {
	external := newExternalServer(fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s", r.URL)
	}))
	byName := make(map[string]mcpTool)
	for _, tool := range external.tools {
		byName[tool.Name] = tool
	}
	heartbeat := byName["artex_external_controller_heartbeat"]
	if !heartbeat.Annotations.ReadOnlyHint || heartbeat.Annotations.DestructiveHint {
		t.Fatalf("heartbeat reads without renewing: %#v", heartbeat.Annotations)
	}
	if !byName["artex_external_instruction_ack"].Annotations.DestructiveHint ||
		!byName["artex_external_call_submit"].Annotations.DestructiveHint {
		t.Fatal("mutating calls lost conservative hints")
	}
	for _, tc := range []struct{ name, text string }{
		{"artex_external_worker_open", "does not start a worker LLM"},
		{"artex_external_visual_state", "not the exploration graph or an artifact listing"},
		{"artex_external_preflight", "Does not start services"},
	} {
		if !strings.Contains(byName[tc.name].Description, tc.text) {
			t.Fatalf("misleading %s description: %q", tc.name, byName[tc.name].Description)
		}
	}
	legacy := newMCPServer(external.client)
	for _, tool := range legacy.tools {
		if tool.Name == "artex_create_task" && !strings.Contains(tool.Description, "internally controlled") {
			t.Fatalf("legacy task creation hides control mode: %q", tool.Description)
		}
	}
}

func rpc(t *testing.T, s *mcpServer, method string, params string) json.RawMessage {
	t.Helper()
	line := fmt.Sprintf(`{"jsonrpc":"2.0","id":"test","method":%q,"params":%s}`, method, params)
	var out bytes.Buffer
	if err := s.serve(t.Context(), strings.NewReader(line+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var response struct {
		ID     string          `json:"id"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(out.Bytes(), &response); err != nil || response.ID != "test" || response.Result == nil || strings.Contains(out.String(), testToken) {
		t.Fatalf("bad RPC response: %s (%v)", out.String(), err)
	}
	return response.Result
}

func toolResult(t *testing.T, s *mcpServer, name, args string, wantError bool) string {
	t.Helper()
	params := fmt.Sprintf(`{"name":%q,"arguments":%s}`, name, args)
	raw := rpc(t, s, "tools/call", params)
	var result struct {
		Content []struct{ Type, Text string }
		IsError bool
	}
	if err := json.Unmarshal(raw, &result); err != nil || result.IsError != wantError || len(result.Content) != 1 || result.Content[0].Type != "text" {
		t.Fatalf("%s: unexpected result %s (%v)", name, raw, err)
	}
	data := result.Content[0].Text
	if !wantError && (!json.Valid([]byte(data)) || !strings.HasPrefix(data, `{"untrusted_data":`)) {
		t.Fatalf("%s: missing data boundary %s", name, data)
	}
	return data
}

func TestExternalInvalidRequestsNeverReachHTTP(t *testing.T) {
	s := newExternalServer(fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s", r.URL)
	}))
	for _, id := range []string{`"../2"`, `" 1"`, `"+1"`, `"0"`, `"-1"`, `"01"`, `"9223372036854775808"`, `"1.5"`, `null`, `true`, `{}`} {
		toolResult(t, s, "artex_external_controller_attach", `{"task_id":`+id+`,"harness":"fixture","session_id":"demo"}`, true)
	}
	for _, input := range []string{
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"artex_external_preflight"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	} {
		var out bytes.Buffer
		if err := s.serve(t.Context(), strings.NewReader(input), &out); err != nil || out.Len() != 0 {
			t.Fatalf("notification: %v %v", out.String(), err)
		}
	}
	for _, id := range []string{"null", "[]", "{}", "1.5"} {
		var out bytes.Buffer
		input := `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"artex_external_preflight"}}`
		if err := s.serve(t.Context(), strings.NewReader(input), &out); err != nil || !strings.Contains(out.String(), "-32600") {
			t.Fatalf("invalid id: %v %v", out.String(), err)
		}
	}
	toolResult(t, s, "artex_create_task", `{"description":"x","goal":"y"}`, true)
	toolResult(t, s, "artex_external_preflight", `{"token":"secret"}`, true)
	toolResult(t, s, "artex_external_preflight", `{"x":"`+strings.Repeat("a", 64<<10)+`"}`, true)
	toolResult(t, s, "artex_external_preflight", "null", true)
	toolResult(t, s, "artex_external_decide_approval", "{}", true)
	toolResult(t, s, "artex_external_task_create", createArgs, true)
	toolResult(t, s, "artex_external_task_transition", `{`+leaseFields+`,"action":"pause","reason":"review"}`, true)
}

func TestExternalRejectsAmbiguousRPCFields(t *testing.T) {
	s := newExternalServer(fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("ambiguous envelope reached HTTP: %s", r.URL)
	}))
	for _, tc := range []struct{ input, want string }{
		{`{"jsonrpc":"2.0","ID":1,"method":"tools/call","params":{"name":"artex_external_preflight","arguments":{}}}`, `-32600`},
		{`{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/call","params":{"name":"artex_external_preflight","arguments":{}}}`, `-32600`},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"artex_external_preflight","arguments":{},"arguments":{"task_id":"7"}}}`, `-32602`},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"artex_external_preflight","arguments":{}}}`, `-32602`},
	} {
		var out bytes.Buffer
		if err := s.serve(t.Context(), strings.NewReader(tc.input+"\n"), &out); err != nil || !strings.Contains(out.String(), tc.want) {
			t.Errorf("ambiguous RPC: %s (%v), want %s", out.String(), err, tc.want)
		}
	}
}

func TestExternalResponseBoundaries(t *testing.T) {
	for _, tt := range []struct {
		name       string
		code       int
		body, want string
	}{
		{"redacted", 200, `{"echo":"scoped-\u0074oken-123","nested":[{"access_token":"other","auth":"Bearer other"}],"n":9223372036854775807}`, "9223372036854775807"},
		{"redirect", 307, "other", "redirect"},
		{"forbidden", 403, "other", "HTTP 403"},
		{"oversize", 200, strings.Repeat("z", maxHTTPBodyBytes+1), "512 KiB"},
		{"invalid", 200, "other", "invalid ARTEX JSON"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			s := newExternalServer(fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) > 1 {
					t.Error("unexpected retry/redirect")
				}
				if tt.code == 307 {
					w.Header().Set("Location", "https://elsewhere.invalid")
				}
				w.WriteHeader(tt.code)
				io.WriteString(w, tt.body)
			}))
			got := toolResult(t, s, "artex_external_task_state", `{`+leaseFields+`}`, tt.name != "redacted")
			if !strings.Contains(got, tt.want) || strings.Contains(got, "other") || calls.Load() != 1 {
				t.Errorf("unsafe or missing result: %q", got)
			}
		})
	}
}

func TestExternalStdioResponsiveDuringSlowRequest(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	s := newExternalServer(fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.Context().Deadline(); !ok {
			t.Error("no HTTP deadline")
		}
		close(started)
		select {
		case <-release:
			io.WriteString(w, `{"ready":true}`)
		case <-r.Context().Done():
		}
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	in, send := io.Pipe()
	out, receive := io.Pipe()
	defer in.Close()
	defer out.Close()
	defer receive.Close()
	defer send.Close()
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, in, receive) }()
	go func() {
		fmt.Fprintln(send, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"artex_external_preflight"}}`)
		select {
		case <-started:
		case <-ctx.Done():
			return
		}
		fmt.Fprintln(send, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
		fmt.Fprintln(send, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
		send.Close()
	}()
	ids := make(chan string, 3)
	go func() {
		dec := json.NewDecoder(out)
		for range 3 {
			var r rpcResponse
			if dec.Decode(&r) != nil || r.Error != nil {
				return
			}
			ids <- string(r.ID)
		}
	}()
	for _, want := range []string{"2", "3", "1"} {
		if want == "1" {
			close(release)
		}
		select {
		case got := <-ids:
			if got != want {
				t.Fatalf("reply %s before %s", got, want)
			}
		case <-ctx.Done():
			t.Fatal("stdio blocked behind broker")
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

const (
	leaseFields  = `"task_id":"12","controller_id":"7","lease_epoch":"2"`
	workerFields = leaseFields + `,"intent_id":"3","worker_id":"4"`
	submission   = `{` + workerFields + `,"request_key":"demo/1+2","tool":"echo","arguments":{"message":"fixture"}}`
)

func TestExternalCatalogAndPanelFlow(t *testing.T) {
	const task = "/api/external/tasks/12"
	const worker = task + "/workers/4"
	const query = "controller_id=7&lease_epoch=2"
	const workerQuery = "controller_id=7&intent_id=3&lease_epoch=2"
	const leaseBody = `"controller_id":7,"lease_epoch":2`
	const ack = `{"acknowledged":true,"instruction_id":5}`
	const receipt = `{"call_id":6,"status":"pending_approval"}`
	const done = `{"call_id":6,"status":"succeeded","result":{"message":"fixture"},"evidence_id":"ev1"}`
	steps := []struct {
		name, args, method, path, body, response string
	}{
		{"preflight", "{}", "GET", "/api/health", "", `{"ok":true}`},
		{"preflight_ready", "", "GET", "/api/ready", "", `{"ready":true}`},
		{"preflight_panel", "", "GET", "/", "", `<html>ARTEX</html>`},
		{"controller_attach", `{"task_id":"12","harness":"fixture","session_id":"main","model":"test"}`, "POST", task + "/controllers", `{"harness":"fixture","model":"test","session_id":"main"}`, `{` + leaseBody + `}`},
		{"task_state", `{` + leaseFields + `}`, "GET", task + "/state?" + query, "", `{"capacity":1,"target_gate":true,"turbo":false}`},
		{"instructions_poll", `{` + leaseFields + `,"cursor":0,"limit":2}`, "GET", task + "/instructions?controller_id=7&cursor=0&lease_epoch=2&limit=2", "", `{"instructions":[{"instruction_id":5,"text":"review"}],"next_cursor":1}`},
		{"instruction_ack", `{` + leaseFields + `,"instruction_id":"5"}`, "POST", task + "/instructions/5/ack", `{` + leaseBody + `}`, ack},
		{"instruction_ack", `{` + leaseFields + `,"instruction_id":"5"}`, "POST", task + "/instructions/5/ack", `{` + leaseBody + `}`, ack},
		{"intent_create", `{` + leaseFields + `,"session_id":"child","purpose":"review","target":"fixture.invalid"}`, "POST", task + "/intents", `{"controller_id":7,"lease_epoch":2,"purpose":"review","session_id":"child","target":"fixture.invalid"}`, `{"intent_id":3}`},
		{"worker_open", `{` + leaseFields + `,"intent_id":"3","session_id":"child"}`, "POST", task + "/workers", `{"controller_id":7,"intent_id":3,"lease_epoch":2,"session_id":"child"}`, `{"worker_id":4}`},
		{"worker_tools", `{` + workerFields + `}`, "GET", worker + "/tools?" + workerQuery, "", `{"tools":[{"inputSchema":{"type":"object"},"name":"echo"}]}`},
		{"call_submit", submission, "POST", worker + "/calls", `{"arguments":{"message":"fixture"},"controller_id":7,"intent_id":3,"lease_epoch":2,"request_key":"demo/1+2","tool":"echo"}`, receipt},
		{"call_status", `{` + workerFields + `,"request_key":"demo/1+2"}`, "GET", worker + "/calls/status?" + workerQuery + "&request_key=demo%2F1%2B2", "", receipt},
		{"call_status", `{` + workerFields + `,"call_id":"6"}`, "GET", worker + "/calls/status?call_id=6&" + workerQuery, "", done},
		{"activity", `{` + leaseFields + `,"cursor":1}`, "GET", task + "/activity?controller_id=7&cursor=1&lease_epoch=2", "", `{"events":[{"call_id":6,"worker_id":4}],"next_cursor":2}`},
		{"visual_state", `{` + leaseFields + `}`, "GET", task + "/activity?" + query, "", `{"events":[{"cursor":1,"worker_id":4},{"cursor":2,"call_id":6,"kind":"unsafe"}],"next_cursor":2}`},
		{"controller_detach", `{` + leaseFields + `}`, "POST", task + "/controllers/7/detach", `{"lease_epoch":2}`, `{"released":true}`},
	}
	var index int
	s := newExternalServer(fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) {
		if index >= len(steps) {
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(400)
			return
		}
		want := steps[index]
		index++
		auth := "Bearer " + testToken
		if want.name == "preflight" || want.name == "preflight_ready" || want.name == "preflight_panel" {
			auth = ""
		}
		if r.Header.Get("Authorization") != auth || r.URL.RequestURI() != want.path || r.Method != want.method {
			t.Errorf("%s: got %s %s or invalid auth, want %s %s", want.name, r.Method, r.URL.RequestURI(), want.method, want.path)
		}
		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(r.Body)
		}
		if string(body) != want.body {
			t.Errorf("%s: body %s, want %s", want.name, body, want.body)
		}
		if want.name == "call_submit" {
			w.WriteHeader(http.StatusAccepted)
		}
		if want.name == "preflight_panel" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		io.WriteString(w, want.response)
	}))
	init := rpc(t, s, "initialize", `{"protocolVersion":"2099-01-01"}`)
	if !bytes.Contains(init, []byte(`"protocolVersion":"2024-11-05"`)) {
		t.Fatal(string(init))
	}
	before := rpc(t, s, "tools/list", "{}")
	var catalog struct{ Tools []mcpTool }
	if err := json.Unmarshal(before, &catalog); err != nil {
		t.Fatal(err)
	}
	names := strings.Fields("preflight controller_attach controller_heartbeat controller_detach task_state intent_create intent_transition worker_open worker_close worker_tools call_submit call_status call_cancel instructions_poll instruction_ack activity visual_state")
	if len(catalog.Tools) != len(names) {
		t.Fatalf("got %d tools", len(catalog.Tools))
	}
	for i, tool := range catalog.Tools {
		if tool.Name != "artex_external_"+names[i] || tool.InputSchema["additionalProperties"] != false {
			t.Fatalf("unexpected tool %#v", tool)
		}
	}
	for _, step := range steps {
		if step.name == "preflight_ready" || step.name == "preflight_panel" {
			continue
		}
		got := toolResult(t, s, "artex_external_"+step.name, step.args, false)
		var result struct {
			Data    json.RawMessage `json:"untrusted_data"`
			Adapter struct {
				PanelURL string `json:"panel_url"`
			} `json:"adapter"`
		}
		if err := json.Unmarshal([]byte(got), &result); err != nil {
			t.Fatal(err)
		}
		if step.name == "preflight" {
			var p struct {
				API                 string `json:"api"`
				PostgreSQL          string `json:"postgresql"`
				SandboxRunner       string `json:"sandbox_runner"`
				PanelHTTP           string `json:"panel_http"`
				PanelURL            string `json:"panel_url"`
				NextAction          string `json:"next_action"`
				PanelVerified       bool   `json:"panel_verified"`
				MCPCanStartServices bool   `json:"mcp_can_start_services"`
			}
			if err := json.Unmarshal(result.Data, &p); err != nil || p.API != "healthy" || p.PostgreSQL != "ready" || p.SandboxRunner != "unknown" || p.PanelHTTP != "html_served" || p.PanelURL != "https://artex.invalid" || p.PanelVerified || p.MCPCanStartServices || p.NextAction != "attach_controller_then_check_worker" {
				t.Fatalf("bad preflight: %s (%v)", got, err)
			}
			continue
		}
		if step.name == "controller_attach" && result.Adapter.PanelURL != "https://artex.invalid/function/tasks/detail?id=12" {
			t.Fatalf("missing early task panel URL: %s", got)
		}
		if step.name == "visual_state" {
			var v struct {
				Mermaid string
				Panel   string `json:"panel_url"`
				Next    int    `json:"next_cursor"`
				Graph   []struct {
					Kind string
					ID   int
				}
				Timeline []struct{ Kind string }
			}
			if err := json.Unmarshal(result.Data, &v); err != nil || v.Next != 2 || len(v.Graph) != 2 || v.Graph[1].ID != 6 || len(v.Timeline) != 2 || v.Timeline[1].Kind != "unsafe" || strings.Contains(v.Mermaid, "unsafe") || !strings.Contains(v.Mermaid, "e2 --- call6") || v.Panel != "https://artex.invalid/function/tasks/detail?id=12" {
				t.Fatalf("bad visualization: %s", got)
			}
			continue
		}
		var actual, expected any
		if json.Unmarshal(result.Data, &actual) != nil || json.Unmarshal([]byte(step.response), &expected) != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatalf("%s: got %s, want %s", step.name, got, step.response)
		}
		if step.name == "worker_tools" || step.name == "controller_detach" {
			if after := rpc(t, s, "tools/list", "{}"); !bytes.Equal(before, after) {
				t.Fatal("catalog changed")
			}
		}
	}
	if index != len(steps) {
		t.Errorf("got %d requests", index)
	}
}

func TestExternalMissingReceiptNoRetry(t *testing.T) {
	for _, response := range []string{`{}`, `{"call_id":"../oops","status":"pending_approval"}`, `{"call_id":6}`, `{"call_id":`} {
		var calls int
		s := newExternalServer(fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) {
			calls++
			io.WriteString(w, response)
		}))
		got := toolResult(t, s, "artex_external_call_submit", submission, true)
		if !strings.Contains(got, "request_key") || calls != 1 {
			t.Fatalf("unexpected reconciliation %q, requests %d", got, calls)
		}
	}
}

func TestExternalRejectInvalidFields(t *testing.T) {
	s := newExternalServer(fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) { t.Errorf("unexpected request %s", r.URL) }))
	for _, tt := range []struct{ name, args string }{
		{"instructions_poll", `{` + leaseFields + `,"cursor":-1}`},
		{"activity", `{` + leaseFields + `,"limit":101}`},
		{"activity", `{` + leaseFields + `,"limit":1.1}`},
		{"instruction_ack", `{` + leaseFields + `,"instruction_id":"../../1"}`},
		{"worker_tools", strings.Replace(`{`+workerFields+`}`, `"4"`, `"1?q"`, 1)},
		{"call_status", `{` + workerFields + `}`},
		{"call_status", `{` + workerFields + `,"call_id":"1","request_key":"key"}`},
		{"call_submit", strings.Replace(submission, `"tool":"echo"`, `"tool":"bad?name"`, 1)},
		{"call_submit", strings.Replace(submission, `"message":`, `"message":"extra","message":`, 1)},
		{"call_submit", strings.Replace(submission, `"task_id":`, `"task_id":"1","task_id":`, 1)},
		{"call_submit", strings.Replace(submission, `"arguments":{"message":"fixture"}`, `"arguments":[]`, 1)},
		{"call_submit", strings.Replace(submission, `"arguments":{"message":"fixture"}`, `"arguments":null`, 1)},
		{"call_submit", strings.Replace(submission, "fixture", strings.Repeat("x", 12<<10), 1)},
		{"call_submit", strings.Replace(submission, `"7"`, `"0"`, 1)},
		{"call_submit", strings.Replace(submission, `"2"`, `null`, 1)},
	} {
		toolResult(t, s, "artex_external_"+tt.name, tt.args, true)
	}
}

func TestExternalCuratedWorkerCalls(t *testing.T) {
	for _, tc := range []struct {
		name, arguments string
	}{
		{"knowledge_lookup", `{"source":"cwe","query":"CWE-79","limit":3}`},
		{"lease_status", `{"host":"lab.invalid"}`},
		{"task_brief", `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			s := newExternalServer(fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != http.MethodPost || r.URL.Path != "/api/external/tasks/12/workers/4/calls" || r.Header.Get("Authorization") != "Bearer "+testToken {
					t.Fatalf("unexpected worker route or credential: %s %s", r.Method, r.URL.Path)
				}
				var body map[string]json.RawMessage
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil || string(body["tool"]) != `"`+tc.name+`"` {
					t.Fatalf("unexpected tool body: %v %v", body, err)
				}
				var want, got any
				if json.Unmarshal([]byte(tc.arguments), &want) != nil || json.Unmarshal(body["arguments"], &got) != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("worker arguments changed: %v", got)
				}
				w.WriteHeader(http.StatusAccepted)
				io.WriteString(w, `{"call_id":6,"status":"pending_approval"}`)
			}))
			args := `{` + workerFields + `,"request_key":"curated-1","tool":"` + tc.name + `","arguments":` + tc.arguments + `}`
			toolResult(t, s, "artex_external_call_submit", args, false)
			if calls != 1 {
				t.Fatalf("calls = %d, want 1", calls)
			}
		})
	}
}

func TestExternalCredentialSelectsSeparateCatalog(t *testing.T) {
	t.Setenv("ARTEX_URL", "https://artex.invalid")
	t.Setenv("ARTEX_TOKEN", "operator")
	t.Setenv("ARTEX_EXTERNAL_MODE", "1")
	t.Setenv("ARTEX_EXTERNAL_TOKEN", testToken)
	s, err := configuredServer()
	if err != nil || s.external == nil || s.client.token != testToken {
		t.Fatal("scoped credential was not selected")
	}
	t.Setenv("ARTEX_EXTERNAL_TOKEN", "")
	if _, err := configuredServer(); err == nil {
		t.Fatal("fell back to operator token")
	}
}

func TestExternalLifecycleRoutes(t *testing.T) {
	const base = "/api/external/tasks/12"
	for _, tc := range []struct{ name, args, path, body string }{
		{"controller_heartbeat", `{` + leaseFields + `}`, base + "/controllers/7/heartbeat", `{"lease_epoch":2}`},
		{"intent_transition", `{` + leaseFields + `,"intent_id":"3","action":"complete","reason":"review"}`, base + "/intents/3/transition", `{"action":"complete","controller_id":7,"lease_epoch":2,"reason":"review"}`},
		{"worker_close", `{` + workerFields + `,"reason":"review"}`, base + "/workers/4/close", `{"controller_id":7,"intent_id":3,"lease_epoch":2,"reason":"review"}`},
		{"call_cancel", `{` + workerFields + `,"call_id":"6","reason":"review"}`, base + "/workers/4/calls/6/cancel", `{"controller_id":7,"intent_id":3,"lease_epoch":2,"reason":"review"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method != "POST" || r.URL.RequestURI() != tc.path || string(body) != tc.body {
					t.Errorf("bad request: %s %s %s", r.Method, r.URL, body)
				}
				io.WriteString(w, `{"ok":true}`)
			})
			toolResult(t, newExternalServer(c), "artex_external_"+tc.name, tc.args, false)
		})
	}
}
