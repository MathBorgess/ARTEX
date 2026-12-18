package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	operatorToken = "operator-session-fixture"
	issuedToken   = "artex_ext_OneTimeFixture"
	createGoal    = "Review the saved fixture for lab.invalid offline and record whether it contains the expected label."
	createArgs    = `{"name":"demo","target":"lab.invalid","scope":["lab.invalid","other.invalid"],"goal":"` + createGoal + `"}`
	attachArgs    = `{"task_id":"12","harness":"fixture","session_id":"main"}`
	createdTask   = `{"id":"12","control_mode":"external","target_gate":true,"turbo":false,"sandbox_required":true}`
	issued        = `{"token":"` + issuedToken + `","expires_at":"2099-01-01T00:00:00Z"}`
)

func configureOperator(t *testing.T) {
	t.Helper()
	t.Setenv("ARTEX_URL", "https://artex.invalid")
	t.Setenv("ARTEX_EXTERNAL_MODE", "1")
	t.Setenv("ARTEX_TOKEN", operatorToken)
	t.Setenv("ARTEX_EXTERNAL_TOKEN", "")
	if err := os.Unsetenv("ARTEX_EXTERNAL_TOKEN"); err != nil {
		t.Fatal(err)
	}
}

func TestBootstrapStdio(t *testing.T) {
	configureOperator(t)
	s, err := configuredServer()
	if err != nil {
		t.Fatal(err)
	}
	const createBody = `{"name":"demo","description":"lab.invalid","goal":"` + createGoal + `",
		"control_mode":"external","target_gate":true,"turbo":false,"intercept_rules":[
		{"enabled":true,"action":"allow","kind":"exact_domain","pattern":"lab.invalid"},
		{"enabled":true,"action":"allow","kind":"exact_domain","pattern":"other.invalid"}]}`
	const broker = "/api/external/tasks/12"
	steps := []struct {
		route, token, body, reply string
		status                    int
	}{
		{"GET /api/health", "", "", `{"ok":true}`, 200},
		{"GET /api/ready", "", "", `{"ready":true}`, 200},
		{"GET /", "", "", `<html>ARTEX</html>`, 200},
		{"GET /api/external/capabilities", operatorToken, "", `{"control_mode":"external","broker_protocol":1}`, 200},
		{"POST /api/tasks", operatorToken, createBody, createdTask[:len(createdTask)-1] + `,"private":"` + operatorToken + `"}`, 201},
		{"POST /api/tasks/12/external/credentials", operatorToken, "{}", issued, 200},
		{"POST " + broker + "/controllers", issuedToken, `{"harness":"fixture","session_id":"main"}`, `{"controller_id":7,"lease_epoch":2,"nested":["artex_ext_One\u0054imeFixture","` + operatorToken + `"]}`, 200},
		{"GET " + broker + "/state?controller_id=7&lease_epoch=2", issuedToken, "", `{"error":"` + issuedToken + `"}`, 403},
		{"POST " + broker + "/controllers/7/detach", issuedToken, `{"lease_epoch":2}`, `{"revoked":true}`, 200},
	}
	next := 0
	s.client.http.Transport = fakeHTTP{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if next >= len(steps) {
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(500)
			return
		}
		step := steps[next]
		next++
		auth := ""
		if step.token != "" {
			auth = "Bearer " + step.token
		}
		if r.Method+" "+r.URL.RequestURI() != step.route || r.Header.Get("Authorization") != auth {
			t.Errorf("wrong route or credential at step %d", next)
		}
		if step.body != "" {
			var got, want any
			if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&got) != nil || json.Unmarshal([]byte(step.body), &want) != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("wrong payload at step %d", next)
			}
		} else if r.Body != nil {
			t.Error("unexpected body")
		}
		if step.route == "GET /" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		w.WriteHeader(step.status)
		io.WriteString(w, step.reply)
	})}

	// Keep one stdio connection open. Wait for the create receipt before attach.
	in, send := io.Pipe()
	out, receive := io.Pipe()
	defer in.Close()
	defer send.Close()
	defer out.Close()
	defer receive.Close()
	done := make(chan error, 1)
	go func() {
		done <- s.serve(t.Context(), in, receive)
		receive.Close()
	}()
	dec := json.NewDecoder(out)
	call := func(id int, method, params string) string {
		t.Helper()
		if _, err := fmt.Fprintf(send, "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":%q,\"params\":%s}\n", id, method, params); err != nil {
			t.Fatal(err)
		}
		var resp struct {
			ID     int
			Result json.RawMessage
		}
		if err := dec.Decode(&resp); err != nil || resp.ID != id || resp.Result == nil {
			t.Fatalf("bad reply to request %d: %v", id, err)
		}
		for _, secret := range []string{operatorToken, issuedToken, "OneTimeFixture", "expires_at"} {
			if bytes.Contains(resp.Result, []byte(secret)) {
				t.Fatalf("credential data escaped on request %d", id)
			}
		}
		return string(resp.Result)
	}
	before := call(1, "tools/list", "{}")
	if !strings.Contains(before, "artex_external_task_create") || strings.Contains(before, "artex_create_task") || strings.Contains(before, "task_transition") {
		t.Fatal("incorrect bootstrap catalog")
	}
	for i, tc := range []struct {
		name, args, want string
		failure          bool
	}{
		{"preflight", "{}", `"postgresql":"ready"`, false},
		{"controller_attach", attachArgs, "no scoped credential", true},
		{"task_create", createArgs, `"task_id":"12","control_mode":"external","paired":true`, false},
		{"controller_attach", strings.Replace(attachArgs, "12", "13", 1), "no scoped credential", true},
		{"controller_attach", attachArgs, `"controller_id":7`, false},
		{"task_state", "{" + leaseFields + "}", "HTTP 403", true},
		{"controller_detach", "{" + leaseFields + "}", "revoked", false},
		{"controller_attach", attachArgs, "no scoped credential", true},
	} {
		params := fmt.Sprintf(`{"name":"artex_external_%s","arguments":%s}`, tc.name, tc.args)
		result := call(i+2, "tools/call", params)
		var got struct {
			IsError bool
			Content []struct{ Text string }
		}
		if json.Unmarshal([]byte(result), &got) != nil || got.IsError != tc.failure || len(got.Content) != 1 || !strings.Contains(got.Content[0].Text, tc.want) {
			t.Fatalf("unexpected %s result: %s", tc.name, result)
		}
	}
	if call(10, "tools/list", "{}") != before {
		t.Fatal("catalog changed")
	}
	send.Close()
	if err := <-done; err != nil || next != len(steps) {
		t.Fatalf("serve: %v, %d requests", err, next)
	}
}

func TestBootstrapFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name, created, reply string
		status               int
	}{
		{"bad id", strings.Replace(createdTask, "12", "../12", 1), "", 0},
		{"duplicate id", `{"id":"99",` + createdTask[1:], "", 0},
		{"aliased id", `{"ID":"99",` + createdTask[1:], "", 0},
		{"internal", strings.Replace(createdTask, "external", "internal", 1), "", 0},
		{"unsafe", strings.Replace(createdTask, "false", "true", 1), "", 0},
		{"missing posture", `{"id":"12","control_mode":"external"}`, "", 0},
		{"no password session", createdTask, issued, 403},
		{"redirect", createdTask, issued, 307},
		{"bad response", createdTask, issued + "!", 200},
		{"duplicate token", createdTask, `{"token":"different",` + issued[1:], 200},
		{"no token", createdTask, `{"expires_at":"2099-01-01T00:00:00Z"}`, 200},
		{"wrong credential", createdTask, strings.Replace(issued, issuedToken, operatorToken, 1), 200},
		{"expired", createdTask, strings.Replace(issued, "2099", "2000", 1), 200},
		{"missing expiry", createdTask, `{"token":"` + issuedToken + `"}`, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			s := newBootstrapServer(fakeClient(t, operatorToken, func(w http.ResponseWriter, r *http.Request) {
				calls++
				switch {
				case calls == 1 && r.Method == http.MethodGet && r.URL.Path == "/api/external/capabilities":
					io.WriteString(w, `{"control_mode":"external","broker_protocol":1}`)
				case calls == 2 && r.URL.Path == "/api/tasks":
					w.WriteHeader(201)
					io.WriteString(w, tc.created)
				case calls == 3 && tc.status != 0 && r.URL.Path == "/api/tasks/12/external/credentials":
					w.WriteHeader(tc.status)
					io.WriteString(w, tc.reply)
				default:
					t.Error("unexpected HTTP request or retry")
				}
			}))
			got := toolResult(t, s, "artex_external_task_create", createArgs, true)
			if strings.Contains(got, issuedToken) || strings.Contains(got, operatorToken) {
				t.Fatal("secret in failure response")
			}
			if tc.status != 0 && (calls != 3 || !strings.Contains(got, "task 12 created but not paired")) {
				t.Fatal("missing partial failure notice")
			}
			toolResult(t, s, "artex_external_controller_attach", attachArgs, true)
		})
	}
}

func TestBootstrapRequiresExplicitScope(t *testing.T) {
	s := newBootstrapServer(fakeClient(t, operatorToken, func(http.ResponseWriter, *http.Request) {
		t.Error("invalid scope reached HTTP")
	}))
	for _, entry := range []string{"", "some text", "https://lab.invalid", "lab.invalid/path", "*.invalid", " lab.invalid", "lab.invalid.", "lab.invalid:443", "lab..invalid", "LAB.invalid", "-lab.invalid", "localhost", "127.0.0.1", "192.0.2.0/24", "::1", "lab.invalid", strings.Repeat("x", 64) + ".invalid"} {
		toolResult(t, s, "artex_external_task_create", strings.Replace(createArgs, "other.invalid", entry, 1), true)
	}
	for _, args := range []string{
		strings.Replace(createArgs, "lab.invalid", "outside.invalid", 1),
		`{"goal":"review lab.invalid","target":"lab.invalid","scope":[]}`,
		createArgs[:len(createArgs)-1] + `,"turbo":true}`,
		createArgs[:len(createArgs)-1] + `,"task_id":"99"}`,
		createArgs[:len(createArgs)-1] + `,"intercept_rules":[]}`,
	} {
		toolResult(t, s, "artex_external_task_create", args, true)
	}
}

func TestBootstrapRejectsOldServerBeforeCreatingTask(t *testing.T) {
	for _, reply := range []string{"", `{"control_mode":"internal","broker_protocol":1}`, `{"control_mode":"external","broker_protocol":2}`} {
		calls := 0
		s := newBootstrapServer(fakeClient(t, operatorToken, func(w http.ResponseWriter, r *http.Request) {
			calls++
			if r.Method != http.MethodGet || r.URL.Path != "/api/external/capabilities" {
				t.Errorf("unexpected mutating request: %s %s", r.Method, r.URL.Path)
			}
			if reply == "" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			io.WriteString(w, reply)
		}))
		toolResult(t, s, "artex_external_task_create", createArgs, true)
		if calls != 1 {
			t.Errorf("preflight calls = %d, want 1", calls)
		}
	}
}

func TestBootstrapConfig(t *testing.T) {
	configureOperator(t)
	t.Setenv("ARTEX_EXTERNAL_MODE", "")
	s, err := configuredServer()
	if err != nil || s.external != nil || s.client.token != operatorToken {
		t.Fatal("legacy operator mode changed")
	}
	t.Setenv("ARTEX_EXTERNAL_MODE", "typo")
	if _, err := configuredServer(); err == nil {
		t.Fatal("invalid mode accepted")
	}
	t.Setenv("ARTEX_EXTERNAL_MODE", "1")
	t.Setenv("ARTEX_TOKEN", " ")
	if _, err := configuredServer(); err == nil {
		t.Fatal("missing operator accepted")
	}
	t.Setenv("ARTEX_TOKEN", issuedToken)
	s, err = configuredServer()
	if err != nil || s.external == nil || s.pairings != nil || s.client.token != issuedToken {
		t.Fatal("preissued credential treated as operator")
	}
}

func TestPairingsAreTaskBound(t *testing.T) {
	p := &taskPairings{byTask: make(map[string]credential)}
	p.store("1", credential{"one", time.Now().Add(time.Hour)})
	p.store("2", credential{"two", time.Now().Add(time.Hour)})
	p.store("3", credential{"expired", time.Now().Add(-time.Hour)})
	if p.token("1") != "one" || p.token("2") != "two" || p.token("3") != "" || p.token("4") != "" {
		t.Fatal("wrong task credential")
	}
}
