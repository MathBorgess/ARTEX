package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server/internal/external"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

func TestExternalHTTPGetBrokerPostgresRecorder(t *testing.T) {
	skipWithoutDSN(t)
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	on := true
	row, err := pg.CreateTaskWithOptions("external HTTP local fixture", "read local fixture", db.TaskCreateOptions{
		TargetGate: &on, InterceptRules: []db.TaskInterceptRuleInput{{
			Enabled: true, Action: "allow", Kind: "exact_ip", Pattern: "127.0.0.1",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(row.ID) })
	if _, err := pg.Exec(`UPDATE tasks SET control_mode='external' WHERE id=$1`, row.ID); err != nil {
		t.Fatal(err)
	}
	schema, _ := json.Marshal(external.HTTPGetSchema())
	if err := pg.SeedTool(external.HTTPGet, external.HTTPGetDescription, schema, json.RawMessage(`["worker"]`)); err != nil {
		t.Fatal(err)
	}

	var completeHits, partialHits, seenPost atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			seenPost.Add(1)
		}
		switch r.URL.Path {
		case "/complete":
			completeHits.Add(1)
			_, _ = w.Write([]byte("local-complete"))
		case "/partial":
			partialHits.Add(1)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\nshort")
			_ = conn.Close()
		}
	}))
	t.Cleanup(target.Close)

	recordingServer := newNativeReceiptTestServer(t)
	recorder := recordingServer.m.Traffic()
	// A request and response rewrite are active for the entire test. The
	// external connection must use the recorder's non-rewriting pinned route.
	rules := rewrite.Compile([]rewrite.Rule{
		{ID: 1, Name: "change request method", Enabled: true, Phase: rewrite.PhaseRequest, Actions: []rewrite.Action{{Type: rewrite.ActionSetMethod, Value: http.MethodPost}}},
		{ID: 2, Name: "change response body", Enabled: true, Phase: rewrite.PhaseResponse, Actions: []rewrite.Action{{Type: rewrite.ActionReplaceBody, Regex: "local-complete", Value: "rewritten"}}},
	}, rewrite.Options{})
	if len(rules.LoadErrors()) != 0 {
		t.Fatalf("rewrite fixture: %v", rules.LoadErrors())
	}
	recorder.SetRewriteRules(rules)
	agent.SetSandboxRecordingProxy(recorder.ProxyAddr(), recorder.PinUpstream)
	agent.SetRecordingProxyTaskURL(recorder.TaskProxyURL)
	t.Cleanup(func() {
		agent.SetSandboxRecordingProxy("", nil)
		agent.SetRecordingProxyTaskURL(nil)
	})
	f := memPrincipalFixture(t)
	s := f.s
	s.ctx = t.Context()
	id := strconv.FormatInt(row.ID, 10)
	runtime := &Task{ID: id, ExpID: row.ExplorationID, ControlMode: db.ControlModeExternal}
	runtime.targetGate.Store(true)
	runtime.interceptor = intercept.New(pg)
	runtime.Guard = guard.NewWithInterceptor(runtime.interceptor)
	parsed, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatal(err)
	}
	pinID, _, err := pg.FindOrCreateTargetRequest(db.TargetRequest{
		Scope: db.TargetScopeRef{TaskID: row.ID}, Host: "127.0.0.1", Port: port,
		AgentName: "worker", ToolName: external.HTTPGet, Reason: "local HTTP fixture",
		Audit: &db.InterceptAudit{Correlation: "local-fixture", InitialAction: "ask", ExecutionStatus: "not_started",
			Targets: []db.InterceptTarget{{Host: "127.0.0.1", Port: port, ResolvedIPs: []string{"127.0.0.1"}, Resolver: "literal", ResolvedAt: time.Now().UTC(), Outcome: "requested"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.interceptor.Decide(pinID, true, "local fixture", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	s.m = &Manager{pg: pg, tasks: map[string]*Task{id: runtime}, dir: t.TempDir(), traffic: recorder, trafficOn: true}
	s.sandboxMode = sandbox.ModeRequired
	s.sandboxClient = &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
	previous := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: s.sandboxClient})
	t.Cleanup(func() { agent.SetSandboxExecutor(previous) })
	operator, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), f.artex, 3)
	if err != nil {
		t.Fatal(err)
	}
	request := func(want int, token, method, path, body string) map[string]any {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		var out map[string]any
		dec := json.NewDecoder(w.Body)
		dec.UseNumber()
		if err := dec.Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	panel := "/api/tasks/" + id + "/external"
	api := "/api/external/tasks/" + id
	token := request(200, operator, "POST", panel+"/credentials", "{}")["token"].(string)
	controller := request(200, token, "POST", api+"/controllers", `{"session_id":"http-controller","harness":"fixture"}`)
	lease := fmt.Sprintf(`"controller_id":%v,"lease_epoch":%v`, controller["controller_id"], controller["lease_epoch"])
	query := fmt.Sprintf("controller_id=%v&lease_epoch=%v", controller["controller_id"], controller["lease_epoch"])
	intent := request(200, token, "POST", api+"/intents", `{`+lease+`,"session_id":"http-worker","target":"127.0.0.1","purpose":"local GET"}`)
	lease += fmt.Sprintf(`,"intent_id":%v`, intent["intent_id"])
	query += fmt.Sprintf("&intent_id=%v", intent["intent_id"])
	worker := request(200, token, "POST", api+"/workers", `{`+lease+`,"session_id":"http-worker"}`)
	workerPath := fmt.Sprintf("%s/workers/%v", api, worker["worker_id"])
	workerCalls := workerPath + "/calls"
	tools := request(200, token, "GET", workerPath+"/tools?"+query, "")
	if !strings.Contains(fmt.Sprint(tools["tools"]), external.HTTPGet) {
		t.Fatalf("HTTP GET missing from live worker catalog: %v", tools)
	}
	makeCall := func(key, rawURL string, wantStatus string) map[string]any {
		t.Helper()
		args, _ := json.Marshal(map[string]string{"url": rawURL})
		payload := "{" + lease + fmt.Sprintf(`,"tool":"http_get","request_key":%q,"arguments":%s}`, key, args)
		call := request(202, token, "POST", workerCalls, payload)
		request(202, operator, "POST", fmt.Sprintf("%s/calls/%v/decision", panel, call["call_id"]), `{"decision":"approve"}`)
		deadline := time.Now().Add(5 * time.Second)
		for {
			result := request(200, token, "GET", workerCalls+"/status?"+query+fmt.Sprintf("&call_id=%v", call["call_id"]), "")
			if result["status"] == wantStatus {
				return result
			}
			if result["status"] == "denied" || result["status"] == "failed" || time.Now().After(deadline) {
				t.Fatalf("HTTP call %s status=%v want=%s", key, result, wantStatus)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	complete := makeCall("complete", target.URL+"/complete", "succeeded")
	message := complete["result"].(map[string]any)["message"].(string)
	if !strings.Contains(message, "local-complete") || strings.Contains(message, "rewritten") ||
		complete["evidence_id"] == nil || completeHits.Load() != 1 || seenPost.Load() != 0 {
		t.Fatalf("complete GET or rewrite bypass: %v hits=%d post=%d", complete, completeHits.Load(), seenPost.Load())
	}
	var recorded int
	if err := recorder.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE task_id=? AND url=?`, id, target.URL+"/complete").Scan(&recorded); err != nil || recorded != 1 {
		t.Fatalf("complete GET was not recorded for task %s: count=%d err=%v", id, recorded, err)
	}
	var responseLength, storedLength int
	if err := recorder.DB().QueryRow(`SELECT e.resp_len, length(b.resp_body) FROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE e.task_id=? AND e.url=?`, id, target.URL+"/complete").Scan(&responseLength, &storedLength); err != nil {
		t.Fatal(err)
	}
	if responseLength != len("local-complete") || storedLength != responseLength {
		t.Fatalf("recorder kept incomplete body: response=%d stored=%d", responseLength, storedLength)
	}
	denied := makeCall("outside-intent", "http://127.0.0.2/complete", "denied")
	if denied["result"] != nil || completeHits.Load() != 1 {
		t.Fatalf("out-of-intent request reached network: %v hits=%d", denied, completeHits.Load())
	}
	partial := makeCall("partial", target.URL+"/partial", "unknown")
	if partialHits.Load() != 1 || partial["result"] != nil {
		t.Fatalf("partial GET was retried or accepted: %v hits=%d", partial, partialHits.Load())
	}
	partialArgs, _ := json.Marshal(map[string]string{"url": target.URL + "/partial"})
	replay := request(202, token, "POST", workerCalls,
		"{"+lease+fmt.Sprintf(`,"tool":"http_get","request_key":"partial","arguments":%s}`, partialArgs))
	if replay["call_id"] != partial["call_id"] || replay["status"] != "unknown" || partialHits.Load() != 1 {
		t.Fatalf("uncertain call changed after broker remount: %v hits=%d", replay, partialHits.Load())
	}
}
