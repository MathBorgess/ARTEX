package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server/internal/external"
)

func TestBrokerCredentialSeparation(t *testing.T) {
	f := memPrincipalFixture(t)
	operator, err := f.s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), f.artex, 3)
	if err != nil {
		t.Fatal(err)
	}
	controller := external.Prefix + "fixture"
	h := f.s.Handler()
	for _, tc := range []struct {
		method, path, token string
		status              int
	}{
		{"GET", "/api/me", controller, 401},
		{"POST", "/api/tasks", controller, 401},
		{"POST", "/api/tasks/7/external/credentials", controller, 401},
		{"POST", "/api/tasks/7/external/calls/1/decision", controller, 401},
		{"POST", "/api/tasks/7/external/instructions", controller, 401},
		{"POST", "/api/external/tasks/7/controllers", operator, 401},
		{"POST", "/api/external/tasks/7/workers/8/calls", operator, 401},
		// Only the intended credential family reaches a store, which is
		// deliberately absent. A token prefix alone must never suffice.
		{"POST", "/api/external/tasks/7/controllers", controller, 503},
		{"POST", "/api/external/tasks/7/workers/8/calls", controller, 503},
		{"POST", "/api/tasks/7/external/credentials", operator, 503},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
		r.Header.Set("Authorization", "Bearer "+tc.token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.status {
			t.Errorf("%s %s: got %d want %d", tc.method, tc.path, rec.Code, tc.status)
		}
	}
}

func TestBrokerNeverCallsUnknownTool(t *testing.T) {
	s := &Server{}
	for _, name := range []string{"echo", "Bash", "ExecuteExtraTool"} {
		if post, ok := s.externalEchoGate(t.Context(), 7, "lab.invalid", name, nil); post != nil || ok {
			t.Errorf("accepted %s without runtime", name)
		}
	}
}

// In the integrated tree this checks the real PostgreSQL transaction and
// activity projection without starting an engine, model, runner or listener.
func TestBrokerPostgresReplay(t *testing.T) {
	skipWithoutDSN(t)
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	row, err := pg.CreateTaskWithOptions("offline fixture", "inspect fixture", db.TaskCreateOptions{
		TimeoutSeconds: 60,
		InterceptRules: []db.TaskInterceptRuleInput{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "lab.invalid"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := pg.DeleteTask(row.ID); err != nil {
			t.Error(err)
		}
	}()
	f := memPrincipalFixture(t)
	s := f.s
	s.ctx = t.Context()
	id := strconv.FormatInt(row.ID, 10)
	ic := intercept.New(pg)
	runtime := &Task{ID: id, ControlMode: db.ControlModeExternal, Guard: guard.NewWithInterceptor(ic), interceptor: ic}
	runtime.targetGate.Store(true)
	s.m = &Manager{pg: pg, tasks: map[string]*Task{id: runtime}, dir: t.TempDir()}
	s.sandboxMode = sandbox.ModeRequired
	s.sandboxClient = &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: s.sandboxClient})
	operator, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), f.artex, 3)
	if err != nil {
		t.Fatal(err)
	}
	panel := "/api/tasks/" + id + "/external"
	api := "/api/external/tasks/" + id
	h := s.Handler()
	request := func(want int, token, method, path, body string) map[string]any {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: want %d, got %d", path, want, w.Code)
		}
		var response map[string]any
		dec := json.NewDecoder(w.Body)
		dec.UseNumber()
		if err := dec.Decode(&response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	request(403, operator, "POST", panel+"/credentials", "{}")
	// Only the synthetic test row is switched. Production admission and
	// engine suppression are exercised separately by the control-mode suite.
	if _, err = pg.Exec("UPDATE tasks SET control_mode='external' WHERE id=$1", row.ID); err != nil {
		t.Fatal(err)
	}
	token := request(200, operator, "POST", panel+"/credentials", "{}")["token"].(string)
	a := request(200, token, "POST", api+"/controllers", `{"session_id":"root","harness":"fixture"}`)
	var firstRun, deadline time.Time
	if err := pg.QueryRow(`SELECT first_run_at, deadline_at FROM tasks WHERE id=$1`, row.ID).Scan(&firstRun, &deadline); err != nil || deadline.Before(firstRun.Add(59*time.Second)) {
		t.Fatalf("external timeout did not start on attach: %v, first=%v deadline=%v", err, firstRun, deadline)
	}
	lease := fmt.Sprintf(`"controller_id":%v,"lease_epoch":%v`, a["controller_id"], a["lease_epoch"])
	i := request(200, token, "POST", api+"/intents", `{`+lease+`,"session_id":"child","target":"lab.invalid","purpose":"offline"}`)
	lease += fmt.Sprintf(`,"intent_id":%v`, i["intent_id"])
	worker := request(200, token, "POST", api+"/workers", `{`+lease+`,"session_id":"child"}`)
	// Exercise the built-in binding lock, JSONB argument round trip and
	// the receipt after rebuilding the router. Seed only the local read.
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key == "knowledge_lookup" {
			schema, _ := json.Marshal(seed.Schema)
			agents, _ := json.Marshal(seed.Agents)
			if err := pg.SeedTool(seed.Key, seed.Desc, schema, agents); err != nil {
				t.Fatal(err)
			}
		}
	}
	calls := fmt.Sprintf("%s/workers/%v/calls", api, worker["worker_id"])
	for _, tc := range []struct{ path, proposal, want string }{
		{calls + "/echo", `"tool":"echo","request_key":"demo","arguments":{"message":"fixture"}`, "fixture"},
		{calls, `"tool":"knowledge_lookup","request_key":"read","arguments":{"limit":1,"source":"cwe","query":"CWE-20"}`, "Improper Input Validation"},
	} {
		body := "{" + lease + "," + tc.proposal + "}"
		c := request(202, token, "POST", tc.path, body)
		request(202, operator, "POST", fmt.Sprintf("%s/calls/%v/decision", panel, c["call_id"]), `{"decision":"approve"}`)
		h = s.Handler()
		deadline := time.Now().Add(4 * time.Second)
		for {
			replay := request(202, token, "POST", tc.path, body)
			if replay["call_id"] != c["call_id"] {
				t.Fatal("changed call ID on replay")
			}
			if replay["status"] == "succeeded" {
				message := replay["result"].(map[string]any)["message"].(string)
				if !strings.Contains(message, tc.want) || replay["evidence_id"] == nil {
					t.Fatal("missing result or evidence")
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("replay status %v", replay["status"])
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	var count int
	if err := pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='external' AND metadata->>'kind'='succeeded'`, row.ExplorationID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("receipts %d: %v", count, err)
	}
	if len(runtime.Guard.Audit()) != 2 {
		t.Fatal("expected one guarded execution per call")
	}
	// A second reasoning session can own another worker while the first is
	// still open. Both exact requests remain independently approvable in PG.
	second := request(200, token, "POST", api+"/intents", `{`+fmt.Sprintf(`"controller_id":%v,"lease_epoch":%v`, a["controller_id"], a["lease_epoch"])+`,"session_id":"sibling","target":"lab.invalid","purpose":"offline sibling"}`)
	secondLease := fmt.Sprintf(`"controller_id":%v,"lease_epoch":%v,"intent_id":%v`, a["controller_id"], a["lease_epoch"], second["intent_id"])
	secondWorker := request(200, token, "POST", api+"/workers", `{`+secondLease+`,"session_id":"sibling"}`)
	secondCalls := fmt.Sprintf("%s/workers/%v/calls/echo", api, secondWorker["worker_id"])
	firstBody := "{" + lease + `,"tool":"echo","request_key":"parallel-first","arguments":{"message":"first"}}`
	secondBody := "{" + secondLease + `,"tool":"echo","request_key":"parallel-second","arguments":{"message":"second"}}`
	firstCall := request(202, token, "POST", calls+"/echo", firstBody)
	secondCall := request(202, token, "POST", secondCalls, secondBody)
	request(202, operator, "POST", fmt.Sprintf("%s/calls/%v/decision", panel, firstCall["call_id"]), `{"decision":"approve"}`)
	request(202, operator, "POST", fmt.Sprintf("%s/calls/%v/decision", panel, secondCall["call_id"]), `{"decision":"approve"}`)
	for _, tc := range []struct{ path, body, key string }{{calls + "/echo", firstBody, "parallel-first"}, {secondCalls, secondBody, "parallel-second"}} {
		deadline := time.Now().Add(4 * time.Second)
		for {
			replay := request(202, token, "POST", tc.path, tc.body)
			if replay["status"] == "succeeded" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("parallel call %s remained %v", tc.key, replay["status"])
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func TestBrokerRuntimePosture(t *testing.T) {
	pg, scope := openFakeScopePG(t, []fakeScopeRow{{taskID: 7, kind: "root_domain", domain: "lab.invalid", approvedByOperator: true}})
	ic := intercept.New(nil)
	ic.SetRulesForTest(nil)
	task := &Task{ID: "7", ControlMode: db.ControlModeExternal, Guard: guard.NewWithInterceptor(ic), interceptor: ic}
	task.targetGate.Store(true)
	original := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(original) })
	stub := &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
	s := &Server{m: &Manager{pg: pg, tasks: map[string]*Task{"7": task}, dir: t.TempDir()}, engine: &Engine{}, sandboxMode: sandbox.ModeRequired, sandboxClient: stub}
	load := func() *external.Worker { return s.externalWorker(t.Context(), 7, "lab.invalid") }
	if load() != nil {
		t.Fatal("accepted unrelated sandbox")
	}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: stub})
	if w := load(); w == nil || w.Guard != task.Guard || w.Sandbox.TaskID != "7" || w.Scope.Interceptor != ic || w.Binding == nil {
		t.Fatalf("missing live task runtime: %+v", w)
	}
	task.ControlMode = db.ControlModeInternal
	if load() != nil {
		t.Fatal("internal task accepted")
	}
	task.ControlMode = db.ControlModeExternal
	task.turbo.Store(true)
	if load() != nil {
		t.Fatal("turbo accepted")
	}
	task.turbo.Store(false)
	task.targetGate.Store(false)
	if load() != nil {
		t.Fatal("gate off accepted")
	}
	task.targetGate.Store(true)
	stub.health.OK = false
	if load() != nil {
		t.Fatal("unavailable runner accepted")
	}
	stub.health.OK = true
	scope.setApproved(7, "lab.invalid", false)
	if load() != nil || len(stub.execs) != 0 {
		t.Fatal("scope revocation ignored or runner invoked")
	}
}
