package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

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
		// Only the intended credential family reaches a store, which is
		// deliberately absent. A token prefix alone must never suffice.
		{"POST", "/api/external/tasks/7/controllers", controller, 503},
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
	runtime := &Task{ID: id, Guard: guard.NewWithInterceptor(ic), interceptor: ic}
	runtime.targetGate.Store(true)
	s.m = &Manager{pg: pg, tasks: map[string]*Task{id: runtime}, dir: t.TempDir()}
	s.sandboxMode = sandbox.ModeRequired
	s.sandboxClient = &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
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
	lease := fmt.Sprintf(`"controller_id":%v,"lease_epoch":%v`, a["controller_id"], a["lease_epoch"])
	i := request(200, token, "POST", api+"/intents", `{`+lease+`,"session_id":"child","target":"lab.invalid","purpose":"offline"}`)
	lease += fmt.Sprintf(`,"intent_id":%v`, i["intent_id"])
	worker := request(200, token, "POST", api+"/workers", `{`+lease+`,"session_id":"child"}`)
	path := fmt.Sprintf("%s/workers/%v/calls/echo", api, worker["worker_id"])
	body := `{` + lease + `,"tool":"echo","request_key":"demo","arguments":{"message":"fixture"}}`
	c := request(202, token, "POST", path, body)
	request(202, operator, "POST", fmt.Sprintf("%s/calls/%v/decision", panel, c["call_id"]), `{"decision":"approve"}`)
	deadline := time.Now().Add(4 * time.Second)
	h = s.Handler()
	for {
		replay := request(202, token, "POST", path, body)
		if replay["call_id"] != c["call_id"] {
			t.Fatal("lost receipt")
		}
		if replay["status"] == "succeeded" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("replay status %v", replay["status"])
		}
		time.Sleep(10 * time.Millisecond)
	}
	var count int
	if err := pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='external' AND metadata->>'kind'='succeeded'`, row.ExplorationID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("receipts %d: %v", count, err)
	}
	if len(runtime.Guard.Audit()) != 1 {
		t.Fatal("expected one guarded execution")
	}
}
