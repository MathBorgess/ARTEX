package server

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

const (
	externalGoal  = "Review the saved fixture for example.test offline and record whether it contains the expected label."
	externalScope = `,"intercept_rules":[{"enabled":true,"action":"allow","kind":"exact_domain","pattern":"example.test"}]`
)

// No database or provider: any attempted insert, inference or seeding fails the test.
func TestExternalCreateFailsClosed(t *testing.T) {
	healthy := &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
	for _, tc := range []struct {
		name, mode, fields string
		client             SandboxClient
		want               int
	}{
		{"missing scope", "required", "", healthy, 400},
		{"block only", "required", strings.Replace(externalScope, "allow", "block", 1), healthy, 400},
		{"disabled", "required", strings.Replace(externalScope, "true", "false", 1), healthy, 400},
		{"no network scope", "required", strings.Replace(externalScope, "exact_domain", "exact_url", 1), healthy, 400},
		{"gate off", "required", externalScope + `,"target_gate":false`, healthy, 400},
		{"turbo on", "required", externalScope + `,"turbo":true`, healthy, 400},
		{"seed", "required", externalScope + `,"seed_first_intent":true`, healthy, 400},
		{"profile", "required", externalScope + `,"llm_profile_id":1`, healthy, 400},
		{"rotate", "required", externalScope + `,"llm_rotate":true`, healthy, 400},
		{"sandbox off", "off", externalScope, healthy, 503},
		{"sandbox unspecified", "", externalScope, healthy, 503},
		{"missing runner", "required", externalScope, nil, 503},
		{"runner unavailable", "required", externalScope, &stubSandboxClient{healthEr: sandbox.ErrRunnerUnavailable}, 503},
		{"backend down", "required", externalScope, &stubSandboxClient{health: sandbox.HealthResponse{OK: true}}, 503},
		{"unhealthy", "required", externalScope, &stubSandboxClient{health: sandbox.HealthResponse{Docker: true}}, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{m: &Manager{pg: &db.DB{}}, sandboxMode: tc.mode, sandboxClient: tc.client}
			req := httptest.NewRequest("POST", "/api/tasks", strings.NewReader(`{"control_mode":"external","goal":"`+externalGoal+`"`+tc.fields+`}`))
			rec := httptest.NewRecorder()
			s.createTask(rec, req)
			if rec.Code != tc.want || len(s.m.List()) != 0 {
				t.Fatalf("create returned %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestTaskControlModeAPIRejectsAmbiguousMode(t *testing.T) {
	for _, mode := range []string{`""`, `null`, `"other"`, `"external","control_mode":"internal"`} {
		rec := httptest.NewRecorder()
		(&Server{}).createTask(rec, httptest.NewRequest("POST", "/api/tasks", strings.NewReader(`{"goal":"`+externalGoal+`","control_mode":`+mode+`}`)))
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "control_mode") {
			t.Errorf("%s returned %d %s", mode, rec.Code, rec.Body.String())
		}
	}
}

func TestExternalTaskNeverStartsInternalAgents(t *testing.T) {
	task := taskFromPG(&db.Task{ID: 7, ControlMode: db.ControlModeExternal, TaskMode: db.TaskModeCoverage, TargetGate: true, Goal: externalGoal}, nil, nil)
	m := &Manager{tasks: map[string]*Task{task.ID: task}}
	e := NewEngine(m)
	s := &Server{m: m, engine: e, ctx: t.Context()}
	var resolved atomic.Int32
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		resolved.Add(1)
		return &agent.Planner{}, &agent.Worker{}
	})
	s.launchTask(task, externalGoal, true)
	s.startTaskEngine(task)
	s.startAdmittedTask(task, "bootstrap")
	s.startAdmittedTask(task, "resume")
	if _, err := s.createGoals(t.Context(), task, nil); !errors.Is(err, db.ErrExternalLLM) {
		t.Fatalf("goal decomposition: %v", err)
	}
	rec := httptest.NewRecorder()
	s.setActive(rec, httptest.NewRequest("POST", "/api/active", strings.NewReader(`{"id":"7"}`)))
	if rec.Code != 200 || m.ActiveTask() != task {
		t.Fatalf("select: %d %s", rec.Code, rec.Body.String())
	}
	e.Run(t.Context(), task)
	e.Resume(task)
	e.ResumePlanning(task)
	if e.runFinalPlannerRound(t.Context(), task, false, nil) || e.ReadyFor(task) || e.Started(task.ID) || s.occupiesConcurrencySlot(task) {
		t.Fatal("external task started an internal runtime")
	}
	if err := e.runDetachedIntent(t.Context(), task, 1, "", "", ""); err == nil {
		t.Fatal("detached worker accepted")
	}
	if _, err := s.applyTaskControl(task, "resume_planning"); err == nil {
		t.Fatal("resume_planning accepted")
	}
	if resolved.Load() != 0 || e.ActiveLLMCalls(task.ID) != 0 || len(task.notify) != 0 {
		t.Fatal("external task resolved or woke an internal agent")
	}
	dto := taskDTO(task, s.resolvedTaskStatus(task))
	if dto.ControlMode != "external" || dto.TaskMode != "coverage" || !dto.SandboxRequired || !dto.TargetGate || dto.Turbo || dto.Status != "created" {
		t.Fatalf("unexpected task: %+v", dto)
	}
	for _, mode := range []string{"", db.ControlModeInternal} {
		legacy := &Task{ID: "8", ControlMode: mode}
		if !e.ReadyFor(legacy) || taskDTO(legacy, "created").ControlMode != "internal" {
			t.Errorf("internal task with mode %q lost its provider", mode)
		}
	}
}

func TestExternalTaskHTTPAndRestart(t *testing.T) {
	isolateTimeoutTestDB(t)
	g := newGateServer(t)
	stub := &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
	// Use a live context and a fresh engine with no background services.
	// A new Manager on the same database simulates a process restart.
	reload := func() *gateServer {
		m := &Manager{pg: g.m.pg, dir: g.m.dir, assets: g.m.assets, tasks: map[string]*Task{}}
		s := &Server{m: m, ctx: t.Context(), engine: NewEngine(m), jwtKey: g.s.jwtKey}
		s.loadPasswordVersion()
		WithSandbox(stub, sandbox.ModeRequired)(s)
		s.engine.SetSandbox(stub, sandbox.ModeRequired, m.dir)
		s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
			t.Error("internal provider resolution attempted")
			return nil, nil
		})
		s.restoreTaskRuntimes()
		s.reconcileConcurrency()
		return &gateServer{s: s, m: m, token: g.token}
	}
	if err := g.m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	g = reload()
	request := func(method, path, body string, want int) map[string]any {
		t.Helper()
		code, out := g.do(t, method, path, body)
		if code != want {
			t.Fatalf("%s %s: %d %v", method, path, code, out)
		}
		return out
	}
	verify := func(out map[string]any) {
		t.Helper()
		if out["control_mode"] != "external" || out["task_mode"] != "coverage" || out["target_gate"] != true || out["turbo"] != false || out["sandbox_required"] != true || out["queued"] != false {
			t.Fatalf("mode or safety controls lost: %v", out)
		}
	}
	created := request("POST", "/api/tasks", `{"control_mode":"external","task_mode":"coverage","goal":"`+externalGoal+`"`+externalScope+`}`, 201)
	verify(created)
	id := created["id"].(string)
	num, _ := strconv.ParseInt(id, 10, 64)
	path := "/api/tasks/" + id
	control := path + "/control"
	request("PATCH", path, `{"turbo":true}`, 409)
	request("PATCH", path, `{"target_gate":false}`, 409)
	request("POST", control, `{"action":"pause"}`, 200)
	g = reload()
	if request("GET", path, "", 200)["paused"] != true {
		t.Fatal("lost pause on restart")
	}
	stub.mu.Lock()
	stub.health.Docker = false
	stub.mu.Unlock()
	request("POST", control, `{"action":"resume"}`, 409)
	stub.mu.Lock()
	stub.health.Docker = true
	stub.mu.Unlock()
	request("POST", control, `{"action":"resume"}`, 200)
	g = reload()
	g.s.loadRestoredTask(num)
	request("POST", "/api/active", fmt.Sprintf(`{"id":%q}`, id), 200)
	verify(request("GET", path, "", 200))
	list := request("GET", "/api/tasks", "", 200)["tasks"].([]any)
	if len(list) != 1 {
		t.Fatalf("tasks: %v", list)
	}
	verify(list[0].(map[string]any))
	stored, err := g.m.pg.GetTask(num)
	if err != nil || stored == nil || stored.ControlMode != db.ControlModeExternal || stored.Paused || stored.Queued || g.s.engine.Started(id) {
		t.Fatalf("after restart: %+v, %v", stored, err)
	}
	for _, kind := range []string{db.KindGoal, db.KindIntent} {
		nodes, err := g.m.pg.Exploration(stored.ExplorationID).ListByKind(kind, 1)
		if err != nil || len(nodes) != 0 {
			t.Fatalf("unexpected %s: %v %v", kind, nodes, err)
		}
	}
}
