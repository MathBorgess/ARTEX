package external

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the real HTTP router, lease checks and async transitions. Each
// transaction reloads serialized state so pointers can't survive a restart.
type memory struct {
	sync.Mutex
	task task
	data []byte
}

func (m *memory) update(ctx context.Context, id int64, fn func(task, *ledger) error) error {
	m.Lock()
	defer m.Unlock()
	if id != m.task.ID {
		return errForbidden
	}
	var l ledger
	if m.data != nil {
		if err := json.Unmarshal(m.data, &l); err != nil {
			return err
		}
	}
	if err := fn(m.task, &l); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var err error
	m.data, err = json.Marshal(l)
	return err
}

const (
	api = "/api/external/tasks/7"
	ui  = "/api/tasks/7/external"
)

type fixture struct {
	t                                 *testing.T
	m                                 *memory
	b                                 *Broker
	h                                 http.Handler
	token, auth, query, work, payload string
	intent, worker                    int64
	hits                              atomic.Int32
	posts                             atomic.Int32
}

func (f *fixture) mount() {
	mux := http.NewServeMux()
	f.b.Register(func(pattern string, operator bool, h func(http.ResponseWriter, *http.Request, string)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			actor := ""
			if r.Header.Get("Authorization") == "Bearer operator" {
				actor = "42"
			}
			h(w, r, actor)
		})
	})
	f.h = mux
}
func (f *fixture) req(status int, token, method, path, body string) string {
	f.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	if w.Code != status {
		f.t.Fatalf("%s %s: want %d, got %d %s", method, path, status, w.Code, w.Body)
	}
	return w.Body.String()
}
func (f *fixture) post(status int, path, extra string) string {
	f.t.Helper()
	if extra != "" {
		extra = "," + extra
	}
	return f.req(status, f.token, "POST", api+path, "{"+f.auth+extra+"}")
}
func (f *fixture) get(path string) string {
	return f.req(200, f.token, "GET", api+path+"?"+f.query, "")
}
func field[T any](t *testing.T, raw, name string) T {
	t.Helper()
	var m map[string]json.RawMessage
	var v T
	if json.Unmarshal([]byte(raw), &m) != nil || json.Unmarshal(m[name], &v) != nil {
		t.Fatalf("missing %s in %s", name, raw)
	}
	return v
}
func setup(t *testing.T) *fixture {
	t.Helper()
	m := &memory{task: task{ID: 7, Active: true, Scope: map[string]bool{"lab.invalid": true}, Now: time.Now().UTC()}}
	f := &fixture{t: t, m: m}
	f.b = &Broker{ctx: t.Context(), store: m, echo: func(s string) string { f.hits.Add(1); return s }, gate: func(_ context.Context, id int64, target, name string, in []byte) (func([]byte), bool) {
		if id != 7 || target != "lab.invalid" || name != "echo" || string(in) != `{"message":"fixture"}` {
			return nil, false
		}
		return func([]byte) { f.posts.Add(1) }, true
	}}
	f.mount()
	f.token = field[string](t, f.req(200, "operator", "POST", ui+"/credentials", "{}"), "token")
	attach := f.req(200, f.token, "POST", api+"/controllers", `{"session_id":"parent","harness":"test","model":"mock"}`)
	controller := field[int64](t, attach, "controller_id")
	epoch := field[int64](t, attach, "lease_epoch")
	f.auth = fmt.Sprintf(`"controller_id":%d,"lease_epoch":%d`, controller, epoch)
	f.query = fmt.Sprintf("controller_id=%d&lease_epoch=%d", controller, epoch)
	f.post(403, "/intents", `"purpose":"fixture","session_id":"child","target":"elsewhere.invalid"`)
	f.intent = field[int64](t, f.post(200, "/intents", `"purpose":"fixture","session_id":"child","target":"lab.invalid"`), "intent_id")
	f.worker = field[int64](t, f.post(200, "/workers", fmt.Sprintf(`"session_id":"child","model":"worker","intent_id":%d`, f.intent)), "worker_id")
	f.work = fmt.Sprintf("/workers/%d", f.worker)
	f.payload = fmt.Sprintf(`"intent_id":%d,"request_key":"key","tool":"echo","arguments":{"message":"fixture"}`, f.intent)
	return f
}
func (f *fixture) submit() int64 {
	return field[int64](f.t, f.post(202, f.work+"/calls/echo", f.payload), "call_id")
}
func (f *fixture) status() string {
	return f.req(200, f.token, "GET", api+f.work+"/calls/status?"+f.query+fmt.Sprintf("&intent_id=%d&request_key=key", f.intent), "")
}
func (f *fixture) wait(want string) string {
	f.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		raw := f.status()
		if field[string](f.t, raw, "status") == want {
			return raw
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("waiting for %s: %s", want, raw)
		}
		time.Sleep(time.Millisecond)
	}
}
func decision(id int64) string { return fmt.Sprintf("%s/calls/%d/decision", ui, id) }

const approve = `{"decision":"approve"}`

func TestHTTPRoundTrip(t *testing.T) {
	f := setup(t)
	tools := f.req(200, f.token, "GET", api+f.work+"/tools?"+f.query+fmt.Sprintf("&intent_id=%d", f.intent), "")
	if !strings.Contains(tools, `"name":"echo"`) || strings.Contains(tools, "Bash") {
		t.Fatal(tools)
	}
	msg := field[int64](t, f.req(200, "operator", "POST", ui+"/instructions", `{"text":"send fixture"}`), "instruction_id")
	if !strings.Contains(f.get("/instructions"), "send fixture") {
		t.Fatal("queue lost")
	}
	for range 2 {
		f.post(200, fmt.Sprintf("/instructions/%d/ack", msg), "")
	}
	if strings.Contains(f.get("/instructions"), "send fixture") {
		t.Fatal("ack lost")
	}
	id := f.submit()
	if id != f.submit() || f.hits.Load() != 0 {
		t.Fatal("unstable acceptance")
	}
	f.req(403, f.token, "POST", decision(id), approve)
	f.post(409, f.work+"/calls/echo", strings.Replace(f.payload, "fixture", "changed", 1))
	f.req(202, "operator", "POST", decision(id), approve)
	f.req(409, "operator", "POST", decision(id), approve)
	raw := f.wait(succeeded)
	if !strings.Contains(raw, `"untrusted":true`) || !strings.Contains(raw, digest("fixture")) || f.hits.Load() != 1 || f.posts.Load() != 1 || id != f.submit() {
		t.Fatal(raw)
	}
	history := f.get("/activity")
	if history != f.req(200, "operator", "GET", ui+"/activity", "") || strings.Count(history, `"kind":"acked"`) != 1 || !strings.Contains(history, `"reported_model":"worker"`) || !strings.Contains(history, digest("fixture")) {
		t.Fatal(history)
	}
	cursor := field[int](t, history, "next_cursor")
	if !strings.Contains(f.req(200, f.token, "GET", api+"/activity?"+f.query+fmt.Sprintf("&cursor=%d", cursor), ""), `"events":[]`) {
		t.Fatal("event replay duplicated")
	}
	f.m.Lock()
	defer f.m.Unlock()
	if strings.Contains(string(f.m.data), f.token) {
		t.Fatal("persisted raw credential")
	}
}

func TestPollingWhilePausedPreservesPendingApproval(t *testing.T) {
	f := setup(t)
	id := f.submit()
	f.m.Lock()
	f.m.task.Active = false
	f.m.task.Paused = true
	f.m.Unlock()
	f.get("/state")
	if got := field[string](t, f.status(), "status"); got != pending {
		t.Fatalf("poll changed pending status while paused: %s", got)
	}
	f.m.Lock()
	f.m.task.Active = true
	f.m.task.Paused = false
	f.m.Unlock()
	if got := field[string](t, f.status(), "status"); got != pending {
		t.Fatalf("pending approval did not survive resume: %s", got)
	}
	if id == 0 || f.hits.Load() != 0 {
		t.Fatal("paused polling executed a call")
	}
}

func TestIntentCloseAuditDistinguishesOutcomes(t *testing.T) {
	f := setup(t)
	path := fmt.Sprintf("/intents/%d/transition", f.intent)
	f.post(200, path, `"action":"complete","reason":"fixture done"`)
	f.post(200, path, `"action":"complete","reason":"fixture done"`)
	f.post(409, path, `"action":"cancel","reason":"fixture done"`)
	f.post(409, path, `"action":"complete","reason":"different reason"`)
	f.post(409, f.work+"/close", fmt.Sprintf(`"intent_id":%d,"reason":"worker closed"`, f.intent))
	state := f.get("/state")
	if !strings.Contains(state, `"close_kind":"intent_completed"`) || !strings.Contains(state, `"close_reason":"fixture done"`) {
		t.Fatal(state)
	}
	activity := f.get("/activity")
	if strings.Count(activity, `"kind":"intent_completed"`) != 1 || !strings.Contains(activity, `"reason":"fixture done"`) {
		t.Fatal(activity)
	}
}

func TestControllerStatePagesLargeIntents(t *testing.T) {
	f := setup(t)
	if err := f.m.update(t.Context(), 7, func(_ task, l *ledger) error {
		for n := 0; n < 86; n++ {
			l.Intents = append(l.Intents, &intent{ID: int64(1000 + n), ControllerID: l.ControllerID, Purpose: strings.Repeat("&", 1024), Target: "lab.invalid"})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	first := f.get("/state")
	if len(first) >= 512<<10 || field[int](t, first, "intents_total") != 87 || field[int](t, first, "next_intent_cursor") != 8 {
		t.Fatalf("unbounded controller state: %d bytes, %.200s", len(first), first)
	}
	last := f.req(200, f.token, "GET", api+"/state?"+f.query+"&intent_cursor=80", "")
	var page struct {
		Intents []intent `json:"intents"`
	}
	if err := json.Unmarshal([]byte(last), &page); err != nil || len(page.Intents) != 7 {
		t.Fatalf("last page: %v, intents=%d", err, len(page.Intents))
	}
	f.req(400, f.token, "GET", api+"/state?"+f.query+"&intent_cursor=88", "")
}

func TestInvalidCallsAndIdentity(t *testing.T) {
	f := setup(t)
	for _, pair := range [][2]string{{"echo", "Bash"}, {"echo", "ExecuteExtraTool"}, {"message", "other"}, {"fixture", "Bearer sensitive"}, {"fixture", ""}, {"\"fixture\"", "\"fixture\",\"message\":\"duplicate\""}, {"\"fixture\"", "\"fixture\",\"extra\":true"}} {
		raw := f.post(400, f.work+"/calls/echo", strings.Replace(f.payload, pair[0], pair[1], 1))
		if strings.Contains(raw, "sensitive") {
			t.Fatal("secret in error")
		}
	}
	f.req(403, f.token, "GET", "/api/external/tasks/8/state?"+f.query, "")
	f.req(403, f.token, "GET", api+"/state?"+strings.Replace(f.query, "lease_epoch=1", "lease_epoch=2", 1), "")
	f.req(403, "operator", "GET", api+"/state?"+f.query, "")
	f.req(403, Prefix+"wrong", "GET", api+"/state?"+f.query, "")
	f.req(409, f.token, "POST", api+"/controllers", `{"harness":"test","session_id":"stale"}`)
	f.post(403, "/workers/1/calls/echo", f.payload)
	f.post(403, f.work+"/calls/echo", strings.Replace(f.payload, fmt.Sprint(f.intent), "1", 1))
	f.m.task.Active = false
	f.post(403, f.work+"/calls/echo", f.payload)
	if f.hits.Load() != 0 {
		t.Fatal("invalid call ran")
	}
}

func TestNoExecutionAfterGateChange(t *testing.T) {
	for _, why := range []string{"deny", "expired", "cancel", "hook", "pause", "scope", "revoke", "rotation"} {
		t.Run(why, func(t *testing.T) {
			f := setup(t)
			id := f.submit()
			switch why {
			case "deny":
				f.req(200, "operator", "POST", decision(id), `{"decision":"deny"}`)
			case "expired":
				f.m.task.Now = f.m.task.Now.Add(6 * time.Minute)
			case "cancel":
				f.post(200, fmt.Sprintf("%s/calls/%d/cancel", f.work, id), fmt.Sprintf(`"intent_id":%d,"reason":"stop"`, f.intent))
			case "revoke", "rotation":
				if why == "revoke" {
					f.req(200, "operator", "DELETE", ui+"/credentials", "")
				} else {
					f.req(200, "operator", "POST", ui+"/credentials", "{}")
				}
				f.req(403, f.token, "GET", api+"/state?"+f.query, "")
			default:
				f.b.gate = func(context.Context, int64, string, string, []byte) (func([]byte), bool) {
					f.m.Lock()
					defer f.m.Unlock()
					if why == "pause" {
						f.m.task.Active = false
					}
					if why == "scope" {
						f.m.task.Scope = nil
					}
					return func([]byte) {}, why != "hook"
				}
				f.req(202, "operator", "POST", decision(id), approve)
				if why == "hook" {
					f.wait(denied)
				} else {
					f.wait("expired")
				}
			}
			f.req(409, "operator", "POST", decision(id), approve)
			if f.hits.Load() != 0 {
				t.Fatal("executed after " + why)
			}
		})
	}
}

func TestCrashAfterStartIsUnknownAcrossRestart(t *testing.T) {
	f := setup(t)
	crash := make(chan struct{})
	f.b.echo = func(string) string { f.hits.Add(1); close(crash); panic("simulated exit") }
	id := f.submit()
	f.req(202, "operator", "POST", decision(id), approve)
	select {
	case <-crash:
	case <-time.After(3 * time.Second):
		t.Fatal("not dispatched")
	}
	f.m.Lock()
	f.m.task.Now = f.m.task.Now.Add(30 * time.Second)
	f.m.Unlock()
	f.b = New(t.Context(), nil, nil)
	f.b.store = f.m
	f.mount()
	f.wait(unknown)
	if f.submit() != id || f.hits.Load() != 1 {
		t.Fatal("replayed unknown call")
	}
	f.post(409, f.work+"/calls/echo", strings.Replace(f.payload, `"key"`, `"new"`, 1))
}

func TestConcurrentAcceptanceAndDecisions(t *testing.T) {
	f := setup(t)
	const n = 8
	responses := make(chan *httptest.ResponseRecorder, n)
	run := func(token, path, body string) {
		for range n {
			go func() {
				r := httptest.NewRequest("POST", path, strings.NewReader(body))
				r.Header.Set("Authorization", "Bearer "+token)
				w := httptest.NewRecorder()
				f.h.ServeHTTP(w, r)
				responses <- w
			}()
		}
	}
	run(f.token, api+f.work+"/calls/echo", "{"+f.auth+","+f.payload+"}")
	var id int64
	for range n {
		w := <-responses
		got := field[int64](t, w.Body.String(), "call_id")
		if w.Code != 202 || id != 0 && got != id {
			t.Fatalf("duplicate acceptance %d / %d", id, got)
		}
		id = got
	}
	run("operator", decision(id), approve)
	accepted := 0
	for range n {
		w := <-responses
		switch w.Code {
		case 202:
			accepted++
		case 409:
		default:
			t.Fatalf("decision returned %d", w.Code)
		}
	}
	f.wait(succeeded)
	if accepted != 1 || f.hits.Load() != 1 {
		t.Fatalf("%d schedules, %d calls", accepted, f.hits.Load())
	}
}

func TestTaskLeaseAndScopeBoundaries(t *testing.T) {
	f := setup(t)
	f.m.task.Scope["added.invalid"] = true
	f.post(403, "/intents", `"session_id":"other","target":"added.invalid","purpose":"later addition"`)
	f.submit()
	f.post(409, f.work+"/calls/echo", strings.Replace(f.payload, `"key"`, `"another"`, 1))
	f.m.task.Now = f.m.task.Now.Add(time.Hour)
	f.req(403, f.token, "GET", api+"/state?"+f.query, "")
	raw := f.req(200, "operator", "GET", ui+"/state", "")
	if !strings.Contains(raw, `"status":"expired"`) || f.hits.Load() != 0 {
		t.Fatal(raw)
	}
}
