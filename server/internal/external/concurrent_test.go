package external

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/norma/hook"
)

func (f *fixture) secondWorker() *fixture {
	f.t.Helper()
	g := &fixture{t: f.t, m: f.m, b: f.b, h: f.h, token: f.token, auth: f.auth, query: f.query}
	g.intent = field[int64](g.t, g.post(200, "/intents", `"purpose":"fixture","session_id":"child2","target":"lab.invalid"`), "intent_id")
	g.worker = field[int64](g.t, g.post(200, "/workers", fmt.Sprintf(`"session_id":"child2","model":"worker","intent_id":%d`, g.intent)), "worker_id")
	g.work = fmt.Sprintf("/workers/%d", g.worker)
	g.payload = fmt.Sprintf(`"intent_id":%d,"request_key":"key2","tool":"echo","arguments":{"message":"fixture"}`, g.intent)
	return g
}

func (f *fixture) checkCapacity(remaining int, assignments map[int64]int64) {
	f.t.Helper()
	for _, raw := range []string{f.get("/state"), f.req(200, "operator", "GET", ui+"/state", "")} {
		if field[int](f.t, raw, "worker_limit") != 2 || field[int](f.t, raw, "workers_remaining") != remaining {
			f.t.Fatal(raw)
		}
		n := 0
		for _, i := range field[[]intent](f.t, raw, "intents") {
			if !i.Closed && i.WorkerID != 0 {
				if assignments[i.ID] != i.WorkerID {
					f.t.Fatalf("unexpected assignment: %+v", i)
				}
				n++
			}
		}
		if n != len(assignments) {
			f.t.Fatal(raw)
		}
	}
}

func TestWorkerCapacityAndRelease(t *testing.T) {
	f := setup(t)
	f.checkCapacity(1, map[int64]int64{f.intent: f.worker})
	open := func(session string) string {
		id := field[int64](t, f.post(200, "/intents", fmt.Sprintf(`"purpose":"fixture","session_id":%q,"target":"lab.invalid"`, session)), "intent_id")
		return fmt.Sprintf(`"session_id":%q,"intent_id":%d`, session, id)
	}
	f.post(409, "/workers", open("child"))
	f.post(409, "/workers", fmt.Sprintf(`"session_id":"child","model":"other","intent_id":%d`, f.intent))
	f.post(403, "/workers", fmt.Sprintf(`"session_id":"other","model":"worker","intent_id":%d`, f.intent))

	// Race two different sessions for the single remaining slot.
	requests := []string{open("next"), open("last")}
	responses := make(chan *httptest.ResponseRecorder, 2)
	for _, body := range requests {
		go func() {
			r := httptest.NewRequest("POST", api+"/workers", strings.NewReader("{"+f.auth+","+body+"}"))
			r.Header.Set("Authorization", "Bearer "+f.token)
			w := httptest.NewRecorder()
			f.h.ServeHTTP(w, r)
			responses <- w
		}()
	}
	a, b := <-responses, <-responses
	if b.Code == 200 {
		a, b = b, a
	}
	if a.Code != 200 || b.Code != 409 {
		t.Fatalf("worker admissions: %d, %d", a.Code, b.Code)
	}
	var assigned intent
	if err := json.Unmarshal(a.Body.Bytes(), &assigned); err != nil {
		t.Fatal(err)
	}
	if assigned.SessionID == "last" {
		requests[0], requests[1] = requests[1], requests[0]
	}
	f.checkCapacity(0, map[int64]int64{f.intent: f.worker, assigned.ID: assigned.WorkerID})
	if again := f.post(200, "/workers", requests[0]); field[int64](t, again, "worker_id") != assigned.WorkerID {
		t.Fatal("reopening replaced a worker")
	}

	f.submit()
	f.post(409, f.work+"/close", fmt.Sprintf(`"intent_id":%d,"reason":"busy"`, f.intent))
	f.post(200, fmt.Sprintf("/workers/%d/close", assigned.WorkerID), fmt.Sprintf(`"intent_id":%d,"reason":"done"`, assigned.ID))
	f.checkCapacity(1, map[int64]int64{f.intent: f.worker})
	f.post(403, "/workers", requests[0])
	replacement := f.post(200, "/workers", requests[1])
	id := field[int64](t, replacement, "worker_id")
	if id == assigned.WorkerID || id == f.worker {
		t.Fatal("reused worker handle")
	}
	f.checkCapacity(0, map[int64]int64{f.intent: f.worker, field[int64](t, replacement, "intent_id"): id})
}

func TestConcurrentWorkerCalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := setup(t)
		g := f.secondWorker()
		f.b.gate = func(_ context.Context, id int64, target, name string, _ []byte) (func([]byte), bool) {
			return func([]byte) { f.posts.Add(1) }, id == 7 && target == "lab.invalid" && name == probe
		}
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		f.b.echo = func(message string) string {
			f.hits.Add(1)
			<-release
			return message
		}

		first := f.submit()
		fresh := strings.Replace(f.payload, `"key"`, `"fresh"`, 1)
		f.post(409, f.work+"/calls", fresh) // pending already reserves this worker
		f.post(403, g.work+"/calls", fresh) // the other worker cannot adopt the intent
		g.post(409, g.work+"/calls", strings.Replace(g.payload, `"key2"`, `"key"`, 1))
		g.payload = strings.Replace(g.payload, "fixture", "second", 1)
		second := g.submit()
		synctest.Wait()
		if first == second || f.worker == g.worker || f.intent == g.intent || f.hits.Load() != 0 {
			t.Fatal("expected two distinct proposals awaiting approval")
		}
		for _, id := range []int64{first, second} {
			raw := f.req(202, "operator", "POST", decision(id), approve)
			if field[string](t, raw, "status") != checking {
				t.Fatal(raw)
			}
		}
		synctest.Wait()
		if f.hits.Load() != 2 || f.posts.Load() != 0 {
			t.Fatal("both handlers must be in flight before either returns")
		}
		f.post(409, f.work+"/calls", fresh)
		g.post(409, g.work+"/calls", strings.Replace(g.payload, `"key2"`, `"fresh"`, 1))
		f.req(403, f.token, "GET", api+g.work+"/calls/status?"+f.query+fmt.Sprintf("&intent_id=%d&call_id=%d", g.intent, first), "")

		check := func(w *fixture, id int64, message, state string) {
			t.Helper()
			raw := w.req(200, w.token, "GET", api+w.work+"/calls/status?"+w.query+fmt.Sprintf("&intent_id=%d&call_id=%d", w.intent, id), "")
			var c call
			if err := json.Unmarshal([]byte(raw), &c); err != nil || c.ID != id || c.IntentID != w.intent ||
				c.WorkerID != w.worker || c.State != state || c.Operator != "42" || c.Decision != "approve" ||
				c.Arguments.Message != message || c.Epoch != 1 {
				t.Fatal(raw)
			}
			if state == succeeded && (c.Result == nil || c.Result.Message != message || c.EvidenceID != "sha256:"+digest(message)) {
				t.Fatal(raw)
			}
			if replay := w.post(202, w.work+"/calls", w.payload); replay != raw {
				t.Fatalf("replay changed receipt: %s vs %s", replay, raw)
			}
		}
		check(f, first, "fixture", running)
		check(g, second, "second", running)
		unblock()
		synctest.Wait()
		check(f, first, "fixture", succeeded)
		check(g, second, "second", succeeded)
		synctest.Wait()
		if f.hits.Load() != 2 || f.posts.Load() != 2 {
			t.Fatalf("got %d executions and %d post hooks", f.hits.Load(), f.posts.Load())
		}
	})
}

func TestConcurrentGuardedReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, w, _ := setupWorker(t)
		g := f.secondWorker()
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		w.Guard.Hooks().On(hook.PostToolUse, func(_ context.Context, e hook.Event) hook.Result {
			if !e.IsError {
				f.posts.Add(1)
			}
			<-release
			return hook.Result{}
		})
		first := f.post(202, f.work+"/calls", f.proposal(leases, leaseArgs))
		second := g.post(202, g.work+"/calls", strings.Replace(g.proposal(knowledge, queryArgs), `"key"`, `"key2"`, 1))
		for _, raw := range []string{first, second} {
			f.req(202, "operator", "POST", decision(field[int64](t, raw, "call_id")), approve)
		}
		synctest.Wait()
		f.checkStates(running, running)
		if f.posts.Load() != 2 {
			t.Fatal("both guarded reads must reach their post hooks concurrently")
		}
		unblock()
		synctest.Wait()
		f.checkStates(succeeded, succeeded)
	})
}

// Hold the last live check outside the ledger lock. Each release waits for
// all executor goroutines to finish or reach the next test barrier.
func (f *fixture) holdGate() func() {
	release := make(chan struct{})
	f.b.gate = func(context.Context, int64, string, string, []byte) (func([]byte), bool) {
		<-release
		return func([]byte) { f.posts.Add(1) }, true
	}
	return sync.OnceFunc(func() {
		close(release)
		synctest.Wait()
	})
}

func (f *fixture) checkStates(want ...string) {
	f.t.Helper()
	raw := f.req(200, "operator", "GET", ui+"/state", "")
	calls := field[[]call](f.t, raw, "calls")
	if len(calls) != len(want) {
		f.t.Fatal(raw)
	}
	for n, state := range want {
		if calls[n].State != state {
			f.t.Fatal(raw)
		}
	}
}

func TestBothWorkersLoseApproval(t *testing.T) {
	for _, change := range []string{"pause", "pause-resume", "revoke", "rotate", "lease-expired", "checking-expired"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := setup(t)
				f.m.task.UpdatedAt = f.m.task.Now
				g := f.secondWorker()
				release := f.holdGate()
				defer release()
				first, second := f.submit(), g.submit()
				for _, id := range []int64{first, second} {
					f.req(202, "operator", "POST", decision(id), approve)
				}
				synctest.Wait()
				f.checkStates(checking, checking)
				f.post(409, f.work+"/calls", strings.Replace(f.payload, `"key"`, `"again"`, 1))
				switch change {
				case "pause":
					f.m.task.Active = false
				case "pause-resume":
					// A pause/resume may commit entirely between two broker reads.
					f.m.task.UpdatedAt = f.m.task.Now.Add(time.Second)
				case "revoke":
					f.req(200, "operator", "DELETE", ui+"/credentials", "")
				case "rotate":
					f.req(200, "operator", "POST", ui+"/credentials", "{}")
				case "lease-expired":
					f.m.task.Now = f.m.task.Now.Add(time.Hour)
				case "checking-expired":
					f.m.task.Now = f.m.task.Now.Add(15 * time.Second)
				}
				release()
				f.m.task.Active = true
				f.checkStates("expired", "expired")
				if change == "lease-expired" || change == "revoke" || change == "rotate" {
					raw := f.req(200, "operator", "GET", ui+"/state", "")
					for _, i := range field[[]intent](t, raw, "intents") {
						if !i.Closed {
							t.Fatal("retained an assignment after losing the lease")
						}
					}
				}
				for _, id := range []int64{first, second} {
					f.req(409, "operator", "POST", decision(id), approve)
				}
				if f.hits.Load() != 0 || f.posts.Load() != 0 {
					t.Fatal("stale approval reached a handler")
				}
			})
		})
	}
}

func (f *fixture) rotate() *fixture {
	f.t.Helper()
	g := &fixture{t: f.t, m: f.m, b: f.b, h: f.h}
	g.token = field[string](g.t, g.req(200, "operator", "POST", ui+"/credentials", "{}"), "token")
	raw := g.req(200, g.token, "POST", api+"/controllers", `{"session_id":"parent","harness":"test","model":"mock"}`)
	id, epoch := field[int64](g.t, raw, "controller_id"), field[int64](g.t, raw, "lease_epoch")
	g.auth = fmt.Sprintf(`"controller_id":%d,"lease_epoch":%d`, id, epoch)
	g.query = fmt.Sprintf("controller_id=%d&lease_epoch=%d", id, epoch)
	return g
}

func TestWorkerRotationFencesOldCalls(t *testing.T) {
	f := setup(t)
	old := f.secondWorker()
	first, second := f.submit(), old.submit()
	g := f.rotate()
	g.checkCapacity(2, nil)
	g.checkStates("expired", "expired")
	for _, id := range []int64{first, second} {
		g.req(409, "operator", "POST", decision(id), approve)
	}
	f.req(403, f.token, "GET", api+"/state?"+f.query, "")
	g.req(403, g.token, "GET", api+"/state?"+f.query, "")
	g.req(403, g.token, "GET", api+old.work+"/calls/status?"+g.query+fmt.Sprintf("&intent_id=%d&call_id=%d", old.intent, second), "")
	g.post(409, old.work+"/calls", old.payload)
	fresh := g.secondWorker()
	fresh.post(409, fresh.work+"/calls", fresh.payload) // task-wide key survived rotation
	body := strings.Replace(fresh.payload, `"key2"`, `"fresh"`, 1)
	stale := strings.Replace(g.auth, `"lease_epoch":2`, `"lease_epoch":1`, 1)
	g.req(403, g.token, "POST", api+fresh.work+"/calls", "{"+stale+","+body+"}")
	g.post(403, old.work+"/calls", strings.Replace(old.payload, `"key2"`, `"fresh"`, 1))
	g.post(202, fresh.work+"/calls", body)
	g.checkStates("expired", "expired", pending)
	if f.hits.Load() != 0 {
		t.Fatal("rotation authorized a stale call")
	}
}

func TestUnknownFencesOtherWorker(t *testing.T) {
	for _, state := range []string{pending, checking} {
		t.Run(state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := setup(t)
				g := f.secondWorker()
				other, lost := g.submit(), f.submit() // sibling is first in sweep order
				finish := make(chan struct{})
				defer close(finish)
				f.b.echo = func(s string) string {
					f.hits.Add(1)
					<-finish
					return s
				}
				f.req(202, "operator", "POST", decision(lost), approve)
				synctest.Wait()
				release := f.holdGate()
				defer release()
				if state == checking {
					g.req(202, "operator", "POST", decision(other), approve)
					synctest.Wait()
				}
				f.checkStates(state, running)
				f.m.task.Now = f.m.task.Now.Add(11 * time.Second)
				// The sibling is still within its own approval or checking
				// deadline. Its next transition must discover the lost receipt.
				if state == pending {
					f.req(409, "operator", "POST", decision(other), approve)
				}
				release()
				f.checkStates("expired", unknown)
				if f.hits.Load() != 1 || g.submit() != other || f.submit() != lost {
					t.Fatal("unknown caused a second execution or changed a receipt")
				}
				g.post(409, g.work+"/calls", strings.Replace(g.payload, `"key2"`, `"new"`, 1))
				h := f.rotate()
				h.checkCapacity(0, nil)
				if !field[bool](t, h.get("/state"), "reconciliation_required") {
					t.Fatal("rotation cleared unknown")
				}
				intent := field[int64](t, h.post(200, "/intents", `"purpose":"fixture","session_id":"after","target":"lab.invalid"`), "intent_id")
				h.post(409, "/workers", fmt.Sprintf(`"session_id":"after","intent_id":%d`, intent))
			})
		})
	}
}

func TestUnknownStillCollectsStartedSibling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := setup(t)
		g := f.secondWorker()
		finish := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(finish) })
		defer unblock()
		f.b.echo = func(s string) string {
			if f.hits.Add(1) == 2 {
				panic("lost receipt")
			}
			<-finish
			return s
		}
		first, second := f.submit(), g.submit()
		f.req(202, "operator", "POST", decision(first), approve)
		synctest.Wait()
		f.req(202, "operator", "POST", decision(second), approve)
		synctest.Wait()
		f.checkStates(running, unknown)
		unblock()
		synctest.Wait()
		f.checkStates(succeeded, unknown)
		f.post(409, f.work+"/calls", strings.Replace(f.payload, `"key"`, `"next"`, 1))
		if f.hits.Load() != 2 || f.posts.Load() != 1 {
			t.Fatal("sibling receipt was dropped or a handler retried")
		}
	})
}

func TestWorkerStartCommitDeadline(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, ends := range []string{"checking", "lease", "sibling"} {
		t.Run(ends, func(t *testing.T) {
			later := now.Add(15 * time.Second)
			c := &call{State: checking, Expires: later}
			peer := &call{State: running, Expires: later}
			l := ledger{LeaseEnd: later, Calls: []*call{c, peer}}
			cutoff := now.Add(time.Second)
			switch ends {
			case "checking":
				c.Expires = cutoff
			case "lease":
				l.LeaseEnd = cutoff
			case "sibling":
				peer.Expires = cutoff
			}
			l.transition(task{Now: now}, c, running, 10*time.Second)
			if !l.canCommitStart(now) || l.canCommitStart(cutoff) {
				t.Fatal("start did not respect the earliest deadline")
			}
		})
	}
}

func TestWorkerPauseDuringCatalogDiscovery(t *testing.T) {
	for _, replay := range []bool{false, true} {
		t.Run(fmt.Sprintf("replay=%t", replay), func(t *testing.T) {
			f := setup(t)
			g := f.secondWorker()
			f.submit()
			var id int64
			f.b.LoadWorker = func(context.Context, int64, string) *Worker {
				if replay {
					// A matching request commits during the outer discovery.
					f.b.LoadWorker = nil
					id = g.submit()
				}
				f.m.task.Active = false
				return nil
			}
			if replay {
				if got := g.submit(); got != id {
					t.Fatal("concurrent replay lost its receipt")
				}
			} else {
				g.post(403, g.work+"/calls", g.payload)
			}
			f.m.task.Active = true
			if replay {
				f.checkStates("expired", "expired")
			} else {
				f.checkStates("expired") // even the rejected discovery committed the sweep
			}
		})
	}
}
