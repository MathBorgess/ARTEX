package external

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/llm"
)

type offlineRunner struct{ t *testing.T }

func (r *offlineRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.t.Error("local read attempted a runner command")
	return sandbox.ExecResponse{}, errors.New("unexpected execution")
}

// Use real built-ins, guard, permission checks and async HTTP adapter.
func setupWorker(t *testing.T) (*fixture, *Worker, map[string]*db.Tool) {
	t.Helper()
	f := setup(t)
	t.Setenv(intercept.StatefulGuardEnv, "1")
	old := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(old) })
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: &offlineRunner{t}})
	ic := intercept.New(nil)
	ic.SetRulesForTest(nil)
	ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		t.Error("internal judge invoked")
		return intercept.Decision{}, errors.New("unexpected inference")
	})
	ic.SetCompleter(func(context.Context, int64, string, string) (string, int64, error) {
		t.Error("internal completion invoked")
		return "", 0, errors.New("unexpected inference")
	})
	rows := map[string]*db.Tool{}
	for _, seed := range agent.BuiltinToolSeeds() {
		schema, err := json.Marshal(seed.Schema)
		if err != nil {
			t.Fatal(err)
		}
		rows[seed.Key] = &db.Tool{Key: seed.Key, Description: seed.Desc, System: true, Enabled: true, Kind: "builtin", Agents: seed.Agents, Schema: schema}
	}
	w := &Worker{
		Sandbox: agent.SandboxRunInfo{TaskID: "7", TaskDir: t.TempDir(), ScopeDomains: []string{"lab.invalid"}},
		Scope:   intercept.TargetScope{TaskID: "7", Enabled: func() bool { return true }, Turbo: func() bool { return false }, Interceptor: ic},
		Guard:   guard.NewWithInterceptor(ic), Stateful: intercept.NewStatefulTargetGuard(),
		Binding: func(key string) (*db.Tool, error) { return rows[key], nil },
	}
	f.b.LoadWorker = func(ctx context.Context, id int64, target string) *Worker {
		if id != 7 || target != "lab.invalid" || ctx.Err() != nil {
			return nil
		}
		return w
	}
	return f, w, rows
}

func (f *fixture) tools() []toolSpec {
	raw := f.req(200, f.token, "GET", api+f.work+"/tools?"+f.query+fmt.Sprintf("&intent_id=%d", f.intent), "")
	return field[[]toolSpec](f.t, raw, "tools")
}

func (f *fixture) proposal(name, args string) string {
	return fmt.Sprintf(`"intent_id":%d,"request_key":"key","tool":%q,"arguments":%s`, f.intent, name, args)
}

const queryArgs = `{"source":"cwe","query":"CWE-20","limit":1}`
const leaseArgs = `{"host":"lab.invalid"}`

func TestWorkerUncertainResult(t *testing.T) {
	text := llm.ContentBlock{Type: llm.BlockText, Text: "private diagnostic"}
	handlerError := &llm.ContentBlock{IsError: true, Content: []llm.ContentBlock{text}}
	for _, result := range []*llm.ContentBlock{handlerError, {Content: []llm.ContentBlock{text}}} {
		if message, state := workerResult("WebFetch", result); state != unknown || message != "" {
			t.Fatalf("unexpected network receipt %q %q", state, message)
		}
	}
	for _, result := range []*llm.ContentBlock{
		nil, {},
		{Content: []llm.ContentBlock{text, text}},
		{Content: []llm.ContentBlock{{Type: llm.BlockToolUse}}},
	} {
		if message, state := workerResult(leases, result); state != unknown || message != "" {
			t.Fatalf("unexpected receipt %q %q", state, message)
		}
	}
	if message, state := workerResult(knowledge, handlerError); state != failed || message != "" {
		t.Fatalf("unexpected local failure %q %q", state, message)
	}
}

func TestWorkerCatalogAndExecution(t *testing.T) {
	for _, tc := range []struct{ name, args, expect string }{
		{knowledge, queryArgs, "Improper Input Validation"},
		{leases, leaseArgs, `"holder_intent_id":123`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, w, rows := setupWorker(t)
			w.Stateful.AcquireMutationLease("7", "lab.invalid", 123)
			w.Stateful.AcquireMutationLease("7", "other.invalid", 234)
			w.Stateful.AcquireMutationLease("9", "lab.invalid", 345)
			f.b.ctx = intercept.WithStatefulActor(t.Context(), "9", 345)
			f.b.ctx = intercept.WithExternalRequestLimit(f.b.ctx, intercept.ExternalRequestLimit{Target: "other.invalid", URL: "https://other.invalid/"})
			tools := f.tools()
			if len(tools) != 3 || tools[0].Name != probe || tools[1].Name != leases || tools[2].Name != knowledge {
				t.Fatalf("unexpected live catalog: %+v", tools)
			}
			for _, tool := range tools {
				if tool.Description == "" || tool.Schema["type"] != "object" || tool.Schema["additionalProperties"] != false {
					t.Fatalf("incomplete tool: %+v", tool)
				}
			}
			host := tools[1].Schema["properties"].(object)["host"].(object)
			limit := tools[2].Schema["properties"].(object)["limit"].(object)
			if fmt.Sprint(host["enum"]) != "[lab.invalid]" || fmt.Sprint(tools[1].Schema["required"]) != "[host]" ||
				fmt.Sprint(tools[2].Schema["required"]) != "[source query]" || limit["minimum"] != float64(1) || limit["maximum"] != float64(maxMatches) {
				t.Fatal(tools)
			}
			var posts atomic.Int32
			w.Guard.Hooks().On(hook.PostToolUse, func(ctx context.Context, e hook.Event) hook.Result {
				limit, external := intercept.ExternalRequestLimitFromContext(ctx)
				if !external || limit.Target != "lab.invalid" || limit.URL != "" {
					t.Error("local read inherited network authority")
				}
				info, ok := agent.SandboxRunInfoFromContext(ctx)
				if !ok || info.TaskID != "7" || info.TaskDir != w.Sandbox.TaskDir || e.ToolName != tc.name || string(e.Input) != tc.args || e.IsError {
					t.Errorf("unexpected context or effective input for %s: %s", e.ToolName, e.Input)
				}
				posts.Add(1)
				return hook.Result{}
			})
			payload := f.proposal(tc.name, tc.args)
			f.post(400, f.work+"/calls/echo", payload)
			submit := func() int64 { return field[int64](t, f.post(202, f.work+"/calls", payload), "call_id") }
			id := submit()
			f.req(403, f.token, "POST", decision(id), approve)
			f.req(400, "operator", "POST", decision(id), `{"decision":"approve","arguments":{"query":"different"}}`)
			if submit() != id || field[string](t, f.status(), "status") != pending || len(w.Guard.Audit()) != 0 {
				t.Fatal("execution before approval or unstable acceptance")
			}
			f.req(202, "operator", "POST", decision(id), approve)
			raw := f.wait(succeeded)
			var c call
			if err := json.Unmarshal([]byte(raw), &c); err != nil {
				t.Fatal(err)
			}
			got, _ := json.Marshal(c.Arguments)
			if c.ID != id || c.Tool != tc.name || string(got) != tc.args || c.Epoch != 1 || c.Target != "lab.invalid" || c.Operator != "42" ||
				c.Result == nil || !c.Result.Untrusted || !strings.Contains(c.Result.Message, "<<<UNTRUSTED_OUTPUT ") ||
				!strings.Contains(c.Result.Message, tc.expect) || strings.Contains(c.Result.Message, "other.invalid") ||
				strings.Contains(c.Result.Message, `"holder_intent_id":345`) || c.Result.SHA256 != digest(c.Result.Message) ||
				c.EvidenceID != "sha256:"+c.Result.SHA256 {
				t.Fatal(raw)
			}
			rows[tc.name].Enabled = false
			if submit() != id || len(w.Guard.Audit()) != 1 || posts.Load() != 1 || f.hits.Load() != 0 || f.status() != raw {
				t.Fatal("replay re-dispatched or lost the result")
			}
			if tc.name == knowledge {
				f.post(409, f.work+"/calls", strings.Replace(payload, "CWE-20", "CWE-79", 1))
				f.post(409, f.work+"/calls", f.proposal(leases, leaseArgs))
			}
			history := f.get("/activity")
			if strings.Count(history, `"kind":"running"`) != 1 || !strings.Contains(history, c.EvidenceID) ||
				history != f.req(200, "operator", "GET", ui+"/activity", "") {
				t.Fatal(history)
			}
		})
	}
}

func TestWorkerInvalidProposals(t *testing.T) {
	f, w, _ := setupWorker(t)
	for _, tc := range []struct{ name, args string }{
		{"WebFetch", `{"url":"https://lab.invalid/"}`}, {"WebFetch", leaseArgs},
		{"Bash", leaseArgs}, {"ExecuteExtraTool", queryArgs}, {"list_task_credentials", leaseArgs}, {"wait_for_lease", leaseArgs},
		{leases, `{}`}, {leases, `{"host":""}`}, {leases, `{"host":"."}`}, {leases, `{"host":"lab.invalid","limit":1}`},
		{leases, `{"host":"lab.invalid","query":""}`}, {knowledge, `{"source":"other","query":"x"}`},
		{knowledge, `{"source":"cwe","query":"x","limit":0}`}, {knowledge, `{"source":"cwe","query":"x","limit":6}`},
		{knowledge, `{"source":"cwe","query":"x","limit":"1"}`}, {knowledge, `{"source":"cwe","query":"x","limit":1.1}`},
		{knowledge, `{"source":"cwe","query":" x"}`}, {knowledge, `{"source":"cwe","query":"x","query":"y"}`},
		{knowledge, `{"source":"cwe","Query":"x"}`}, {knowledge, `{"source":"cwe","query":"Bearer private"}`},
		{knowledge, `{"source":"cwe","query":"x","nested":{}}`}, {knowledge, `{"source":"cwe","query":null}`},
	} {
		f.post(400, f.work+"/calls", f.proposal(tc.name, tc.args))
	}
	f.post(403, f.work+"/calls", f.proposal(leases, `{"host":"other.invalid"}`))
	f.post(403, f.work+"/calls", f.proposal(leases, `{"host":"sub.lab.invalid"}`))
	if len(w.Guard.Audit()) != 0 || strings.Contains(f.get("/activity"), pending) {
		t.Fatal("invalid submission persisted or ran")
	}
}

func TestWorkerBindingAndPosture(t *testing.T) {
	for _, why := range []string{"missing", "error", "disabled", "deferred", "unbound", "custom", "kind", "alias", "edited-description", "edited-schema", "no-sandbox", "wrong-task", "unscoped", "judge", "turbo", "gate-off", "no-guard"} {
		t.Run(why, func(t *testing.T) {
			f, w, rows := setupWorker(t)
			body := f.proposal(knowledge, queryArgs)
			id := field[int64](t, f.post(202, f.work+"/calls", body), "call_id")
			r := rows[knowledge]
			switch why {
			case "missing":
				delete(rows, knowledge)
			case "error":
				w.Binding = func(string) (*db.Tool, error) { return r, errors.New("unavailable") }
			case "disabled":
				r.Enabled = false
			case "deferred":
				r.Deferred = true
			case "unbound":
				r.Agents = []string{"planner"}
			case "custom":
				r.System = false
			case "kind":
				r.Kind = "command"
			case "alias":
				r.Key = leases
			case "edited-description":
				r.Description += " changed"
			case "edited-schema":
				r.Schema = []byte(`{"type":"object","properties":{"limit":{"default":2}}}`)
			case "no-sandbox":
				agent.SetSandboxExecutor(nil)
			case "wrong-task":
				w.Sandbox.TaskID = "8"
			case "unscoped":
				w.Sandbox.ScopeDomains = nil
			case "judge":
				w.Scope.Interceptor.SetRulesForTest(nil, knowledge)
			case "turbo":
				w.Scope.Turbo = func() bool { return true }
			case "gate-off":
				w.Scope.Enabled = func() bool { return false }
			case "no-guard":
				w.Guard = nil
			}
			for _, s := range f.tools() {
				if s.Name == knowledge {
					t.Fatal("disabled tool advertised")
				}
			}
			f.req(202, "operator", "POST", decision(id), approve)
			f.wait(denied)
			f.post(403, f.work+"/calls", strings.Replace(body, `"key"`, `"fresh"`, 1))
			if strings.Contains(f.get("/activity"), `"kind":"running"`) {
				t.Fatal("entered handler")
			}
		})
	}
}

func TestWorkerLastGate(t *testing.T) {
	for _, why := range []string{"rewrite", "block", "disable", "panic", "cancel", "pause", "revoke", "lost-scope", "expire", "lost-sandbox"} {
		t.Run(why, func(t *testing.T) {
			f, w, rows := setupWorker(t)
			id := field[int64](t, f.post(202, f.work+"/calls", f.proposal(knowledge, queryArgs)), "call_id")
			entered, release := make(chan struct{}), make(chan struct{})
			w.Guard.Hooks().On(hook.PreToolUse, func(ctx context.Context, ev hook.Event) hook.Result {
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
				}
				switch why {
				case "rewrite":
					return hook.Result{UpdatedInput: []byte(`{"source":"cwe","query":"different","limit":1}`)}
				case "block":
					return hook.Result{Decision: "block"}
				}
				return hook.Result{}
			})
			f.req(202, "operator", "POST", decision(id), approve)
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("missing worker hook")
			}
			want := denied
			switch why {
			case "disable":
				rows[knowledge].Enabled = false
			case "panic":
				w.Binding = func(string) (*db.Tool, error) { panic("simulated dependency failure") }
			case "lost-sandbox":
				agent.SetSandboxExecutor(nil)
			case "cancel":
				f.post(200, fmt.Sprintf("%s/calls/%d/cancel", f.work, id), fmt.Sprintf(`"intent_id":%d,"reason":"stop"`, f.intent))
				want = "cancelled"
			case "revoke":
				f.req(200, "operator", "DELETE", ui+"/credentials", "")
			case "pause", "lost-scope", "expire":
				f.m.Lock()
				if why == "pause" {
					f.m.task.Active = false
				}
				if why == "lost-scope" {
					f.m.task.Scope = nil
				}
				if why == "expire" {
					f.m.task.Now = f.m.task.Now.Add(30 * time.Second)
				}
				f.m.Unlock()
				want = "expired"
			}
			close(release)
			if why != "revoke" {
				f.wait(want)
			}
			raw := f.req(200, "operator", "GET", ui+"/activity", "")
			if strings.Contains(raw, `"kind":"running"`) || why == "revoke" && !strings.Contains(raw, `"kind":"expired"`) {
				t.Fatal(raw)
			}
		})
	}
}

// Lose the acknowledgement of a committed start, or lose the result
// transaction after the handler ran. Neither may authorize another attempt.
type uncertainStore struct {
	*memory
	at        string
	committed bool
	lost      chan struct{}
}

func (u *uncertainStore) update(ctx context.Context, id int64, fn func(task, *ledger) error) error {
	matched := false
	loss := errors.New("simulated storage failure")
	err := u.memory.update(ctx, id, func(t task, l *ledger) error {
		before := len(l.Events)
		if err := fn(t, l); err != nil {
			return err
		}
		if len(l.Events) > before && l.Events[before].Kind == u.at {
			matched = true
			if !u.committed {
				return loss
			}
		}
		return nil
	})
	if matched {
		close(u.lost)
		return loss
	}
	return err
}

func TestWorkerUncertainReceipt(t *testing.T) {
	for _, tc := range []struct {
		name, at, want string
		committed      bool
	}{
		{"lost start acknowledgement", running, unknown, true},
		{"lost receipt", succeeded, unknown, false},
		{"lost receipt acknowledgement", succeeded, succeeded, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, w, _ := setupWorker(t)
			u := &uncertainStore{memory: f.m, at: tc.at, committed: tc.committed, lost: make(chan struct{})}
			f.b.store = u
			var completed atomic.Int32
			w.Guard.Hooks().On(hook.PostToolUse, func(_ context.Context, e hook.Event) hook.Result {
				if !e.IsError {
					completed.Add(1)
				}
				return hook.Result{}
			})
			body := f.proposal(leases, leaseArgs)
			id := field[int64](t, f.post(202, f.work+"/calls", body), "call_id")
			// Execute the approved copy synchronously, so assertions observe
			// the finalizer even if a success was committed before the error.
			runner := *f.b
			f.b.ctx = nil
			var approved call
			if err := json.Unmarshal([]byte(f.req(202, "operator", "POST", decision(id), approve)), &approved); err != nil {
				t.Fatal(err)
			}
			runner.execute(7, approved)
			select {
			case <-u.lost:
			default:
				t.Fatal("expected storage failure")
			}
			// Frozen clock: no sweep can turn running into unknown.
			raw := f.wait(tc.want)
			if tc.want == unknown {
				f.post(409, f.work+"/calls", strings.Replace(body, `"key"`, `"different"`, 1))
				if strings.Contains(raw, `"result"`) || strings.Contains(raw, `"evidence_id"`) {
					t.Fatal(raw)
				}
			} else if !strings.Contains(raw, `"evidence_id"`) {
				t.Fatal("lost the committed receipt")
			}
			replay := f.post(202, f.work+"/calls", body)
			if field[int64](t, replay, "call_id") != id || field[string](t, replay, "status") != tc.want ||
				len(w.Guard.Audit()) != 1 || tc.at == running && completed.Load() != 0 || tc.at == succeeded && completed.Load() != 1 {
				t.Fatal(replay)
			}
		})
	}
}

func TestWorkerLegacyPendingWithoutGrant(t *testing.T) {
	f := setup(t)
	id := f.submit()
	if err := f.m.update(t.Context(), 7, func(_ task, l *ledger) error {
		c := l.lookupCall(id)
		c.Epoch, c.Target = 0, ""
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.req(409, "operator", "POST", decision(id), approve)
	if replay := f.post(202, f.work+"/calls/echo", f.payload); field[string](t, replay, "status") != "expired" || f.hits.Load() != 0 {
		t.Fatal(replay)
	}
}

func TestWorkerLargeResultsStayOnReceipts(t *testing.T) {
	f := setup(t)
	message := strings.Repeat("z", maxOutput-1)
	if err := f.m.update(t.Context(), 7, func(now task, l *ledger) error {
		for n := range 40 {
			p := proposal{RequestKey: fmt.Sprint(n + 1), WorkerID: f.worker, IntentID: f.intent, Tool: knowledge, Arguments: arguments{Source: "cwe", Query: "sample"}}
			c, err := l.submit(now, p, "lab.invalid")
			if err != nil {
				return err
			}
			c.Result = &receipt{Untrusted: true, Message: message, SHA256: digest(message)}
			c.EvidenceID = "sha256:" + c.Result.SHA256
			l.transition(now, c, succeeded, 0)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	summary := f.get("/state")
	if len(summary) > 512<<10 || !field[bool](t, summary, "results_omitted") || !strings.Contains(summary, digest(message)) {
		t.Fatal("oversized state or missing evidence")
	}
	path := api + f.work + "/calls/status?" + f.query + fmt.Sprintf("&intent_id=%d&request_key=1", f.intent)
	if !strings.Contains(f.req(200, f.token, "GET", path, ""), message) {
		t.Fatal("lost receipt")
	}
}

func TestWorkerWithholdsSensitiveResult(t *testing.T) {
	f, _, _ := setupWorker(t)
	// The embedded entry contains the word "Password". Even a harmless
	// match must follow the existing conservative output filter.
	body := f.proposal(knowledge, `{"source":"cwe","query":"CWE-13"}`)
	id := field[int64](t, f.post(202, f.work+"/calls", body), "call_id")
	f.req(202, "operator", "POST", decision(id), approve)
	raw := f.wait(failed)
	if strings.Contains(strings.ToLower(raw), "password") || !strings.Contains(raw, digest("worker result unavailable")) {
		t.Fatal(raw)
	}
}
