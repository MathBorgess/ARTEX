package external

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

const fixtureExecArgs = `{"profile":"fixture_printf","args":["fixture"],"timeout_ms":1000}`

type fixtureExecRunner struct {
	mu       sync.Mutex
	requests []sandbox.ExecRequest
	response sandbox.ExecResponse
	err      error
}

func (r *fixtureExecRunner) Exec(_ context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if taskID != "7" {
		return sandbox.ExecResponse{}, errors.New("unexpected task")
	}
	r.requests = append(r.requests, req)
	return r.response, r.err
}

func (r *fixtureExecRunner) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.requests)
}

func installFixtureExec(t *testing.T, w *Worker, runner *fixtureExecRunner, enabled *atomic.Bool) {
	t.Helper()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	w.Sandbox.RefreshScope = func(context.Context) ([]string, []string, error) {
		return []string{"lab.invalid"}, nil, nil
	}
	w.Sandbox.ResolveDeny = func(context.Context) ([]sandbox.DenyRule, error) { return nil, nil }
	w.SandboxTool = func(context.Context) actool.CoreTool {
		if !enabled.Load() {
			return nil
		}
		return SandboxExecFixtureTool("lab.invalid", func(context.Context) bool { return enabled.Load() })
	}
}

func TestSandboxExecSchemaAndByteLimits(t *testing.T) {
	for _, raw := range []string{
		`{}`, `{"profile":"fixture_printf","args":[],"timeout_ms":1000}`,
		`{"profile":"fixture_printf","args":["a","b"],"timeout_ms":1000}`,
		`{"profile":"shell","args":["fixture"],"timeout_ms":1000}`,
		`{"profile":"fixture_printf","args":["fixture"],"timeout_ms":0}`,
		`{"profile":"fixture_printf","args":["fixture"],"timeout_ms":5001}`,
		`{"profile":"fixture_printf","args":["fixture"],"timeout_ms":1000,"executable":"/bin/sh"}`,
		`{"profile":"fixture_printf","args":["fixture"],"timeout_ms":1000,"command":"bash -c id"}`,
		`{"profile":"fixture_printf","args":["x\u0000y"],"timeout_ms":1000}`,
		`{"profile":"fixture_printf","args":["x\u001b[2Jy"],"timeout_ms":1000}`,
		`{"profile":"fixture_printf","args":["x\ry"],"timeout_ms":1000}`,
		`{"profile":"fixture_printf","args":["x\ty"],"timeout_ms":1000}`,
		`{"profile":"fixture_printf","args":["x\u202ey"],"timeout_ms":1000}`,
		`{"profile":"fixture_printf","args":["x\u2028y"],"timeout_ms":1000}`,
		`{"profile":"fixture_printf","args":["x\u2029y"],"timeout_ms":1000}`,
		`{"profile":"fixture_printf","args":["api_key=x"],"timeout_ms":1000}`,
		`{"profile":"fixture_printf","args":["` + strings.Repeat("a", 257) + `"],"timeout_ms":1000}`,
		`{"profile":"fixture_printf","args":["` + strings.Repeat("é", 129) + `"],"timeout_ms":1000}`,
		`{"profile":"fixture_printf","args":["ok"],"timeout_ms":1000,"args":["changed"]}`,
	} {
		if _, err := parseSandboxExecInput(json.RawMessage(raw)); err == nil {
			t.Fatalf("accepted malformed profile input: %s", raw)
		}
	}
	if _, err := parseSandboxExecInput(json.RawMessage(fixtureExecArgs)); err != nil {
		t.Fatalf("valid fixture denied: %v", err)
	}
	if _, err := parseSandboxExecInput(append(json.RawMessage(`{"profile":"fixture_printf","args":["`), 0xff)); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
}

func TestSandboxExecByteLimitAtBrokerAdmission(t *testing.T) {
	f, w, _ := setupWorker(t)
	var enabled atomic.Bool
	enabled.Store(true)
	runner := &fixtureExecRunner{}
	installFixtureExec(t, w, runner, &enabled)
	tooLong := `{"profile":"fixture_printf","args":["` + strings.Repeat("é", 129) + `"],"timeout_ms":1000}`
	f.post(400, f.work+"/calls", f.proposal(SandboxExec, tooLong))
	if runner.count() != 0 || len(f.tools()) != 4 {
		t.Fatal("invalid bytes were approved or profile disappeared")
	}
}

func TestSandboxExecApprovalReplayAndRunnerReceipt(t *testing.T) {
	f, w, _ := setupWorker(t)
	var enabled atomic.Bool
	enabled.Store(true)
	runner := &fixtureExecRunner{response: sandbox.ExecResponse{ExitCode: 0, Stdout: "fixture"}}
	installFixtureExec(t, w, runner, &enabled)
	tools := f.tools()
	if len(tools) != 4 || tools[3].Name != SandboxExec || tools[3].Schema["additionalProperties"] != false {
		t.Fatalf("profile absent from closed catalog: %+v", tools)
	}
	payload := f.proposal(SandboxExec, fixtureExecArgs)
	id := field[int64](t, f.post(202, f.work+"/calls", payload), "call_id")
	if runner.count() != 0 || field[string](t, f.status(), "status") != pending {
		t.Fatal("runner called before operator approval")
	}
	f.req(202, "operator", "POST", decision(id), approve)
	result := f.wait(succeeded)
	if runner.count() != 1 || !strings.Contains(result, "fixture") || field[int64](t, f.post(202, f.work+"/calls", payload), "call_id") != id {
		t.Fatalf("missing complete runner receipt or replay dispatched: %s", result)
	}
	runner.mu.Lock()
	req := runner.requests[0]
	runner.mu.Unlock()
	if !reflect.DeepEqual(req.Argv, []string{"/usr/bin/printf", "%s", "fixture"}) ||
		req.Workdir != "/workspace" || req.TimeoutMS != 1000 || len(req.Env) != 0 ||
		!reflect.DeepEqual(req.ScopeDomains, []string{"lab.invalid"}) || len(req.ScopeCIDRs) != 0 {
		t.Fatalf("worker request escaped reviewed profile: %+v", req)
	}
	if runner.count() != 1 {
		t.Fatal("same request_key ran more than once")
	}
	f.post(409, f.work+"/calls", strings.Replace(payload, "fixture", "changed", 1))
}

func TestSandboxExecRevocationAndUnknownOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response sandbox.ExecResponse
		err      error
		want     string
	}{
		{"transport", sandbox.ExecResponse{}, errors.New("receipt lost"), unknown},
		{"timeout", sandbox.ExecResponse{TimedOut: true}, nil, unknown},
		{"truncated", sandbox.ExecResponse{Truncated: true}, nil, unknown},
		{"bad_stdout", sandbox.ExecResponse{Stdout: "changed"}, nil, unknown},
		{"nonzero", sandbox.ExecResponse{ExitCode: 2, Stderr: "rejected"}, nil, failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, w, _ := setupWorker(t)
			var enabled atomic.Bool
			enabled.Store(true)
			runner := &fixtureExecRunner{response: tc.response, err: tc.err}
			installFixtureExec(t, w, runner, &enabled)
			payload := f.proposal(SandboxExec, fixtureExecArgs)
			id := field[int64](t, f.post(202, f.work+"/calls", payload), "call_id")
			f.req(202, "operator", "POST", decision(id), approve)
			if raw := f.wait(tc.want); runner.count() != 1 || field[string](t, raw, "status") != tc.want {
				t.Fatalf("outcome not durable: %s", raw)
			}
			if field[int64](t, f.post(202, f.work+"/calls", payload), "call_id") != id || runner.count() != 1 {
				t.Fatal("ambiguous command replayed")
			}
		})
	}
	// Profile changes between proposal and approval remove the live handler.
	f, w, _ := setupWorker(t)
	var enabled atomic.Bool
	enabled.Store(true)
	runner := &fixtureExecRunner{response: sandbox.ExecResponse{Stdout: "fixture"}}
	installFixtureExec(t, w, runner, &enabled)
	id := field[int64](t, f.post(202, f.work+"/calls", f.proposal(SandboxExec, fixtureExecArgs)), "call_id")
	enabled.Store(false)
	f.req(202, "operator", "POST", decision(id), approve)
	if raw := f.wait(denied); runner.count() != 0 || field[string](t, raw, "status") != denied {
		t.Fatalf("revoked profile still dispatched: %s", raw)
	}
}

func TestSandboxExecTaskWideFence(t *testing.T) {
	f, w, _ := setupWorker(t)
	var enabled atomic.Bool
	enabled.Store(true)
	runner := &fixtureExecRunner{response: sandbox.ExecResponse{Stdout: "fixture"}}
	installFixtureExec(t, w, runner, &enabled)
	first := field[int64](t, f.post(202, f.work+"/calls", f.proposal(SandboxExec, fixtureExecArgs)), "call_id")
	secondIntent := field[int64](t, f.post(200, "/intents", `"purpose":"parallel","session_id":"other","target":"lab.invalid"`), "intent_id")
	secondWorker := field[int64](t, f.post(200, "/workers", fmt.Sprintf(`"session_id":"other","model":"worker","intent_id":%d`, secondIntent)), "worker_id")
	secondPath := fmt.Sprintf("/workers/%d/calls", secondWorker)
	f.post(409, secondPath, fmt.Sprintf(`"intent_id":%d,"request_key":"parallel","tool":%q,"arguments":%s`, secondIntent, SandboxExec, fixtureExecArgs))
	if runner.count() != 0 {
		t.Fatal("fenced call reached the runner")
	}
	f.req(202, "operator", "POST", decision(first), approve)
	f.wait(succeeded)
}

func TestSandboxExecFenceCoversMCPAndHTTPAcrossWorkers(t *testing.T) {
	for _, tool := range []string{SandboxExec, HTTPGet, "mcp__fixture__scope"} {
		l := &ledger{Calls: []*call{{proposal: proposal{Tool: SandboxExec, WorkerID: 1}, State: pending}}}
		if !l.sandboxResourceBusy(tool) {
			t.Fatalf("active sandbox command did not fence %s", tool)
		}
		l.Calls[0].Tool = tool
		if !l.sandboxResourceBusy(SandboxExec) {
			t.Fatalf("sandbox command ignored active %s", tool)
		}
	}
	if (&ledger{Calls: []*call{{proposal: proposal{Tool: "list_assets"}, State: pending}}}).sandboxResourceBusy(SandboxExec) {
		t.Fatal("read-only native call should not occupy the runner")
	}
}
