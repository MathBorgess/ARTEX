package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// The runner is a deliberately inert MCP peer. ARTEX still discovers and
// dispatches through its real task-scoped MCP bridge, but no target, process,
// model provider, or network tool can be reached through this fixture.
type externalStdioFixtureRunner struct {
	stubSandboxClient
	mu       sync.Mutex
	taskID   string
	server   string
	tool     string
	requests []sandbox.MCPRequest
}

func (r *externalStdioFixtureRunner) MCP(_ context.Context, taskID string, req sandbox.MCPRequest) (sandbox.MCPResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, req)
	if taskID != r.taskID || req.Server != r.server || len(req.ScopeDomains) != 1 || req.ScopeDomains[0] != "lab.invalid" || len(req.ScopeCIDRs) != 0 {
		return sandbox.MCPResponse{}, errors.New("unexpected MCP task, server, or scope")
	}
	switch req.Method {
	case "list":
		return sandbox.MCPResponse{Tools: []sandbox.MCPTool{{
			Name: r.tool, Description: "Read an inert local fixture",
			Schema: map[string]any{"type": "object", "additionalProperties": false,
				"properties": map[string]any{"message": map[string]any{"type": "string"}}, "required": []string{"message"}},
		}}}, nil
	case "call":
		if req.Name != r.tool || string(req.Input) != `{"message":"offline-fixture"}` {
			return sandbox.MCPResponse{}, errors.New("unexpected MCP call")
		}
		result, _ := json.Marshal(actool.Text("offline-result"))
		return sandbox.MCPResponse{Result: result}, nil
	default:
		return sandbox.MCPResponse{}, errors.New("unexpected MCP method")
	}
}

func (r *externalStdioFixtureRunner) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, req := range r.requests {
		if req.Method == "call" {
			n++
		}
	}
	return n
}

type externalStdioRPC struct {
	t      *testing.T
	stdin  io.WriteCloser
	lines  chan []byte
	secret string
	nextID int
}

func (c *externalStdioRPC) request(method string, params any) map[string]any {
	c.t.Helper()
	c.nextID++
	if err := json.NewEncoder(c.stdin).Encode(map[string]any{"jsonrpc": "2.0", "id": c.nextID, "method": method, "params": params}); err != nil {
		c.t.Fatalf("MCP %s write: %v", method, err)
	}
	var line []byte
	select {
	case line = <-c.lines:
		if line == nil {
			c.t.Fatalf("MCP %s closed stdout", method)
		}
	case <-time.After(8 * time.Second):
		c.t.Fatalf("MCP %s timed out", method)
	}
	if bytes.Contains(line, []byte(c.secret)) {
		c.t.Fatalf("MCP %s leaked the scoped credential", method)
	}
	var response map[string]any
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&response); err != nil || response["id"] != json.Number(strconv.Itoa(c.nextID)) || response["error"] != nil {
		c.t.Fatalf("MCP %s invalid response %s: %v", method, line, err)
	}
	result, ok := response["result"].(map[string]any)
	if !ok {
		c.t.Fatalf("MCP %s missing result: %s", method, line)
	}
	return result
}

func (c *externalStdioRPC) tool(name string, args map[string]any) map[string]any {
	c.t.Helper()
	result := c.request("tools/call", map[string]any{"name": "artex_external_" + name, "arguments": args})
	if result["isError"] == true {
		c.t.Fatalf("MCP %s rejected: %v", name, result["content"])
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) != 1 {
		c.t.Fatalf("MCP %s content: %#v", name, result)
	}
	text, ok := content[0].(map[string]any)["text"].(string)
	if !ok {
		c.t.Fatalf("MCP %s text: %#v", name, result)
	}
	var wrapped map[string]any
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	if err := dec.Decode(&wrapped); err != nil {
		c.t.Fatalf("MCP %s data: %v", name, err)
	}
	data, ok := wrapped["untrusted_data"].(map[string]any)
	if !ok {
		c.t.Fatalf("MCP %s missing untrusted data", name)
	}
	return data
}

func externalStdioJSON(t *testing.T, client *http.Client, token, method, url, body string, status int) map[string]any {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != status {
		t.Fatalf("%s %s: HTTP %d, want %d", method, req.URL.Path, resp.StatusCode, status)
	}
	var out map[string]any
	dec := json.NewDecoder(resp.Body)
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func externalStdioID(t *testing.T, data map[string]any, key string) string {
	t.Helper()
	id, ok := data[key].(json.Number)
	if !ok || id.String() == "0" {
		t.Fatalf("missing %s in %#v", key, data)
	}
	return id.String()
}

func TestExternalHarnessStdioToPanelWithInertMCP(t *testing.T) {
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
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	created, err := pg.CreateTaskWithOptions("external stdio fixture", "read offline fixture", db.TaskCreateOptions{
		TimeoutSeconds: 120,
		InterceptRules: []db.TaskInterceptRuleInput{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "lab.invalid"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteTask(created.ID) }()
	if _, err := pg.Exec(`UPDATE tasks SET control_mode='external' WHERE id=$1`, created.ID); err != nil {
		t.Fatal(err)
	}
	taskID := strconv.FormatInt(created.ID, 10)
	serverName := fmt.Sprintf("external-e2e-%d", time.Now().UnixNano())
	toolName := "mcp__" + serverName + "__read"
	mcpID, err := pg.SaveMCP(&db.MCPServer{Name: serverName, Transport: "stdio", Command: "/this-path-is-never-executed", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteMCP(mcpID) }()
	workerAgent, err := pg.GetAgentByKey("worker")
	if err != nil || workerAgent == nil {
		t.Fatalf("worker agent: %v", err)
	}
	previousMCP, err := pg.AgentVisible(workerAgent.ID, "mcp")
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetAgentVisibilityKind(workerAgent.ID, "mcp", []int64{mcpID}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.SetAgentVisibilityKind(workerAgent.ID, "mcp", previousMCP) }()
	t.Setenv("ARTEX_EXTERNAL_MCP_TOOLS", toolName)

	f := memPrincipalFixture(t)
	s := f.s
	s.ctx = t.Context()
	ic := intercept.New(pg)
	runtime := &Task{ID: taskID, ExpID: created.ExplorationID, ControlMode: db.ControlModeExternal, Guard: guard.NewWithInterceptor(ic), interceptor: ic}
	runtime.targetGate.Store(true)
	s.m = &Manager{pg: pg, tasks: map[string]*Task{taskID: runtime}, dir: t.TempDir()}
	s.skillDir = t.TempDir()
	s.sandboxMode = sandbox.ModeRequired
	runner := &externalStdioFixtureRunner{taskID: taskID, server: serverName, tool: toolName}
	runner.health = sandbox.HealthResponse{OK: true, Docker: true}
	s.sandboxClient = runner
	previousExecutor := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	defer agent.SetSandboxExecutor(previousExecutor)
	workerRuntime := s.externalWorker(t.Context(), created.ID, "lab.invalid")
	if workerRuntime == nil {
		t.Fatal("external worker runtime was unavailable")
	}
	workerCatalog, cleanup, err := workerRuntime.MCPTools(t.Context())
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil || len(workerCatalog) != 1 || workerCatalog[0].Name() != toolName {
		t.Fatalf("task MCP binding unavailable: tools=%v, error=%v", workerCatalog, err)
	}
	operator, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), f.artex, 3)
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(s.Handler())
	defer httpServer.Close()
	panel := httpServer.URL + "/api/tasks/" + taskID + "/external"
	credential := externalStdioJSON(t, httpServer.Client(), operator, "POST", panel+"/credentials", "{}", 200)
	token, ok := credential["token"].(string)
	if !ok || !strings.HasPrefix(token, "artex_ext_") {
		t.Fatal("operator did not receive a task credential")
	}

	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(t.TempDir(), "artex-mcp-server")
	build := exec.Command("go", "build", "-o", binary, "./cmd/artex-mcp-server")
	build.Dir = root
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build stdio adapter: %v\n%s", err, output)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, binary)
	// The scoped credential is sent only in the child environment, never argv.
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "ARTEX_TOKEN=") && !strings.HasPrefix(entry, "ARTEX_EXTERNAL_TOKEN=") && !strings.HasPrefix(entry, "ARTEX_EXTERNAL_MODE=") && !strings.HasPrefix(entry, "ARTEX_URL=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "ARTEX_URL="+httpServer.URL, "ARTEX_EXTERNAL_TOKEN="+token)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		cancel()
		_ = cmd.Wait()
	}()
	client := &externalStdioRPC{t: t, stdin: stdin, lines: make(chan []byte, 8), secret: token}
	go func() {
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 64<<10), 1<<20)
		for scanner.Scan() {
			client.lines <- bytes.Clone(scanner.Bytes())
		}
		close(client.lines)
	}()
	init := client.request("initialize", map[string]any{})
	if init["protocolVersion"] != "2024-11-05" {
		t.Fatalf("unexpected MCP protocol: %#v", init)
	}
	catalog := client.request("tools/list", map[string]any{})
	tools, ok := catalog["tools"].([]any)
	if !ok || len(tools) == 0 {
		t.Fatalf("missing external MCP tools: %#v", catalog)
	}
	for _, tool := range tools {
		if tool.(map[string]any)["name"] == "artex_external_call_decide" {
			t.Fatal("operator approval exposed to controller")
		}
	}
	if os.Getenv("ARTEX_CODEX_SMOKE") == "1" {
		for _, want := range []string{"artex_external_worker_tools", "artex_external_call_submit", "artex_external_call_status"} {
			found := false
			for _, tool := range tools {
				found = found || tool.(map[string]any)["name"] == want
			}
			if !found {
				t.Fatalf("Codex preflight: adapter omitted %s", want)
			}
		}
	}
	attach := client.tool("controller_attach", map[string]any{"task_id": taskID, "harness": "stdio-fixture", "session_id": "root"})
	lease := map[string]any{"task_id": taskID, "controller_id": externalStdioID(t, attach, "controller_id"), "lease_epoch": externalStdioID(t, attach, "lease_epoch")}
	intentArgs := map[string]any{"task_id": taskID, "controller_id": lease["controller_id"], "lease_epoch": lease["lease_epoch"], "session_id": "child", "purpose": "read inert fixture", "target": "lab.invalid"}
	intent := client.tool("intent_create", intentArgs)
	intentID := externalStdioID(t, intent, "intent_id")
	worker := client.tool("worker_open", map[string]any{"task_id": taskID, "controller_id": lease["controller_id"], "lease_epoch": lease["lease_epoch"], "intent_id": intentID, "session_id": "child"})
	workerID := externalStdioID(t, worker, "worker_id")
	bound := map[string]any{"task_id": taskID, "controller_id": lease["controller_id"], "lease_epoch": lease["lease_epoch"], "intent_id": intentID, "worker_id": workerID}
	liveTools := client.tool("worker_tools", bound)
	listed := false
	for _, entry := range liveTools["tools"].([]any) {
		if entry.(map[string]any)["name"] == toolName {
			listed = true
		}
	}
	if !listed {
		t.Fatalf("fake MCP tool missing from worker catalog: %#v", liveTools)
	}
	submitArgs := map[string]any{"task_id": taskID, "controller_id": lease["controller_id"], "lease_epoch": lease["lease_epoch"], "intent_id": intentID, "worker_id": workerID, "request_key": "offline-1", "tool": toolName, "arguments": map[string]any{"message": "offline-fixture"}}
	proposal := client.tool("call_submit", submitArgs)
	callID := externalStdioID(t, proposal, "call_id")
	if proposal["status"] != "pending_approval" || runner.callCount() != 0 {
		t.Fatalf("tool ran before operator approval: %#v", proposal)
	}
	decision := externalStdioJSON(t, httpServer.Client(), operator, "POST", panel+"/calls/"+callID+"/decision", `{"decision":"approve"}`, 202)
	if externalStdioID(t, decision, "call_id") != callID {
		t.Fatal("approval changed call ID")
	}
	statusArgs := map[string]any{"task_id": taskID, "controller_id": lease["controller_id"], "lease_epoch": lease["lease_epoch"], "intent_id": intentID, "worker_id": workerID, "request_key": "offline-1"}
	var receipt map[string]any
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		receipt = client.tool("call_status", statusArgs)
		if receipt["status"] == "succeeded" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	result := receipt["result"].(map[string]any)
	message, _ := result["message"].(string)
	if receipt["status"] != "succeeded" || externalStdioID(t, receipt, "call_id") != callID || receipt["evidence_id"] == "" || result["untrusted"] != true || !strings.Contains(message, "offline-result") {
		t.Fatalf("missing durable MCP receipt: %#v", receipt)
	}
	if runner.callCount() != 1 || len(runner.execs) != 0 || len(runtime.Guard.Audit()) != 1 {
		t.Fatalf("unexpected dispatch: MCP calls=%d, shell calls=%d, guard records=%d", runner.callCount(), len(runner.execs), len(runtime.Guard.Audit()))
	}
	replay := client.tool("call_submit", submitArgs)
	if externalStdioID(t, replay, "call_id") != callID || runner.callCount() != 1 {
		t.Fatal("request_key replay dispatched a second tool call")
	}
	controllerState := client.tool("task_state", lease)
	operatorState := externalStdioJSON(t, httpServer.Client(), operator, "GET", panel+"/state", "", 200)
	for _, state := range []map[string]any{controllerState, operatorState} {
		calls, ok := state["calls"].([]any)
		if !ok || len(calls) != 1 || externalStdioID(t, calls[0].(map[string]any), "call_id") != callID {
			t.Fatalf("state lost call ID: %#v", state)
		}
	}
	activity := client.tool("activity", lease)
	operatorActivity := externalStdioJSON(t, httpServer.Client(), operator, "GET", panel+"/activity", "", 200)
	visual := client.tool("visual_state", lease)
	for _, page := range []map[string]any{activity, operatorActivity} {
		if page["next_cursor"] != activity["next_cursor"] {
			t.Fatalf("MCP and panel cursors differ: %#v", page)
		}
		found := false
		for _, event := range page["events"].([]any) {
			e := event.(map[string]any)
			if e["call_id"] == json.Number(callID) && e["evidence_id"] == receipt["evidence_id"] {
				found = true
			}
		}
		if !found {
			t.Fatalf("activity lacks call evidence: %#v", page)
		}
	}
	if visual["next_cursor"] != activity["next_cursor"] || visual["panel_url"] != httpServer.URL+"/function/tasks/detail?id="+taskID {
		t.Fatalf("visual projection differs from panel: %#v", visual)
	}
	graph := visual["graph"].([]any)
	foundEdge := false
	for _, item := range graph {
		edge := item.(map[string]any)
		if edge["kind"] == "call" && edge["id"] == json.Number(callID) {
			foundEdge = true
		}
	}
	if !foundEdge {
		t.Fatalf("visual graph lost call ID: %#v", graph)
	}
	if os.Getenv("ARTEX_CODEX_SMOKE") == "1" {
		externalCodexHarnessSmoke(t, binary, httpServer.URL, panel, taskID, token, operator, lease, intentID, workerID)
	}
}

// Run with ARTEX_CODEX_SMOKE=1 and a dedicated ARTEX_PG_DSN to exercise a
// real harness model. The regular E2E test stays deterministic and offline.
// Codex sees only the scoped ARTEX token through its temporary environment;
// neither the token nor MCP settings are written to Codex's global config.
func externalCodexHarnessSmoke(t *testing.T, adapter, baseURL, panel, taskID, token, operator string, lease map[string]any, intentID, workerID string) {
	t.Helper()
	codex, err := exec.LookPath("codex")
	if err != nil {
		t.Fatalf("ARTEX_CODEX_SMOKE requires Codex CLI: %v", err)
	}
	version, err := exec.Command(codex, "--version").Output()
	if err != nil {
		t.Fatalf("Codex CLI version: %v", err)
	}
	model := os.Getenv("ARTEX_CODEX_SMOKE_MODEL")
	if model == "" {
		model = "gpt-6-sol"
	}
	t.Logf("Codex harness: %s; requested model: %s", strings.TrimSpace(string(version)), model)
	commandConfig := "mcp_servers.artex.command=" + strconv.Quote(adapter)
	const envConfig = `mcp_servers.artex.env_vars=["ARTEX_URL","ARTEX_EXTERNAL_TOKEN"]`
	// Codex's stdio launcher filters inherited variables. Confirm that the
	// temporary override names the adapter and explicitly forwards both values.
	preflight := exec.Command(codex, "mcp", "get", "artex", "--json", "-c", commandConfig, "-c", envConfig, "-c", "mcp_servers.artex.required=true")
	configuration, err := preflight.Output()
	if err != nil || bytes.Contains(configuration, []byte(token)) {
		t.Fatalf("Codex MCP configuration preflight failed: %v", err)
	}
	var configured struct {
		Enabled   bool `json:"enabled"`
		Transport struct {
			Command string   `json:"command"`
			EnvVars []string `json:"env_vars"`
		} `json:"transport"`
	}
	if json.Unmarshal(configuration, &configured) != nil || !configured.Enabled || configured.Transport.Command != adapter ||
		!slices.Contains(configured.Transport.EnvVars, "ARTEX_URL") || !slices.Contains(configured.Transport.EnvVars, "ARTEX_EXTERNAL_TOKEN") {
		t.Fatalf("Codex MCP configuration does not expose the fixture adapter: %s", configuration)
	}

	const requestKey = "codex-smoke-echo-1"
	const message = "codex-fixture"
	prompt := fmt.Sprintf(`Use only the ARTEX MCP server named artex. This is a synthetic, offline fixture. Do not use shell commands, web access, other MCP servers, or any real target.

Task ID: %s
Controller ID: %s
Lease epoch: %s
Intent ID: %s
Worker ID: %s

Call artex_external_worker_tools to inspect the worker catalog. Choose the inert echo tool from that catalog. Call artex_external_call_submit with request_key %q, tool echo, and arguments {"message":%q}, using the IDs above. This call requires operator approval; the test fixture will approve it. Poll artex_external_call_status by request_key until the status is succeeded and the receipt has an evidence_id. In your final message, report only the call_id, evidence_id, status and echoed message.`, taskID, lease["controller_id"], lease["lease_epoch"], intentID, workerID, requestKey, message)
	// Keep the harness out of the repository so its own project instructions do
	// not introduce unrelated tools or tasks. The MCP adapter is the only peer.
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, codex, "--no-daemon", "exec", "--ephemeral", "--ignore-user-config", "--skip-git-repo-check", "--sandbox", "read-only", "--json", "-C", t.TempDir(), "-m", model,
		"-c", `approval_policy="never"`,
		"-c", commandConfig,
		"-c", envConfig,
		"-c", `mcp_servers.artex.tools.artex_external_call_submit.approval_mode="approve"`,
		"-c", "mcp_servers.artex.required=true", prompt)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "ARTEX_TOKEN=") && !strings.HasPrefix(entry, "ARTEX_EXTERNAL_TOKEN=") && !strings.HasPrefix(entry, "ARTEX_EXTERNAL_MODE=") && !strings.HasPrefix(entry, "ARTEX_URL=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "ARTEX_URL="+baseURL, "ARTEX_EXTERNAL_TOKEN="+token)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start Codex harness: %v", err)
	}
	finished := make(chan error, 1)
	go func() { finished <- cmd.Wait() }()

	client := &http.Client{Timeout: 3 * time.Second}
	approved := false
	for {
		select {
		case runErr := <-finished:
			if bytes.Contains(output.Bytes(), []byte(token)) {
				t.Fatal("Codex output exposed the scoped ARTEX credential")
			}
			if runErr != nil {
				t.Fatalf("Codex harness failed: %v\n%s", runErr, truncateCodexOutput(output.String()))
			}
			if !approved {
				t.Fatalf("Codex harness exited without submitting echo for approval:\n%s", truncateCodexOutput(output.String()))
			}
			state := externalStdioJSON(t, client, operator, "GET", panel+"/state", "", 200)
			for _, raw := range state["calls"].([]any) {
				call := raw.(map[string]any)
				if call["request_key"] != requestKey {
					continue
				}
				result, _ := call["result"].(map[string]any)
				if call["tool"] != "echo" || call["status"] != "succeeded" || call["evidence_id"] == "" || result["message"] != message {
					t.Fatalf("Codex call lacks verified echo receipt: %#v", call)
				}
				if !strings.Contains(output.String(), "artex_external_call_submit") || !strings.Contains(output.String(), "artex_external_call_status") {
					t.Fatalf("Codex trace lacks MCP submit/status calls:\n%s", truncateCodexOutput(output.String()))
				}
				t.Logf("Codex MCP echo succeeded: call_id=%v evidence_id=%v status=%v", call["call_id"], call["evidence_id"], call["status"])
				return
			}
			t.Fatalf("Codex echo receipt absent from operator panel: %#v", state["calls"])
		case <-ctx.Done():
			<-finished
			if bytes.Contains(output.Bytes(), []byte(token)) {
				t.Fatal("Codex output exposed the scoped ARTEX credential")
			}
			t.Fatalf("Codex harness timed out: %v\n%s", ctx.Err(), truncateCodexOutput(output.String()))
		case <-time.After(200 * time.Millisecond):
			if approved {
				continue
			}
			state := externalStdioJSON(t, client, operator, "GET", panel+"/state", "", 200)
			for _, raw := range state["calls"].([]any) {
				call := raw.(map[string]any)
				if call["request_key"] == requestKey && call["status"] == "pending_approval" && call["tool"] == "echo" {
					callID := externalStdioID(t, call, "call_id")
					_ = externalStdioJSON(t, client, operator, "POST", panel+"/calls/"+callID+"/decision", `{"decision":"approve"}`, 202)
					approved = true
					break
				}
			}
		}
	}
}

func truncateCodexOutput(out string) string {
	if len(out) > 4000 {
		return out[:2000] + "\n... output truncated ...\n" + out[len(out)-2000:]
	}
	return out
}
