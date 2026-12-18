package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	"golang.org/x/sys/unix"
)

func bhTestCall(t *testing.T, a bugHunterAdapter, short, input, scope string) map[string]any {
	t.Helper()
	result, err := a.call(t.Context(), sandbox.MCPRequest{
		Server: bugHunterServerName, Method: "call", Name: a.toolName(short),
		Input: json.RawMessage(input), ScopeDomains: []string{scope},
	})
	if err != nil || result.IsError {
		t.Fatalf("%s: result=%+v error=%v", short, result, err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(result.Flatten()), &out); err != nil {
		t.Fatalf("%s: %v: %q", short, err, result.Flatten())
	}
	return out
}

func bhWrite(t *testing.T, root, rel, contents string) {
	t.Helper()
	path := filepath.Join(root, "bughunter", rel)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestBugHunterCatalogHas25TaskScopedContracts(t *testing.T) {
	a := bugHunterAdapter{workspace: t.TempDir()}
	descriptors := a.descriptors()
	if len(descriptors) != 25 {
		t.Fatalf("descriptors=%d", len(descriptors))
	}
	seen := map[string]bool{}
	bytesUsed := 0
	for _, d := range descriptors {
		if seen[d.Name] || !strings.HasPrefix(d.Name, "mcp__artex-bughunter__") || d.Schema["additionalProperties"] != false {
			t.Fatalf("invalid descriptor: %+v", d)
		}
		encoded, err := json.Marshal(struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			Schema      map[string]any `json:"inputSchema"`
		}{d.Name, d.Description, d.Schema})
		if err != nil || len(d.Name) > 128 || len(encoded) > 8<<10 {
			t.Fatalf("descriptor would be omitted by the broker catalog: %s: bytes=%d error=%v", d.Name, len(encoded), err)
		}
		bytesUsed += len(encoded)
		seen[d.Name] = true
		if bugHunterPlanNames[strings.TrimPrefix(d.Name, "mcp__artex-bughunter__")] && !strings.Contains(d.Description, "plan_only=true") {
			t.Fatalf("composite does not announce plan-only behavior: %+v", d)
		}
	}
	if bytesUsed > 256<<10 {
		t.Fatalf("BugHunter descriptors exceed broker catalog byte limit: %d", bytesUsed)
	}
	for _, short := range bugHunterNames {
		if !seen[a.toolName(short)] {
			t.Fatalf("missing %s", short)
		}
	}
}

func TestBugHunterCompositeToolsOnlyPlanAtomicCalls(t *testing.T) {
	a := bugHunterAdapter{workspace: t.TempDir()}
	for _, tc := range []struct{ name, input string }{
		{"bughunter_research", `{"target":"lab.invalid","mode":"FULL"}`},
		{"bughunter_recon", `{"target":"lab.invalid"}`},
		{"bughunter_hunt", `{"target":"lab.invalid"}`},
		{"bughunter_hunt_class", `{"target":"lab.invalid","vuln_class":"idor"}`},
	} {
		out := bhTestCall(t, a, tc.name, tc.input, "lab.invalid")
		if out["status"] != "plan_ready" || out["plan_only"] != true || out["network_effect"] != false {
			t.Fatalf("%s did more than plan: %+v", tc.name, out)
		}
		steps, ok := out["steps"].([]any)
		if !ok || len(steps) == 0 {
			t.Fatalf("%s missing steps: %+v", tc.name, out)
		}
		for _, item := range steps {
			step := item.(map[string]any)
			name := strings.TrimPrefix(step["tool"].(string), "mcp__artex-bughunter__")
			if !slices.Contains(bugHunterNames, name) || bugHunterPlanNames[name] {
				t.Fatalf("%s references a composite or unknown step: %+v", tc.name, step)
			}
		}
	}
	if entries, err := os.ReadDir(a.workspace); err != nil || len(entries) != 0 {
		t.Fatalf("planning wrote task files: entries=%v error=%v", entries, err)
	}
}

func TestBugHunterScopeTaskFilesAndFindingTraversal(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	bhWrite(t, first, "recon/lab.invalid/subdomains/all.txt", "a.lab.invalid\nb.lab.invalid\n")
	bhWrite(t, second, "recon/lab.invalid/subdomains/all.txt", "other.lab.invalid\n")
	bhWrite(t, first, "findings/lab.invalid/one.md", "Evidence for lab.invalid")
	bhWrite(t, first, "findings/lab.invalid/sensitive.md", "Authorization: Basic Zm9vOmJhcg==")
	bhWrite(t, first, "findings/other.invalid/secret.md", "another target")
	a := bugHunterAdapter{workspace: first}
	out := bhTestCall(t, a, "bughunter_subdomains", `{"target":"lab.invalid"}`, "lab.invalid")
	if out["total"] != float64(2) || out["items"].([]any)[0] != "a.lab.invalid" {
		t.Fatalf("wrong task artifacts: %+v", out)
	}
	out = bhTestCall(t, bugHunterAdapter{workspace: second}, "bughunter_subdomains", `{"target":"lab.invalid"}`, "lab.invalid")
	if out["total"] != float64(1) || out["items"].([]any)[0] != "other.lab.invalid" {
		t.Fatalf("cross-task result: %+v", out)
	}
	out = bhTestCall(t, a, "bughunter_subdomains", `{"target":"other.invalid"}`, "lab.invalid")
	if out["status"] != "denied" {
		t.Fatalf("caller changed scope: %+v", out)
	}
	for _, bad := range []string{"/etc/passwd", "../other.invalid/secret.md", "x/../../other.invalid/secret.md"} {
		input, _ := json.Marshal(map[string]string{"target": "lab.invalid", "path": bad})
		out = bhTestCall(t, a, "bughunter_get_finding", string(input), "lab.invalid")
		if out["status"] != "denied" {
			t.Fatalf("finding path %q escaped: %+v", bad, out)
		}
	}
	out = bhTestCall(t, a, "bughunter_get_finding", `{"target":"lab.invalid","path":"sensitive.md"}`, "lab.invalid")
	if strings.Contains(fmt.Sprint(out), "Zm9vOmJhcg") || out["content_preview"] != "[redacted]" {
		t.Fatalf("finding preview leaked a credential: %+v", out)
	}
	outside := filepath.Join(first, "outside.md")
	if err := os.WriteFile(outside, []byte("outside marker"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(first, "bughunter/findings/lab.invalid/link.md")); err != nil {
		t.Fatal(err)
	}
	result, err := a.call(t.Context(), sandbox.MCPRequest{Name: a.toolName("bughunter_get_finding"),
		Input: json.RawMessage(`{"target":"lab.invalid","path":"link.md"}`), ScopeDomains: []string{"lab.invalid"}})
	if err == nil && strings.Contains(result.Flatten(), "outside marker") {
		t.Fatal("symlink disclosed a file outside the finding root")
	}
	if err := os.Symlink("lab.invalid", filepath.Join(first, "bughunter/findings/alias.invalid")); err != nil {
		t.Fatal(err)
	}
	result, err = a.call(t.Context(), sandbox.MCPRequest{Name: a.toolName("bughunter_get_finding"),
		Input: json.RawMessage(`{"target":"alias.invalid","path":"one.md"}`), ScopeDomains: []string{"alias.invalid"}})
	if err == nil && strings.Contains(result.Flatten(), "Evidence for lab.invalid") {
		t.Fatal("symlink disclosed another target's finding")
	}
	result, err = a.call(t.Context(), sandbox.MCPRequest{Name: a.toolName("bughunter_list_findings"),
		Input: json.RawMessage(`{"target":"alias.invalid"}`), ScopeDomains: []string{"alias.invalid"}})
	if err == nil && strings.Contains(result.Flatten(), "one.md") {
		t.Fatal("symlink disclosed another target's finding list")
	}
}

func TestBugHunterLeadUpdateAndCachedProgram(t *testing.T) {
	root := t.TempDir()
	bhWrite(t, root, "memory/leads/lab.invalid.jsonl", "{\"id\":\"lead-1\",\"status\":\"new\",\"priority\":\"high\",\"target\":\"lab.invalid\"}\n")
	a := bugHunterAdapter{workspace: root}
	out := bhTestCall(t, a, "bughunter_next_lead", `{"target":"lab.invalid"}`, "lab.invalid")
	if out["lead"].(map[string]any)["id"] != "lead-1" {
		t.Fatalf("next lead: %+v", out)
	}
	out = bhTestCall(t, a, "bughunter_update_lead", `{"target":"lab.invalid","lead_id":"lead-1","status":"investigating","note":"review"}`, "lab.invalid")
	if out["new_status"] != "investigating" {
		t.Fatalf("update: %+v", out)
	}
	out = bhTestCall(t, a, "bughunter_next_lead", `{"target":"lab.invalid"}`, "lab.invalid")
	if out["lead"] != nil {
		t.Fatalf("updated lead still untouched: %+v", out)
	}
	out = bhTestCall(t, a, "bughunter_program", `{"handle":"public-program"}`, "lab.invalid")
	if out["status"] != "insufficient_data" {
		t.Fatalf("program unexpectedly fetched remote data: %+v", out)
	}
	bhWrite(t, root, "programs/public-program/stats.json", "{\"title\":\"Public Program\",\"api_key\":\"fake-secret\"}")
	out = bhTestCall(t, a, "bughunter_program", `{"handle":"public-program"}`, "lab.invalid")
	data := out["data"].(map[string]any)
	if out["source"] != "task_workspace_cache" || data["api_key"] != nil || strings.Contains(fmt.Sprint(out), "fake-secret") {
		t.Fatalf("cached program leaked a secret or source was wrong: %+v", out)
	}
}

func TestBugHunterStoredEvidenceMemoryAndCIDR(t *testing.T) {
	root := t.TempDir()
	bhWrite(t, root, "findings/lab.invalid/one.md", "Observed response")
	bhWrite(t, root, "findings/lab.invalid/validation.json", "{\"status\":\"needs_review\",\"observation\":\"same result twice\"}")
	bhWrite(t, root, "reports/lab.invalid/draft-report.md", "# Draft")
	bhWrite(t, root, "memory/journal.jsonl", "{\"target\":\"lab.invalid\",\"note\":\"observed route\"}\n{\"target\":\"other.invalid\",\"note\":\"private other target\"}\n")
	bhWrite(t, root, "memory/patterns.jsonl", "{\"target\":\"lab.invalid\",\"tech\":[\"Go\"],\"pattern\":\"route response\"}\n")
	a := bugHunterAdapter{workspace: root}
	for _, tc := range []struct {
		name, input, key string
	}{
		{"bughunter_list_findings", `{"target":"lab.invalid"}`, "findings"},
		{"bughunter_get_validation", `{"target":"lab.invalid"}`, "validation"},
		{"bughunter_get_evidence", `{"target":"lab.invalid"}`, "validation"},
		{"bughunter_get_report", `{"target":"lab.invalid"}`, "reports"},
		{"bughunter_memory_search", `{"target":"lab.invalid","query":"route"}`, "hits"},
		{"bughunter_memory_patterns", `{"target":"lab.invalid","tech":["Go"]}`, "patterns"},
	} {
		out := bhTestCall(t, a, tc.name, tc.input, "lab.invalid")
		if out[tc.key] == nil {
			t.Fatalf("%s missed stored artifact: %+v", tc.name, out)
		}
		if strings.Contains(fmt.Sprint(out), "private other target") {
			t.Fatalf("%s read another target: %+v", tc.name, out)
		}
	}
	target := "10.0.0.0/24"
	bhWrite(t, root, filepath.Join("recon", bhTargetKey(target), "subdomains/all.txt"), "10.0.0.1\n")
	result, err := a.call(t.Context(), sandbox.MCPRequest{Name: a.toolName("bughunter_subdomains"),
		Input: json.RawMessage(`{"target":"10.0.0.0/24"}`), ScopeCIDRs: []string{target}})
	if err != nil || result.IsError || !strings.Contains(result.Flatten(), "10.0.0.1") {
		t.Fatalf("CIDR task artifacts failed: result=%+v error=%v", result, err)
	}
	if !strings.Contains(result.Flatten(), "recon/"+bhTargetKey(target)+"/subdomains/all.txt") {
		t.Fatalf("CIDR artifact path did not name the actual task file: %s", result.Flatten())
	}
}

func TestBugHunterMissingArtifactsDoNotClaimValidationOrReport(t *testing.T) {
	a := bugHunterAdapter{workspace: t.TempDir()}
	for _, name := range []string{"bughunter_validate", "bughunter_get_validation", "bughunter_get_evidence", "bughunter_generate_report", "bughunter_get_report"} {
		out := bhTestCall(t, a, name, `{"target":"lab.invalid"}`, "lab.invalid")
		if out["status"] != "insufficient_data" || out["content_sha256"] != nil {
			t.Fatalf("%s falsely claimed an artifact: %+v", name, out)
		}
	}
	bhWrite(t, a.workspace, "findings/lab.invalid/validation.json", "null")
	out := bhTestCall(t, a, "bughunter_get_validation", `{"target":"lab.invalid"}`, "lab.invalid")
	if out["status"] != "insufficient_data" || out["content_sha256"] != nil {
		t.Fatalf("null validation was treated as evidence: %+v", out)
	}
}

func TestBugHunterArtifactFIFOIsRejectedWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "bughunter/recon/lab.invalid/subdomains")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(path, "all.txt"), 0600); err != nil {
		t.Fatal(err)
	}
	a := bugHunterAdapter{workspace: root}
	result, err := a.call(t.Context(), sandbox.MCPRequest{Name: a.toolName("bughunter_subdomains"),
		Input: json.RawMessage(`{"target":"lab.invalid"}`), ScopeDomains: []string{"lab.invalid"}})
	if err == nil && !result.IsError {
		t.Fatalf("FIFO was read as an artifact: %s", result.Flatten())
	}
}

func TestBugHunterHardLinkedArtifactCannotAliasAnotherTarget(t *testing.T) {
	root := t.TempDir()
	bhWrite(t, root, "findings/other.invalid/private.md", "other target evidence")
	if err := os.MkdirAll(filepath.Join(root, "bughunter/findings/lab.invalid"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "bughunter/findings/other.invalid/private.md"),
		filepath.Join(root, "bughunter/findings/lab.invalid/alias.md")); err != nil {
		t.Fatal(err)
	}
	a := bugHunterAdapter{workspace: root}
	result, err := a.call(t.Context(), sandbox.MCPRequest{Name: a.toolName("bughunter_get_finding"),
		Input: json.RawMessage(`{"target":"lab.invalid","path":"alias.md"}`), ScopeDomains: []string{"lab.invalid"}})
	if err == nil && strings.Contains(result.Flatten(), "other target evidence") {
		t.Fatalf("hard link disclosed another target's finding: %s", result.Flatten())
	}
	out := bhTestCall(t, a, "bughunter_list_findings", `{"target":"lab.invalid"}`, "lab.invalid")
	if strings.Contains(fmt.Sprint(out), "alias.md") {
		t.Fatalf("hard-linked finding was listed: %+v", out)
	}
}

func TestBugHunterLeadArtifactRefusesForeignRowsAndSymlinkedDirectory(t *testing.T) {
	root := t.TempDir()
	a := bugHunterAdapter{workspace: root}
	foreign := `{"id":"lead-1","status":"new","target":"other.invalid"}` + "\n"
	bhWrite(t, root, "memory/leads/lab.invalid.jsonl", foreign)
	request := sandbox.MCPRequest{Name: a.toolName("bughunter_leads"),
		Input: json.RawMessage(`{"target":"lab.invalid"}`), ScopeDomains: []string{"lab.invalid"}}
	result, err := a.call(t.Context(), request)
	if err == nil && !result.IsError {
		t.Fatalf("foreign lead was exposed: %s", result.Flatten())
	}
	request.Name = a.toolName("bughunter_update_lead")
	request.Input = json.RawMessage(`{"target":"lab.invalid","lead_id":"lead-1","status":"reported"}`)
	result, err = a.call(t.Context(), request)
	if err == nil && !result.IsError {
		t.Fatalf("foreign lead was updated: %s", result.Flatten())
	}
	stored, err := os.ReadFile(filepath.Join(root, "bughunter/memory/leads/lab.invalid.jsonl"))
	if err != nil || string(stored) != foreign {
		t.Fatalf("foreign lead file changed: %q %v", stored, err)
	}

	second := t.TempDir()
	bhWrite(t, second, "findings/other.invalid/lab.invalid.jsonl", `{"id":"lead-1","status":"new","target":"lab.invalid"}`+"\n")
	if err := os.MkdirAll(filepath.Join(second, "bughunter/memory"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../findings/other.invalid", filepath.Join(second, "bughunter/memory/leads")); err != nil {
		t.Fatal(err)
	}
	a.workspace = second
	result, err = a.call(t.Context(), request)
	if err == nil && !result.IsError {
		t.Fatalf("symlinked lead directory was used: %s", result.Flatten())
	}
	stored, err = os.ReadFile(filepath.Join(second, "bughunter/findings/other.invalid/lab.invalid.jsonl"))
	if err != nil || !strings.Contains(string(stored), `"status":"new"`) {
		t.Fatalf("symlink target file changed: %q %v", stored, err)
	}
}

func TestBugHunterConcurrentLeadUpdatesRetainBothWrites(t *testing.T) {
	root := t.TempDir()
	bhWrite(t, root, "memory/leads/lab.invalid.jsonl",
		`{"id":"lead-a","status":"new","target":"lab.invalid"}`+"\n"+
			`{"id":"lead-b","status":"new","target":"lab.invalid"}`+"\n")
	a := bugHunterAdapter{workspace: root}
	var wg sync.WaitGroup
	errors := make(chan error, 2)
	for _, id := range []string{"lead-a", "lead-b"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			input, _ := json.Marshal(map[string]string{"target": "lab.invalid", "lead_id": id, "status": "investigating"})
			result, err := a.call(t.Context(), sandbox.MCPRequest{Name: a.toolName("bughunter_update_lead"),
				Input: input, ScopeDomains: []string{"lab.invalid"}})
			if err != nil || result.IsError {
				errors <- fmt.Errorf("%s: result=%+v error=%v", id, result, err)
			}
		}()
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Fatal(err)
	}
	out := bhTestCall(t, a, "bughunter_leads", `{"target":"lab.invalid"}`, "lab.invalid")
	rows := out["leads"].([]any)
	if len(rows) != 2 || rows[0].(map[string]any)["status"] != "investigating" || rows[1].(map[string]any)["status"] != "investigating" {
		t.Fatalf("concurrent updates lost a lead state: %+v", out)
	}
}

func TestBugHunterInputSchemaLimitsAreEnforcedInsideBridge(t *testing.T) {
	a := bugHunterAdapter{workspace: t.TempDir()}
	for _, tc := range []struct{ name, input string }{
		{"bughunter_program", `{"handle":"` + strings.Repeat("a", 65) + `"}`},
		{"bughunter_memory_search", `{"query":"` + strings.Repeat("a", 257) + `"}`},
		{"bughunter_scope_check", `{"target":"` + strings.Repeat("a", 254) + `"}`},
	} {
		result, err := a.call(t.Context(), sandbox.MCPRequest{Name: a.toolName(tc.name),
			Input: json.RawMessage(tc.input), ScopeDomains: []string{"lab.invalid"}})
		if err != nil || !result.IsError {
			t.Fatalf("%s admitted oversized input: result=%+v error=%v", tc.name, result, err)
		}
	}
}

func TestBugHunterBridgeUsesRunnerScope(t *testing.T) {
	a := bugHunterAdapter{workspace: t.TempDir()}
	h := bugHunterBridgeHandler(a)
	for _, tc := range []struct{ input, want string }{
		{`{"target":"lab.invalid"}`, "completed"},
		{`{"target":"other.invalid"}`, "denied"},
	} {
		req := sandbox.MCPRequest{Server: bugHunterServerName, Method: "call", Name: a.toolName("bughunter_scope_check"),
			Input: json.RawMessage(tc.input), ScopeDomains: []string{"lab.invalid"}, TimeoutMS: 1000}
		body, _ := json.Marshal(req)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/rpc", bytes.NewReader(body)))
		if w.Code != 200 {
			t.Fatalf("HTTP %d: %s", w.Code, w.Body)
		}
		var response sandbox.MCPResponse
		if json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Error != "" {
			t.Fatalf("bad MCP response: %s", w.Body)
		}
		if !strings.Contains(string(response.Result), tc.want) {
			t.Fatalf("caller scope was trusted: %s", response.Result)
		}
	}
}
