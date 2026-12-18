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
	"testing"

	"github.com/Autumn-27/artex/sandbox"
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
	for _, d := range descriptors {
		if seen[d.Name] || !strings.HasPrefix(d.Name, "mcp__artex-bughunter__") || d.Schema["additionalProperties"] != false {
			t.Fatalf("invalid descriptor: %+v", d)
		}
		seen[d.Name] = true
		if bugHunterPlanNames[strings.TrimPrefix(d.Name, "mcp__artex-bughunter__")] && !strings.Contains(d.Description, "plan_only=true") {
			t.Fatalf("composite does not announce plan-only behavior: %+v", d)
		}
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
