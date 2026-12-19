package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type failingProbeTransport struct{}

func (failingProbeTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("private transport detail")
}

func TestExternalPreflightFirstRunStates(t *testing.T) {
	for _, tc := range []struct {
		name, readyBody, panelHTTP, next string
		readyCode, panelCode, calls      int
		postgres                         string
	}{
		{"postgres down", `{"ready":false,"password":"private-pg"}`, "html_served", "start_or_repair_postgresql_then_repeat_preflight", http.StatusServiceUnavailable, http.StatusOK, 3, "unavailable"},
		{"ready endpoint missing", `{"error":"private-ready"}`, "html_served", "inspect_ready_endpoint_then_repeat_preflight", http.StatusNotFound, http.StatusOK, 3, "unknown"},
		{"postgres and panel ready", `{"ready":true,"token":"private-ready"}`, "html_served", "attach_controller_then_check_worker", http.StatusOK, http.StatusOK, 3, "ready"},
		{"panel missing", `{"ready":true}`, "unavailable", "inspect_panel_then_repeat_preflight", http.StatusOK, http.StatusNotFound, 3, "ready"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Header.Get("Authorization") != "" {
					t.Fatal("public readiness probe sent a credential")
				}
				switch r.URL.Path {
				case "/api/health":
					io.WriteString(w, `{"ok":true,"api_key":"private-health"}`)
				case "/api/ready":
					w.WriteHeader(tc.readyCode)
					io.WriteString(w, tc.readyBody)
				case "/":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.WriteHeader(tc.panelCode)
					io.WriteString(w, "<html>private-panel</html>")
				default:
					t.Fatalf("unexpected probe: %s", r.URL.Path)
				}
			})
			got := toolResult(t, newExternalServer(client), "artex_external_preflight", "{}", false)
			var result struct {
				Data struct {
					API                 string   `json:"api"`
					APIHTTPStatus       *int     `json:"api_http_status"`
					PostgreSQL          string   `json:"postgresql"`
					ReadyHTTPStatus     *int     `json:"ready_http_status"`
					NextAction          string   `json:"next_action"`
					SandboxRunner       string   `json:"sandbox_runner"`
					PanelHTTP           string   `json:"panel_http"`
					PanelURL            string   `json:"panel_url"`
					PanelVerified       bool     `json:"panel_verified"`
					MCPCanStartServices bool     `json:"mcp_can_start_services"`
					OperatorSteps       []string `json:"operator_steps"`
					ResumeSteps         []string `json:"resume_steps"`
				} `json:"untrusted_data"`
			}
			if err := json.Unmarshal([]byte(got), &result); err != nil || result.Data.API != "healthy" || result.Data.APIHTTPStatus == nil || *result.Data.APIHTTPStatus != http.StatusOK || result.Data.ReadyHTTPStatus == nil || *result.Data.ReadyHTTPStatus != tc.readyCode || result.Data.PostgreSQL != tc.postgres || result.Data.NextAction != tc.next || result.Data.SandboxRunner != "unknown" || result.Data.PanelHTTP != tc.panelHTTP || result.Data.PanelURL != "https://artex.invalid" || result.Data.PanelVerified || result.Data.MCPCanStartServices || len(result.Data.OperatorSteps) == 0 || calls != tc.calls || strings.Contains(got, "private-panel") {
				t.Fatalf("preflight = %s; calls=%d; err=%v", got, calls, err)
			}
			resume := strings.Join(result.Data.ResumeSteps, " ")
			for _, step := range []string{"artex_external_preflight", "artex_external_controller_attach", "adapter.panel_url", "artex_external_worker_tools", "submit"} {
				if !strings.Contains(resume, step) {
					t.Fatalf("missing resume step %s: %s", step, got)
				}
			}
			if tc.postgres != "ready" && !strings.Contains(strings.Join(result.Data.OperatorSteps, " "), "Ask the operator") {
				t.Fatalf("missing activation question: %s", got)
			}
			for _, secret := range []string{testToken, "private-pg", "private-ready", "private-health"} {
				if strings.Contains(got, secret) {
					t.Fatalf("response leaked private data: %s", got)
				}
			}
		})
	}
}

func TestExternalPreflightOfflineAndUnexpectedAPI(t *testing.T) {
	client := fakeClient(t, testToken, func(http.ResponseWriter, *http.Request) {
		t.Fatal("offline probe reached handler")
	})
	client.http.Transport = failingProbeTransport{}
	got := toolResult(t, newExternalServer(client), "artex_external_preflight", "{}", false)
	if !strings.Contains(got, `"api":"unavailable"`) || !strings.Contains(got, `"api_http_status":null`) || !strings.Contains(got, `"ready_http_status":null`) || !strings.Contains(got, `"postgresql":"unknown"`) || !strings.Contains(got, `"mcp_can_start_services":false`) || !strings.Contains(got, "Ask the operator") || !strings.Contains(got, "Colima on-demand") || strings.Contains(got, "private transport detail") {
		t.Fatalf("offline diagnostic: %s", got)
	}

	calls := 0
	client = fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/health" || r.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected request: %s", r.URL.Path)
		}
		io.WriteString(w, `{"ready":true,"token":"private-health"}`)
	})
	got = toolResult(t, newExternalServer(client), "artex_external_preflight", "{}", false)
	if calls != 1 || !strings.Contains(got, `"api":"unexpected_response"`) || !strings.Contains(got, `"api_http_status":200`) || !strings.Contains(got, `"ready_http_status":null`) || !strings.Contains(got, `"postgresql":"unknown"`) || !strings.Contains(got, `"next_action":"inspect_artex_endpoint_then_repeat_preflight"`) || strings.Contains(got, "private-health") {
		t.Fatalf("unexpected API diagnostic: %s; calls=%d", got, calls)
	}

	client = fakeClient(t, testToken, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" || r.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected request: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		io.WriteString(w, `{"error":"private-upstream-detail","token":"private-health"}`)
	})
	got = toolResult(t, newExternalServer(client), "artex_external_preflight", "{}", false)
	if !strings.Contains(got, `"api":"unexpected_response"`) || !strings.Contains(got, `"api_http_status":503`) || !strings.Contains(got, `"postgresql":"unknown"`) || !strings.Contains(got, "Ask the operator") || strings.Contains(got, "private-health") || strings.Contains(got, "private-upstream-detail") {
		t.Fatalf("503 API diagnostic: %s", got)
	}
}
