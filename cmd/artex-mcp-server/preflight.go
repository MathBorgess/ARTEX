package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// publicProbe sends no bearer and never forwards a server body or transport
// error to the MCP client. The two public endpoints have tiny JSON responses.
func (c *apiClient) publicProbe(ctx context.Context, path string) (int, []byte, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return 0, nil, false
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, false
	}
	defer resp.Body.Close()
	const maxProbeBody = 4096
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody+1))
	if err != nil || len(data) > maxProbeBody {
		return resp.StatusCode, nil, true
	}
	return resp.StatusCode, data, true
}

// panelHTTP checks that the configured origin serves HTML at its root. It
// cannot establish that the JavaScript app, login or task page works in a
// browser. No response content is read or returned.
func (c *apiClient) panelHTTP(ctx context.Context) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/", nil)
	if err != nil {
		return "unknown"
	}
	req.Header.Set("Accept", "text/html")
	resp, err := c.http.Do(req)
	if err != nil {
		return "unknown"
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK && strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		return "html_served"
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusServiceUnavailable {
		return "unavailable"
	}
	return "unknown"
}

// preflight reports only observed API and PostgreSQL state. It does not test
// the UI, sandbox runner, task authorization or external model access.
func (c *apiClient) preflight(ctx context.Context) (string, error) {
	report := struct {
		API                 string   `json:"api"`
		PostgreSQL          string   `json:"postgresql"`
		SandboxRunner       string   `json:"sandbox_runner"`
		PanelHTTP           string   `json:"panel_http"`
		PanelURL            string   `json:"panel_url"`
		PanelVerified       bool     `json:"panel_verified"`
		MCPCanStartServices bool     `json:"mcp_can_start_services"`
		StartupGuide        string   `json:"startup_guide"`
		NextAction          string   `json:"next_action"`
		OperatorSteps       []string `json:"operator_steps"`
	}{
		API:           "unavailable",
		PostgreSQL:    "unknown",
		SandboxRunner: "unknown",
		PanelHTTP:     "unknown",
		PanelURL:      c.baseURL,
		StartupGuide:  "INSTALL.md#option-2-docker-compose-manual",
		NextAction:    "start_or_repair_artex_then_repeat_preflight",
		OperatorSteps: []string{
			"Follow the host container-runtime policy, including Colima on-demand instructions when applicable.",
			"Follow INSTALL.md to start the ARTEX stack, including PostgreSQL, the API, web UI and sandbox runner.",
			"Repeat artex_external_preflight before attaching a controller.",
		},
	}
	code, data, observed := c.publicProbe(ctx, "/api/health")
	if observed {
		var health struct {
			OK bool `json:"ok"`
		}
		if code == http.StatusOK && json.Unmarshal(data, &health) == nil && health.OK {
			report.API = "healthy"
		} else {
			report.API = "unexpected_response"
			report.NextAction = "inspect_artex_endpoint_then_repeat_preflight"
			report.OperatorSteps = []string{
				"Check ARTEX_URL and the /api/health contract; this response did not prove an ARTEX API is healthy.",
				"Follow the host container-runtime policy and INSTALL.md if the deployment needs repair.",
				"Repeat artex_external_preflight before attaching a controller.",
			}
		}
	}
	if report.API == "healthy" {
		code, data, observed = c.publicProbe(ctx, "/api/ready")
		if observed {
			var ready struct {
				Ready bool `json:"ready"`
			}
			if json.Unmarshal(data, &ready) == nil {
				switch {
				case code == http.StatusOK && ready.Ready:
					report.PostgreSQL = "ready"
				case code == http.StatusServiceUnavailable && !ready.Ready:
					report.PostgreSQL = "unavailable"
				}
			}
		}
		report.PanelHTTP = c.panelHTTP(ctx)
		if report.PostgreSQL == "ready" {
			if report.PanelHTTP == "html_served" {
				report.NextAction = "attach_controller_then_check_worker"
				report.OperatorSteps = []string{
					"Show the configured panel URL, then attach a controller and show the task-specific URL returned by adapter.panel_url.",
					"Check the live worker catalog before any tool call; runner readiness is still unverified.",
				}
			} else {
				report.NextAction = "inspect_panel_then_repeat_preflight"
				report.OperatorSteps = []string{
					"Check that ARTEX serves the web panel at the configured URL; a build without embedded UI may need a separate frontend.",
					"Repeat artex_external_preflight before attaching a controller; the operator needs the panel for approvals.",
				}
			}
		} else if report.PostgreSQL == "unavailable" {
			report.NextAction = "start_or_repair_postgresql_then_repeat_preflight"
			report.OperatorSteps = []string{
				"Follow the host container-runtime policy and INSTALL.md to start or repair PostgreSQL.",
				"Repeat artex_external_preflight before attaching a controller.",
			}
		} else {
			report.NextAction = "inspect_ready_endpoint_then_repeat_preflight"
			report.OperatorSteps = []string{
				"Check the ARTEX deployment and /api/ready contract; PostgreSQL readiness was not established.",
				"Repeat artex_external_preflight before attaching a controller.",
			}
		}
	}
	out, err := json.Marshal(report)
	if err != nil {
		return "", err
	}
	return `{"untrusted_data":` + string(out) + `}`, nil
}
