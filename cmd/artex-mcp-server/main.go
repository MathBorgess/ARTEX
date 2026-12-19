// Command artex-mcp-server exposes a running ARTEX instance over the Model
// Context Protocol (MCP) JSON-RPC 2.0 stdio transport so external MCP clients
// and IDEs can inspect tasks, coverage, findings, and reports or launch tasks
// and finding retests through ARTEX's authenticated HTTP API. A scoped
// credential or explicit operator bootstrap selects a separate, fixed external catalog.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
)

const (
	protocolVersion  = "2024-11-05"
	serverName       = "artex-mcp-server"
	serverVersion    = "0.1.0"
	maxRPCRequest    = 1 << 20 // 1 MiB
	maxHTTPBodyBytes = 512 << 10
	defaultTimeout   = 30 * time.Second
)

type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newAPIClient(rawURL, token string) (*apiClient, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("ARTEX_URL is required (for example http://127.0.0.1:8787)")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("invalid ARTEX_URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("ARTEX_URL must be an http:// or https:// URL with a host")
	}
	if u.User != nil {
		return nil, errors.New("ARTEX_URL must not embed credentials; pass ARTEX_TOKEN instead")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, errors.New("ARTEX_URL must not contain a query or fragment")
	}
	base := strings.TrimRight(u.Scheme+"://"+u.Host+u.EscapedPath(), "/")
	return &apiClient{
		baseURL: base,
		token:   strings.TrimSpace(token),
		http: &http.Client{
			Timeout: defaultTimeout,
			// Never follow redirects so the Bearer token cannot leak to another origin.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *apiClient) do(ctx context.Context, method, path string, body any) (string, error) {
	return c.doWithBearer(ctx, method, path, body, c.token)
}

// exchange keeps the bounded, unredacted response private. Credential issuance
// must consume it before redaction and must never forward it to MCP.
func (c *apiClient) exchange(ctx context.Context, method, path string, body any, bearer string) ([]byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal request: %w", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return nil, errors.New(c.sanitizeErr(err.Error()))
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %s", c.sanitizeErr(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("ARTEX server returned redirect HTTP %d (redirects are refused to protect credentials)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Error pages may contain request headers or other secrets.
		return nil, fmt.Errorf("ARTEX API HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %s", c.sanitizeErr(err.Error()))
	}
	if len(raw) > maxHTTPBodyBytes {
		return nil, errors.New("ARTEX response exceeds 512 KiB")
	}
	if !json.Valid(raw) {
		return nil, errors.New("invalid ARTEX JSON response")
	}
	return raw, nil
}

func (c *apiClient) doWithBearer(ctx context.Context, method, path string, body any, bearer string) (string, error) {
	raw, err := c.exchange(ctx, method, path, body, bearer)
	if err != nil {
		return "", err
	}
	// Decode escaped strings before redacting. Preserve full-width IDs.
	var data any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&data); err != nil {
		return "", errors.New("invalid ARTEX JSON response")
	}
	out, err := json.Marshal(c.redact(data))
	if err != nil || len(out) > maxHTTPBodyBytes {
		return "", errors.New("cannot safely encode ARTEX response within 512 KiB")
	}
	return string(out), nil
}

var bearerPattern = regexp.MustCompile(`(?i)\bbearer[ \t]+[a-z0-9._~+/=-]+`)
var externalTokenPattern = regexp.MustCompile(`(?i)artex_ext_[a-z0-9._~+/=-]+`)

func (c *apiClient) redactText(s string) string {
	if c.token != "" {
		s = strings.ReplaceAll(s, c.token, "[REDACTED]")
	}
	s = bearerPattern.ReplaceAllString(s, "Bearer [REDACTED]")
	return externalTokenPattern.ReplaceAllString(s, "[REDACTED]")
}

func (c *apiClient) redact(v any) any {
	switch x := v.(type) {
	case string:
		return c.redactText(x)
	case []any:
		for i := range x {
			x[i] = c.redact(x[i])
		}
	case map[string]any:
		for k, val := range x {
			key := strings.ToLower(k)
			if c.redactText(k) != k {
				delete(x, k)
			} else if key == "authorization" || key == "token" || strings.HasSuffix(key, "_token") || key == "api_key" || key == "password" {
				x[k] = "[REDACTED]"
			} else {
				x[k] = c.redact(val)
			}
		}
	}
	return v
}

func (c *apiClient) sanitizeErr(s string) string {
	return config.Redact(c.redactText(s))
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
}

type mcpServer struct {
	client   *apiClient
	tools    []mcpTool
	external map[string]operation
	pairings *taskPairings
}

func newMCPServer(client *apiClient) *mcpServer {
	obj := func(props map[string]any, required ...string) map[string]any {
		m := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
		if len(required) > 0 {
			m["required"] = required
		}
		return m
	}
	str := func(d string) map[string]any { return map[string]any{"type": "string", "description": d} }
	ro := toolAnnotations{ReadOnlyHint: true, DestructiveHint: false}
	wr := toolAnnotations{ReadOnlyHint: false, DestructiveHint: false}

	return &mcpServer{
		client: client,
		tools: []mcpTool{
			{
				Name:        "artex_health",
				Description: "Check ARTEX server health. Version and build commit are returned only with an authenticated session.",
				InputSchema: obj(map[string]any{}),
				Annotations: ro,
			},
			{
				Name:        "artex_list_tasks",
				Description: "List ARTEX penetration testing tasks and the active task ID.",
				InputSchema: obj(map[string]any{}),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task",
				Description: "Get detailed metadata and status for a single ARTEX task.",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_create_task",
				Description: "Create an internally controlled ARTEX task using ARTEX's configured models, not the MCP harness model. For external harness control, configure ARTEX_EXTERNAL_MODE=1 and use artex_external_task_create or create an External harness task in the panel. Accepts a target description, goal, and optional task_mode ('goal' or 'coverage') and coverage_profile ('web_api', 'auth_access', 'recon_surface').",
				InputSchema: obj(map[string]any{
					"name":             str("optional display name for the task"),
					"description":      str("target scope, context, and instructions"),
					"goal":             str("primary security testing objective"),
					"task_mode":        map[string]any{"type": "string", "enum": []string{"goal", "coverage"}, "description": "optional execution mode (default goal)"},
					"coverage_profile": map[string]any{"type": "string", "enum": []string{"web_api", "auth_access", "recon_surface"}, "description": "optional coverage profile when task_mode is coverage"},
				}, "description", "goal"),
				Annotations: wr,
			},
			{
				Name:        "artex_list_findings",
				Description: "List vulnerability findings, optionally filtered to a single task_id.",
				InputSchema: obj(map[string]any{"task_id": str("optional numeric task ID filter")}),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task_coverage",
				Description: "Get asset test coverage and coverage gaps for a task.",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task_frontier",
				Description: "Get the Active-SLAM coverage frontier report for a coverage-mode task.",
				InputSchema: obj(map[string]any{
					"task_id": str("numeric task ID"),
					"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "optional max uncovered cells (default 50)"},
				}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task_egress",
				Description: "Get the applied sandbox egress allowlist and recent proxy decisions for a task.",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task_report",
				Description: "Get the structured vulnerability report for a task.",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_start_finding_retest",
				Description: "Start an independent vulnerability retest session for a finding.",
				InputSchema: obj(map[string]any{
					"finding_id": str("numeric standalone finding ID"),
					"notes":      str("optional supplementary operator notes for the retest"),
				}, "finding_id"),
				Annotations: wr,
			},
		},
	}
}

func validateNumericID(raw, label string) (string, error) {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != raw {
		return "", fmt.Errorf("invalid %s: must be a positive integer", label)
	}
	return raw, nil
}

func (s *mcpServer) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}
	if s.external != nil {
		return s.callExternal(ctx, name, rawArgs)
	}
	switch name {
	case "artex_health":
		return s.client.do(ctx, http.MethodGet, "/api/health", nil)
	case "artex_list_tasks":
		return s.client.do(ctx, http.MethodGet, "/api/tasks", nil)
	case "artex_get_task":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id, nil)
	case "artex_create_task":
		var a struct {
			Name            string `json:"name"`
			Description     string `json:"description"`
			Goal            string `json:"goal"`
			TaskMode        string `json:"task_mode"`
			CoverageProfile string `json:"coverage_profile"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		if strings.TrimSpace(a.Description) == "" || strings.TrimSpace(a.Goal) == "" {
			return "", errors.New("description and goal are required")
		}
		payload := map[string]any{
			"name":        strings.TrimSpace(a.Name),
			"description": strings.TrimSpace(a.Description),
			"goal":        strings.TrimSpace(a.Goal),
		}
		if m := strings.TrimSpace(a.TaskMode); m != "" {
			payload["task_mode"] = m
		}
		if p := strings.TrimSpace(a.CoverageProfile); p != "" {
			payload["coverage_profile"] = p
		}
		return s.client.do(ctx, http.MethodPost, "/api/tasks", payload)
	case "artex_list_findings":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		path := "/api/exploration/findings"
		if strings.TrimSpace(a.TaskID) != "" {
			id, err := validateNumericID(a.TaskID, "task_id")
			if err != nil {
				return "", err
			}
			path += "?task=" + url.QueryEscape(id)
		}
		return s.client.do(ctx, http.MethodGet, path, nil)
	case "artex_get_task_coverage":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id+"/coverage", nil)
	case "artex_get_task_frontier":
		var a struct {
			TaskID string `json:"task_id"`
			Limit  int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		path := "/api/tasks/" + id + "/coverage/frontier"
		if a.Limit > 0 {
			if a.Limit > 200 {
				a.Limit = 200
			}
			path += "?limit=" + strconv.Itoa(a.Limit)
		}
		return s.client.do(ctx, http.MethodGet, path, nil)
	case "artex_get_task_egress":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id+"/egress", nil)
	case "artex_get_task_report":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/report?task="+url.QueryEscape(id), nil)
	case "artex_start_finding_retest":
		var a struct {
			FindingID string `json:"finding_id"`
			Notes     string `json:"notes"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.FindingID, "finding_id")
		if err != nil {
			return "", err
		}
		body := map[string]any{}
		if notes := strings.TrimSpace(a.Notes); notes != "" {
			body["notes"] = notes
		}
		return s.client.do(ctx, http.MethodPost, "/api/exploration/findings/"+id+"/retests", body)
	default:
		return "", errors.New("unknown tool")
	}
}

func (s *mcpServer) handleRequest(ctx context.Context, req rpcRequest) *rpcResponse {
	// Notifications must never dispatch a tool without a response channel.
	if len(req.ID) == 0 {
		return nil
	}
	reply := func(result any, rpcErr *rpcError) *rpcResponse {
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr}
	}

	switch req.Method {
	case "initialize":
		return reply(map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    serverName,
				"version": serverVersion,
			},
		}, nil)
	case "notifications/initialized", "notifications/cancelled":
		return nil
	case "ping":
		return reply(map[string]any{}, nil)
	case "tools/list":
		return reply(map[string]any{"tools": s.tools}, nil)
	case "tools/call":
		// Go's struct decoder accepts duplicate and case-folded keys. Reject
		// ambiguous envelopes before selecting a tool or its arguments.
		if _, err := objectFields(req.Params); err != nil {
			return reply(nil, &rpcError{Code: -32602, Message: "invalid tools/call params"})
		}
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" {
			return reply(nil, &rpcError{Code: -32602, Message: "invalid tools/call params"})
		}
		text, err := s.callTool(ctx, p.Name, p.Arguments)
		if err != nil {
			return reply(map[string]any{
				"content": []map[string]any{{"type": "text", "text": s.client.redactText(err.Error())}},
				"isError": true,
			}, nil)
		}
		return reply(map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
		}, nil)
	default:
		return reply(nil, &rpcError{Code: -32601, Message: "method not found"})
	}
}

func (s *mcpServer) serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), maxRPCRequest)
	enc := json.NewEncoder(out)
	// The external broker only accepts work or returns snapshots. Bound even
	// those short requests so a slow HTTP peer cannot starve ping or tools/list.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var writeErr error
	write := func(resp *rpcResponse) {
		if resp == nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if writeErr == nil {
			writeErr = enc.Encode(resp)
			if writeErr != nil {
				cancel()
			}
		}
	}
	var pending sync.WaitGroup
	slots := make(chan struct{}, 8)
	for ctx.Err() == nil && scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			write(&rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
			continue
		}
		if _, err := objectFields(line); err != nil {
			write(&rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32600, "invalid request"}})
			continue
		}
		if req.JSONRPC != "2.0" || req.Method == "" || !validRPCID(req.ID) {
			write(&rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32600, "invalid request"}})
			continue
		}
		if s.external == nil || req.Method != "tools/call" || len(req.ID) == 0 {
			write(s.handleRequest(ctx, req))
			continue
		}
		select {
		case slots <- struct{}{}:
			pending.Go(func() {
				defer func() { <-slots }()
				write(s.handleRequest(ctx, req))
			})
		default:
			write(&rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{-32000, "too many outstanding requests"}})
		}
	}
	pending.Wait()
	if writeErr != nil {
		return writeErr
	}
	return scanner.Err()
}

// MCP correlation IDs can be strings or integers, unlike ARTEX entity IDs.
func validRPCID(id json.RawMessage) bool {
	if len(id) == 0 {
		return true
	}
	if id[0] == '"' {
		return len(id) <= 256
	}
	_, err := strconv.ParseInt(string(id), 10, 64)
	return err == nil
}

func configuredServer() (*mcpServer, error) {
	mode := os.Getenv("ARTEX_EXTERNAL_MODE")
	if mode != "" && mode != "0" && mode != "1" {
		return nil, errors.New("ARTEX_EXTERNAL_MODE must be 0 or 1")
	}
	token, external := os.LookupEnv("ARTEX_EXTERNAL_TOKEN")
	if !external {
		token = strings.TrimSpace(os.Getenv("ARTEX_TOKEN"))
		external = strings.HasPrefix(token, "artex_ext_")
	} else if strings.TrimSpace(token) == "" {
		return nil, errors.New("empty ARTEX_EXTERNAL_TOKEN")
	}
	client, err := newAPIClient(os.Getenv("ARTEX_URL"), token)
	if err != nil {
		return nil, err
	}
	if external {
		return newExternalServer(client), nil
	}
	if mode == "1" {
		if client.token == "" {
			return nil, errors.New("external bootstrap requires ARTEX_TOKEN from an operator password session")
		}
		return newBootstrapServer(client), nil
	}
	return newMCPServer(client), nil
}

func main() {
	srv, err := configuredServer()
	if err != nil {
		fmt.Fprintln(os.Stderr, serverName+":", err)
		os.Exit(1)
	}
	if err := srv.serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, serverName+":", srv.client.sanitizeErr(err.Error()))
		os.Exit(1)
	}
}
