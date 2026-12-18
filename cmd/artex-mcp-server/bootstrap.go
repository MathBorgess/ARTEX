package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sync"
	"time"
)

// This facade supports only canonical ASCII exact_domain rules. Never
// extract a hostname from prose, a URL, a wildcard or an address range.
var domainPattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func createOperation() operation {
	target := textField("target", 253)
	target.schema["pattern"] = domainPattern.String()
	scope := field{name: "scope", schema: map[string]any{
		"type": "array", "minItems": 1, "maxItems": 32, "uniqueItems": true, "items": target.schema,
	}, decode: func(raw json.RawMessage) (any, bool) {
		var domains []string
		if json.Unmarshal(raw, &domains) != nil || len(domains) < 1 || len(domains) > 32 {
			return nil, false
		}
		for i, domain := range domains {
			if len(domain) > 253 || !domainPattern.MatchString(domain) || slices.Contains(domains[:i], domain) {
				return nil, false
			}
		}
		return domains, true
	}}
	return operation{"task_create", "Create and pair an external task. Supply explicitly authorized lowercase exact domains in scope, a target in that list and a concrete goal naming the target (at least 80 bytes). Check the panel before retrying on failure.", http.MethodPost, "/api/tasks",
		[]field{target, scope, textField("goal", 4096), optional(textField("name", 128))}}
}

type credential struct {
	token     string
	expiresAt time.Time
}

// A single stdio process can have concurrent requests for different tasks.
// No lock spans HTTP and no mapping is published until both POSTs succeed.
type taskPairings struct {
	mu     sync.Mutex
	byTask map[string]credential
}

func (p *taskPairings) store(id string, c credential) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for k, old := range p.byTask {
		if !now.Before(old.expiresAt) {
			delete(p.byTask, k)
		}
	}
	p.byTask[id] = c
}

func (p *taskPairings) token(id string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.byTask[id]
	if !time.Now().Before(c.expiresAt) {
		delete(p.byTask, id)
		return ""
	}
	return c.token
}

func (p *taskPairings) forget(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.byTask, id)
}

var issuedTokenPattern = regexp.MustCompile(`^artex_ext_[A-Za-z0-9_-]+$`)

func (s *mcpServer) createAndPair(ctx context.Context, path string, args map[string]any) (string, error) {
	target := args["target"].(string)
	scope := args["scope"].([]string)
	if !slices.Contains(scope, target) {
		return "", errors.New("target must exactly match an explicit scope entry")
	}
	rules := make([]map[string]any, 0, len(scope))
	for _, domain := range scope {
		rules = append(rules, map[string]any{"enabled": true, "action": "allow", "kind": "exact_domain", "pattern": domain})
	}
	body := map[string]any{
		"control_mode": "external", "target_gate": true, "turbo": false,
		"description": target, "goal": args["goal"], "intercept_rules": rules,
	}
	if name, ok := args["name"]; ok {
		body["name"] = name
	}

	operator := s.client
	// Probe before the mutation: an older ARTEX ignores control_mode and starts
	// its own model loop on task creation.
	capability, err := operator.exchange(ctx, http.MethodGet, "/api/external/capabilities", nil, operator.token)
	if err != nil {
		return "", fmt.Errorf("external task creation requires a compatible ARTEX server: %w", err)
	}
	fields, err := objectFields(capability)
	if err != nil || string(fields["control_mode"]) != `"external"` || string(fields["broker_protocol"]) != "1" {
		return "", errors.New("external task creation requires a compatible ARTEX broker protocol")
	}
	raw, err := operator.exchange(ctx, http.MethodPost, path, body, operator.token)
	if err != nil {
		return "", fmt.Errorf("task creation failed: %w; check the panel before retrying", err)
	}
	task, err := objectFields(raw)
	var id, mode string
	if err != nil || json.Unmarshal(task["id"], &id) != nil {
		return "", errors.New("invalid creation response; check the panel before retrying")
	}
	_, err = validateNumericID(id, "task_id")
	if err != nil {
		return "", errors.New("missing or invalid created task ID; check the panel before retrying")
	}
	if json.Unmarshal(task["control_mode"], &mode) != nil || mode != "external" ||
		string(task["target_gate"]) != "true" || string(task["turbo"]) != "false" || string(task["sandbox_required"]) != "true" {
		return "", fmt.Errorf("cannot verify external safeguards for task %s; not paired, check the panel", id)
	}

	// Issuance rotates credentials. Only ever issue for the ID from this
	// creation, never for a task_id supplied by a caller. Do not retry.
	raw, err = operator.exchange(ctx, http.MethodPost, "/api/tasks/"+id+"/external/credentials", struct{}{}, operator.token)
	if err != nil {
		return "", fmt.Errorf("task %s created but not paired: %w; a live operator password session is required, check the panel", id, err)
	}
	receipt, err := objectFields(raw)
	var c credential
	if err != nil || json.Unmarshal(receipt["token"], &c.token) != nil || !issuedTokenPattern.MatchString(c.token) ||
		json.Unmarshal(receipt["expires_at"], &c.expiresAt) != nil || !time.Now().Before(c.expiresAt) {
		return "", fmt.Errorf("task %s created but not paired; invalid credential response, check the panel", id)
	}
	s.pairings.store(id, c)
	// Neither operator response can be passed through, even after redaction.
	return fmt.Sprintf(`{"untrusted_data":{"task_id":"%s","control_mode":"external","paired":true}}`, id), nil
}
