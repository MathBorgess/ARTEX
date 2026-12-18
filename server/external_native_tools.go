package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// These worker reads operate on the task's existing exploration and assets.
// The external broker's intent IDs are not exploration node IDs, so graph
// Credential reads remain locked: the broker's receipt ledger is not a secret
// store. The permission and scope gate still runs for every admitted call.
var externalNativeReadNames = map[string]bool{
	"list_findings":            true,
	"list_assets":              true,
	"search_all_worker_traces": true,
	"get_worker_trace":         true,
	"node_detail":              true,
	"task_brief":               true,
	"get_intent_context":       true,
}

var externalNativeWriteNames = map[string]bool{
	"record_fact":     true,
	"report_finding":  true,
	"record_coverage": true,
	"insert_assets":   true,
}

// externalNativeTools builds task-bound worker tools without invoking the
// internal worker LLM or the general AugmentTools resolver. It returns only
// reviewed reads whose current database binding exactly matches the handler.
// The broker re-discovers this set when an approved proposal starts.
func (s *Server) externalNativeTools(ctx context.Context, taskID, intentID int64, target string) ([]actool.CoreTool, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 || intentID <= 0 || target == "" {
		return nil, nil, errors.New("external worker context unavailable")
	}
	id := strconv.FormatInt(taskID, 10)
	task, ok := s.m.Task(id)
	if !ok || task.ID != id || task.ExpID <= 0 || task.ControlMode != db.ControlModeExternal {
		return nil, nil, errors.New("external task unavailable")
	}
	stored, err := s.m.pg.GetTask(taskID)
	if err != nil || stored == nil || stored.ExplorationID != task.ExpID || stored.ControlMode != db.ControlModeExternal {
		return nil, nil, errors.New("external task store unavailable")
	}

	exploration := s.m.pg.Exploration(task.ExpID)
	var graphNodeID int64
	err = s.m.pg.QueryRowContext(ctx, `SELECT (entry->>'graph_node_id')::bigint
FROM external_broker b, jsonb_array_elements(b.ledger->'Intents') entry
WHERE b.task_id=$1 AND entry->>'intent_id'=$2
 AND COALESCE(entry->>'closed','false')='false'`, taskID, strconv.FormatInt(intentID, 10)).Scan(&graphNodeID)
	if err != nil || graphNodeID <= 0 {
		return nil, nil, errors.New("external intent graph mapping unavailable")
	}
	node, err := exploration.GetNodeContext(ctx, graphNodeID)
	if err != nil || node == nil || node.Kind != db.KindIntent || node.Origin != "external" ||
		node.State == "done" || node.State == "stopped" || node.State == "deleted" {
		return nil, nil, errors.New("external intent graph node unavailable")
	}
	var payload struct {
		ExternalIntentID int64  `json:"external_intent_id"`
		Target           string `json:"target"`
	}
	if json.Unmarshal(node.Payload, &payload) != nil || payload.ExternalIntentID != intentID || payload.Target != target {
		return nil, nil, errors.New("external intent graph binding mismatch")
	}

	ts := agent.NewToolSet(exploration, "external-worker:"+strconv.FormatInt(intentID, 10))
	ts.SetTaskID(taskID)
	ts.SetOwnerNode(graphNodeID)
	ts.SetAssetStore(s.m.pg.Assets(), s.m.pg.Companies())
	// Asset registration is a database operation here. The internal worker can
	// attach asynchronous DNS/HTTP enrichment; external calls never do.
	ts.SetEnrich(nil)
	ts.SetCoverageEnabled(task.CoverageEnabled)
	ts.SetWorkBase(s.m.dir)
	recorder := s.evidenceStore()
	ts.SetFindingRecorder(recorder)
	ts.SetTaskTrafficChecker(recorder.TrafficExistsForTask)
	if s.engine != nil {
		ts.SetStatefulGuard(s.engine.statefulGuardForTask())
	}

	out := make([]actool.CoreTool, 0, len(externalNativeReadNames)+len(externalNativeWriteNames))
	for _, tool := range ts.WorkerTools() {
		if !externalNativeReadNames[tool.Name()] && !externalNativeWriteNames[tool.Name()] ||
			tool.Name() == "record_coverage" && !task.CoverageEnabled ||
			tool.Name() == "insert_assets" && externalInsertTargetKind(target) == "" {
			continue
		}
		row, err := s.m.pg.GetTool(tool.Name())
		if err != nil || !externalNativeBound(tool, row) {
			continue
		}
		if externalNativeWriteNames[tool.Name()] {
			tool = externalIntentTool{CoreTool: tool, graphNodeID: graphNodeID,
				taskID: taskID, target: target, assets: s.m.pg.Assets()}
		}
		out = append(out, tool)
	}
	return out, nil, nil
}

func externalNativeBound(tool actool.CoreTool, row *db.Tool) bool {
	if tool == nil || row == nil || !externalNativeReadNames[tool.Name()] && !externalNativeWriteNames[tool.Name()] ||
		row.Key != tool.Name() || !row.System || row.Kind != "builtin" ||
		row.Deferred || !row.Enabled || !slices.Contains(row.Agents, "worker") ||
		row.Description != tool.Description() || tool.IsReadOnly(json.RawMessage(`{}`)) != externalNativeReadNames[tool.Name()] {
		return false
	}
	var stored any
	if json.Unmarshal(row.Schema, &stored) != nil {
		return false
	}
	got, err := json.Marshal(stored)
	if err != nil {
		return false
	}
	want, err := json.Marshal(tool.InputSchema())
	return err == nil && bytes.Equal(got, want)
}

// A worker may write only under its own mapped graph intent. The published
// schemas make intent_id optional, so the ordinary call simply omits it.
type externalIntentTool struct {
	actool.CoreTool
	graphNodeID int64
	taskID      int64
	target      string
	assets      *db.AssetStore
}

func (t externalIntentTool) InputSchema() map[string]any {
	if t.Name() == "insert_assets" {
		return map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"assets"},
			"properties": map[string]any{"assets": map[string]any{
				"type": "array", "minItems": 1, "maxItems": 8,
				"description": "At most eight exact-target root_domain or ip assets. No credentials, DNS records, URL, service, endpoint or app fields.",
				"items": map[string]any{
					"type": "object", "additionalProperties": false, "required": []string{"type"},
					"properties": map[string]any{
						"type":   map[string]any{"type": "string", "enum": []string{"root_domain", "ip"}},
						"domain": map[string]any{"type": "string", "description": "Required for root_domain; exact canonical intent target."},
						"ip":     map[string]any{"type": "string", "description": "Required for ip; exact canonical intent target."},
					},
				},
			}},
		}
	}
	base := t.CoreTool.InputSchema()
	if t.Name() != "report_finding" {
		return base
	}
	// The stock worker describes intent_id as optional, but its finding
	// handler does not default to ownerNode. In the external catalog the
	// mapped graph ID is required, so an approved finding is always linked.
	raw, err := json.Marshal(base)
	if err != nil {
		return base
	}
	var schema map[string]any
	if json.Unmarshal(raw, &schema) != nil {
		return base
	}
	props, _ := schema["properties"].(map[string]any)
	intent, _ := props["intent_id"].(map[string]any)
	if intent == nil {
		return base
	}
	intent["enum"] = []int64{t.graphNodeID}
	required, _ := schema["required"].([]any)
	required = append(required, "intent_id")
	schema["required"] = required
	return schema
}

func (t externalIntentTool) Description() string {
	if t.Name() == "insert_assets" {
		return "Register up to eight root_domain or ip assets for this external intent's exact apex domain or IP target. Only type plus domain or ip is accepted. The handler applies current asset intercept rules and records task/intent provenance; no enrichment is configured."
	}
	if t.Name() == "report_finding" {
		return t.CoreTool.Description() + " For this external worker, intent_id must equal graph_node_id from its intent state."
	}
	return t.CoreTool.Description()
}

func (t externalIntentTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if err := t.validateInput(input); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return t.CoreTool.Call(ctx, input, tc)
}

func (t externalIntentTool) validateInput(input json.RawMessage) error {
	if !externalIntentIDsMatch(t.Name(), input, t.graphNodeID) {
		return fmt.Errorf("intent_id must refer to this worker's graph intent %d", t.graphNodeID)
	}
	var decoded any
	if json.Unmarshal(input, &decoded) != nil || !externalLowercaseKeys(decoded) {
		return errors.New("native write field names must use exact lowercase schema keys")
	}
	var root map[string]json.RawMessage
	if json.Unmarshal(input, &root) != nil || root == nil {
		return errors.New("native write input must be an object")
	}
	if t.Name() == "insert_assets" {
		return externalInsertAssetsInput(root, t.target)
	}
	if t.Name() == "record_coverage" {
		var surface string
		if json.Unmarshal(root["surface"], &surface) != nil || !externalCoverageSurfaceInTarget(surface, t.target) {
			return errors.New("coverage surface must name this intent's exact target or a relative path")
		}
	}
	ids, err := externalWriteAssetIDs(t.Name(), root)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	if t.assets == nil || t.taskID <= 0 || t.target == "" {
		return errors.New("task asset scope unavailable")
	}
	assets, err := t.assets.GetByIDsInScope(t.taskID, ids)
	if err != nil {
		return errors.New("task asset scope lookup failed")
	}
	if len(assets) != len(ids) {
		return errors.New("asset_ids must belong to this task's scope")
	}
	for _, asset := range assets {
		if !externalAssetMatchesTarget(asset, t.target) {
			return errors.New("asset_ids must belong to this intent's exact target")
		}
	}
	return nil
}

func externalInsertTargetKind(target string) string {
	parsed, ok := intercept.NormalizeTarget(target)
	if !ok || parsed.Host != target || parsed.Port != 0 {
		return ""
	}
	if parsed.Kind == intercept.TargetIP {
		return "ip"
	}
	if parsed.Kind == intercept.TargetDomain {
		root, apex := db.RootDomain(target)
		if apex && root == target {
			return "root_domain"
		}
	}
	return ""
}

// Validate the entire batch before invoking the stock handler. Its per-item
// error model may otherwise commit the first valid asset before rejecting a
// later off-target item. It has no configured enrichment engine in this path.
func externalInsertAssetsInput(root map[string]json.RawMessage, target string) error {
	kind := externalInsertTargetKind(target)
	if kind == "" || len(root) != 1 {
		return errors.New("insert_assets requires an exact apex domain or IP intent target and only assets")
	}
	var items []map[string]json.RawMessage
	if json.Unmarshal(root["assets"], &items) != nil || len(items) == 0 || len(items) > 8 {
		return errors.New("insert_assets requires one to eight assets")
	}
	for _, item := range items {
		if len(item) != 2 {
			return errors.New("asset fields must contain only type and domain or ip")
		}
		var typ, value string
		if json.Unmarshal(item["type"], &typ) != nil || typ != kind ||
			json.Unmarshal(item[map[string]string{"root_domain": "domain", "ip": "ip"}[kind]], &value) != nil || value != target {
			return errors.New("asset type and value must match the intent's exact target")
		}
	}
	return nil
}

func externalLowercaseKeys(v any) bool {
	switch value := v.(type) {
	case map[string]any:
		for key, child := range value {
			if strings.ToLower(key) != key || !externalLowercaseKeys(child) {
				return false
			}
		}
	case []any:
		for _, child := range value {
			if !externalLowercaseKeys(child) {
				return false
			}
		}
	}
	return true
}

func externalWriteAssetIDs(name string, root map[string]json.RawMessage) ([]int64, error) {
	ids := map[int64]bool{}
	add := func(raw json.RawMessage) error {
		if len(raw) == 0 {
			return nil
		}
		var values []json.RawMessage
		if json.Unmarshal(raw, &values) != nil || values == nil {
			return errors.New("asset_ids must be an array")
		}
		for _, value := range values {
			var id int64
			if json.Unmarshal(value, &id) != nil {
				var str string
				if json.Unmarshal(value, &str) != nil {
					return errors.New("asset_id must be a positive integer")
				}
				var err error
				id, err = strconv.ParseInt(strings.TrimSpace(str), 10, 64)
				if err != nil {
					return errors.New("asset_id must be a positive integer")
				}
			}
			if id <= 0 || len(ids) >= 100 && !ids[id] {
				return errors.New("asset_ids are invalid or exceed 100 unique IDs")
			}
			ids[id] = true
		}
		return nil
	}
	if err := add(root["asset_ids"]); err != nil {
		return nil, err
	}
	if name == "record_fact" {
		var facts []map[string]json.RawMessage
		if json.Unmarshal(root["facts"], &facts) != nil || len(facts) == 0 {
			return nil, errors.New("facts must be a nonempty array")
		}
		for _, fact := range facts {
			if err := add(fact["asset_ids"]); err != nil {
				return nil, err
			}
			if err := add(fact["tested_asset_ids"]); err != nil {
				return nil, err
			}
		}
	}
	out := make([]int64, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	return out, nil
}

func externalCoverageSurfaceInTarget(surface, target string) bool {
	surface = strings.TrimSpace(surface)
	if surface == "" || target == "" {
		return false
	}
	if strings.HasPrefix(surface, "/") && !strings.HasPrefix(surface, "//") {
		return true
	}
	if surface == target {
		return true
	}
	u, err := url.Parse(surface)
	return err == nil && u.Hostname() == target && u.Scheme != ""
}

func externalAssetMatchesTarget(asset *db.Asset, target string) bool {
	if asset == nil || target == "" {
		return false
	}
	host := asset.Domain
	if asset.URL != "" {
		u, err := url.Parse(asset.URL)
		if err != nil {
			return false
		}
		host = u.Hostname()
	} else if host == "" {
		host = asset.IP
	}
	if host == target {
		return true
	}
	_, cidr, err := net.ParseCIDR(target)
	return err == nil && net.ParseIP(host) != nil && cidr.Contains(net.ParseIP(host))
}

func externalIntentIDsMatch(name string, input json.RawMessage, graphNodeID int64) bool {
	var root map[string]json.RawMessage
	if json.Unmarshal(input, &root) != nil || root == nil {
		return false
	}
	if name == "report_finding" && len(root["intent_id"]) == 0 {
		return false
	}
	if !externalIntentIDMatches(root["intent_id"], graphNodeID) {
		return false
	}
	if name != "record_fact" {
		return true
	}
	var facts []map[string]json.RawMessage
	if json.Unmarshal(root["facts"], &facts) != nil || len(facts) == 0 {
		return false
	}
	for _, fact := range facts {
		if !externalIntentIDMatches(fact["intent_id"], graphNodeID) {
			return false
		}
	}
	return true
}

func externalIntentIDMatches(raw json.RawMessage, graphNodeID int64) bool {
	if len(raw) == 0 {
		return true
	}
	var id int64
	return json.Unmarshal(raw, &id) == nil && id == graphNodeID
}
