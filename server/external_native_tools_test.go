package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func nativeWorkerTool(t *testing.T, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range agent.NewToolSet(nil, "worker").WorkerTools() {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("worker tool %q not found", name)
	return nil
}

func TestExternalNativeToolsUseTheTasksExploration(t *testing.T) {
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
	on := true
	created, err := pg.CreateTaskWithOptions("external native fixture", "read task state", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteTask(created.ID) }()
	unrelated, err := pg.CreateTaskWithOptions("unrelated native fixture", "separate task", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteTask(unrelated.ID) }()
	unrelatedStore := pg.Exploration(unrelated.ExplorationID)
	unrelatedAssetID, err := pg.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "unrelated-native-fixture.invalid", TaskID: unrelated.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = pg.Assets().DeleteByIDs([]int64{unrelatedAssetID}) }()
	unrelatedIntent, err := unrelatedStore.AddNode(db.KindIntent, map[string]any{"summary": "unrelated private intent"}, 1, "done", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unrelatedStore.AppendActivity(db.Activity{
		NodeID: &unrelatedIntent, Worker: "worker", Kind: "tool_result",
		Summary: "unrelated-private-trace", Detail: "unrelated-private-trace detail",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE tasks SET control_mode='external' WHERE id=$1`, created.ID); err != nil {
		t.Fatal(err)
	}
	graphNodeID, err := pg.Exploration(created.ExplorationID).AddNode(db.KindIntent,
		map[string]any{"summary": "synthetic native work", "external_intent_id": 1, "target": "lab.invalid"},
		1, "open", "external", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`INSERT INTO external_broker(task_id,ledger) VALUES($1,$2::jsonb)`, created.ID,
		`{"Intents":[{"intent_id":1,"graph_node_id":`+strconv.FormatInt(graphNodeID, 10)+`,"target":"lab.invalid"}]}`); err != nil {
		t.Fatal(err)
	}
	var seeded bool
	for _, seed := range agent.BuiltinToolSeeds() {
		if !externalNativeReadNames[seed.Key] && !externalNativeWriteNames[seed.Key] {
			continue
		}
		seeded = true
		schema, _ := json.Marshal(seed.Schema)
		agents, _ := json.Marshal(seed.Agents)
		if err := pg.SeedTool(seed.Key, seed.Desc, schema, agents); err != nil {
			t.Fatal(err)
		}
	}
	if !seeded {
		t.Fatal("list_assets has no builtin seed")
	}
	id := strconv.FormatInt(created.ID, 10)
	runtime := &Task{ID: id, ExpID: created.ExplorationID, ControlMode: db.ControlModeExternal, CoverageEnabled: true}
	s := &Server{m: &Manager{pg: pg, tasks: map[string]*Task{id: runtime}, dir: t.TempDir()}}
	tools, cleanup, err := s.externalNativeTools(t.Context(), created.ID, 1, "lab.invalid")
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		t.Fatal(err)
	}
	found := false
	writes := map[string]actool.CoreTool{}
	var traceSearch, traceDetail, nodeDetail, intentContext actool.CoreTool
	for _, tool := range tools {
		if tool.Name() == "list_assets" {
			found = true
		}
		if externalNativeWriteNames[tool.Name()] {
			writes[tool.Name()] = tool
		}
		if tool.Name() == "list_task_credentials" {
			t.Fatalf("unreviewed native tool exposed: %s", tool.Name())
		}
		switch tool.Name() {
		case "search_all_worker_traces":
			traceSearch = tool
		case "get_worker_trace":
			traceDetail = tool
		case "node_detail":
			nodeDetail = tool
		case "get_intent_context":
			intentContext = tool
		}
	}
	if !found {
		t.Fatal("task-bound list_assets was missing")
	}
	if intentContext == nil {
		t.Fatal("mapped get_intent_context was missing")
	}
	if result, err := intentContext.Call(t.Context(), json.RawMessage(`{}`), nil); err != nil || result.IsError ||
		!strings.Contains(result.Flatten(), strconv.FormatInt(graphNodeID, 10)) {
		t.Fatalf("mapped intent context failed: %v %+v", err, result)
	}
	for name := range externalNativeWriteNames {
		if writes[name] == nil {
			t.Fatalf("mapped native write %q was missing", name)
		}
	}
	reportSchema := writes["report_finding"].InputSchema()
	if !strings.Contains(fmt.Sprint(reportSchema["required"]), "intent_id") {
		t.Fatalf("report_finding did not require mapped graph intent: %+v", reportSchema)
	}
	insertSchema, _ := json.Marshal(writes["insert_assets"].InputSchema())
	if strings.Contains(string(insertSchema), `"auth"`) || strings.Contains(string(insertSchema), `"params"`) ||
		strings.Contains(string(insertSchema), `"company_id"`) {
		t.Fatalf("external asset schema exposes credential or cross-scope fields: %s", insertSchema)
	}
	var assetsBefore, assetsAfter int
	countAssets := func(dst *int) {
		t.Helper()
		if err := pg.QueryRow(`SELECT count(*) FROM assets
WHERE type='root_domain' AND domain='lab.invalid' AND $1=ANY(task_ids)`, created.ID).Scan(dst); err != nil {
			t.Fatal(err)
		}
	}
	countAssets(&assetsBefore)
	partial := `{"assets":[{"type":"root_domain","domain":"lab.invalid"},` +
		`{"type":"root_domain","domain":"outside.invalid"}]}`
	insertResult, err := writes["insert_assets"].Call(t.Context(), json.RawMessage(partial), nil)
	if err != nil || !insertResult.IsError {
		t.Fatalf("partially invalid asset batch passed prevalidation: %v %+v", err, insertResult)
	}
	countAssets(&assetsAfter)
	if assetsBefore != assetsAfter {
		t.Fatalf("invalid asset batch wrote %d assets", assetsAfter-assetsBefore)
	}
	insertResult, err = writes["insert_assets"].Call(t.Context(), json.RawMessage(
		`{"assets":[{"type":"root_domain","domain":"lab.invalid"}]}`), nil)
	if err != nil || insertResult.IsError {
		t.Fatalf("task-bound asset write failed: %v %+v", err, insertResult)
	}
	countAssets(&assetsAfter)
	if assetsAfter != assetsBefore+1 {
		t.Fatalf("exact-target asset was not linked to task: before=%d after=%d", assetsBefore, assetsAfter)
	}
	var sourceNode sql.NullInt64
	if err := pg.QueryRow(`SELECT link.source_node_id FROM task_asset_links link
JOIN assets asset ON asset.id=link.asset_id
WHERE link.task_id=$1 AND asset.type='root_domain' AND asset.domain='lab.invalid'`,
		created.ID).Scan(&sourceNode); err != nil || !sourceNode.Valid || sourceNode.Int64 != graphNodeID {
		t.Fatalf("asset provenance is not the mapped intent: %v %+v", err, sourceNode)
	}
	factResult, err := writes["record_fact"].Call(t.Context(), json.RawMessage(`{"facts":[{"summary":"synthetic observation","source":"inference"}]}`), nil)
	if err != nil || factResult.IsError {
		t.Fatalf("task-bound fact write failed: %v %+v", err, factResult)
	}
	foreignFact := `{"facts":[{"summary":"foreign asset claim","source":"inference","asset_ids":[` + strconv.FormatInt(unrelatedAssetID, 10) + `]}]}`
	factResult, err = writes["record_fact"].Call(t.Context(), json.RawMessage(foreignFact), nil)
	if err != nil || !factResult.IsError {
		t.Fatalf("out-of-scope fact asset was accepted: %v %+v", err, factResult)
	}
	reportInput := `{"vulnclass":"synthetic","name":"fixture finding","severity":"low","summary":"offline fixture",` +
		`"evidence":"synthetic only","intent_id":` + strconv.FormatInt(graphNodeID, 10) + `}`
	reportResult, err := writes["report_finding"].Call(t.Context(), json.RawMessage(reportInput), nil)
	if err != nil || reportResult.IsError {
		t.Fatalf("task-bound finding write failed: %v %+v", err, reportResult)
	}
	coverageResult, err := writes["record_coverage"].Call(t.Context(), json.RawMessage(
		`{"surface":"/fixture","risk_area":"misconfig","outcome":"needs_follow_up","evidence":"offline fixture"}`), nil)
	if err != nil || coverageResult.IsError {
		t.Fatalf("task-bound coverage write failed: %v %+v", err, coverageResult)
	}
	coverageResult, err = writes["record_coverage"].Call(t.Context(), json.RawMessage(
		`{"surface":"https://unrelated.invalid/fixture","risk_area":"misconfig","outcome":"needs_follow_up"}`), nil)
	if err != nil || !coverageResult.IsError {
		t.Fatalf("foreign coverage surface was accepted: %v %+v", err, coverageResult)
	}
	for _, tc := range []struct {
		name  string
		tool  actool.CoreTool
		input string
	}{
		{"trace search", traceSearch, `{"q":"unrelated-private-trace"}`},
		{"trace detail", traceDetail, `{"intent_id":` + strconv.FormatInt(unrelatedIntent, 10) + `}`},
		{"node detail", nodeDetail, `{"id":` + strconv.FormatInt(unrelatedIntent, 10) + `}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.tool == nil {
				t.Fatal("task-bound native read was missing")
			}
			result, err := tc.tool.Call(t.Context(), json.RawMessage(tc.input), nil)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(result.Flatten(), `"summary":"unrelated-private-trace"`) ||
				strings.Contains(result.Flatten(), `"detail":"unrelated-private-trace detail"`) ||
				strings.Contains(result.Flatten(), "unrelated private intent") {
				t.Fatalf("unrelated task data leaked: %s", result.Flatten())
			}
		})
	}
	// A stale or mismatched runtime may never receive a handle to another
	// exploration's tools, even when the requested task ID is still valid.
	runtime.ExpID++
	if _, _, err := s.externalNativeTools(t.Context(), created.ID, 1, "lab.invalid"); err == nil {
		t.Fatal("accepted mismatched exploration ID")
	}
}

func nativeBoundRow(t *testing.T, tool actool.CoreTool) *db.Tool {
	t.Helper()
	schema, err := json.Marshal(tool.InputSchema())
	if err != nil {
		t.Fatal(err)
	}
	return &db.Tool{
		Key: tool.Name(), System: true, Kind: "builtin", Enabled: true,
		Agents: []string{"worker"}, Description: tool.Description(), Schema: schema,
	}
}

func TestExternalNativeBindingFailsClosed(t *testing.T) {
	for name := range externalNativeReadNames {
		t.Run("allowed/"+name, func(t *testing.T) {
			tool := nativeWorkerTool(t, name)
			if !tool.IsReadOnly(json.RawMessage(`{}`)) || !externalNativeBound(tool, nativeBoundRow(t, tool)) {
				t.Fatal("declared worker read was not an enabled, exact read-only binding")
			}
		})
	}
	for name := range externalNativeWriteNames {
		t.Run("allowed/"+name, func(t *testing.T) {
			tool := nativeWorkerTool(t, name)
			if tool.IsReadOnly(json.RawMessage(`{}`)) || !externalNativeBound(tool, nativeBoundRow(t, tool)) {
				t.Fatal("declared worker write was not an enabled, exact mutating binding")
			}
		})
	}
	read := nativeWorkerTool(t, "list_assets")
	for _, tc := range []struct {
		name string
		edit func(*db.Tool)
	}{
		{"disabled", func(row *db.Tool) { row.Enabled = false }},
		{"deferred", func(row *db.Tool) { row.Deferred = true }},
		{"not worker bound", func(row *db.Tool) { row.Agents = []string{"planner"} }},
		{"custom handler", func(row *db.Tool) { row.System = false; row.Kind = "script" }},
		{"description drift", func(row *db.Tool) { row.Description = "edited" }},
		{"schema drift", func(row *db.Tool) { row.Schema = json.RawMessage(`{"type":"object"}`) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := nativeBoundRow(t, read)
			tc.edit(row)
			if externalNativeBound(read, row) {
				t.Fatal("changed binding exposed a worker tool")
			}
		})
	}
	for _, name := range []string{"list_task_credentials", "wait_for_lease"} {
		t.Run(name, func(t *testing.T) {
			tool := nativeWorkerTool(t, name)
			if externalNativeBound(tool, nativeBoundRow(t, tool)) {
				t.Fatal("unreviewed tool exposed despite a valid database binding")
			}
		})
	}
}

func TestExternalNativeWriteRejectsForeignIntentIDs(t *testing.T) {
	const own int64 = 42
	for _, tc := range []struct {
		name, input string
		want        bool
	}{
		{"record_fact", `{"facts":[{"summary":"fixture"}]}`, true},
		{"record_fact", `{"facts":[{"summary":"fixture","intent_id":42}]}`, true},
		{"record_fact", `{"facts":[{"summary":"fixture","intent_id":43}]}`, false},
		{"record_fact", `{"facts":[{"summary":"fixture"},{"summary":"other","intent_id":43}]}`, false},
		{"report_finding", `{"summary":"fixture"}`, false},
		{"report_finding", `{"summary":"fixture","intent_id":42}`, true},
		{"report_finding", `{"summary":"fixture","intent_id":43}`, false},
		{"report_finding", `{"summary":"fixture","Intent_ID":43}`, false},
		{"record_coverage", `{"surface":"fixture"}`, true},
	} {
		t.Run(tc.name+"/"+tc.input, func(t *testing.T) {
			if got := externalIntentIDsMatch(tc.name, json.RawMessage(tc.input), own); got != tc.want {
				t.Fatalf("intent binding=%t, want %t", got, tc.want)
			}
		})
	}
}

func TestExternalNativeWriteRequiresExactKeysAndSurface(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		wantValid   bool
	}{
		{"record_fact", `{"facts":[{"summary":"fixture"}]}`, true},
		{"record_fact", `{"facts":[{"summary":"fixture","Intent_ID":43}]}`, false},
		{"report_finding", `{"summary":"fixture","intent_id":42}`, true},
		{"report_finding", `{"summary":"fixture","Intent_ID":43}`, false},
		{"record_coverage", `{"surface":"/fixture"}`, true},
		{"record_coverage", `{"surface":"https://unrelated.invalid/fixture"}`, false},
		{"record_coverage", `{"Surface":"/fixture"}`, false},
	} {
		t.Run(tc.name+"/"+tc.input, func(t *testing.T) {
			tool := externalIntentTool{CoreTool: nativeWorkerTool(t, tc.name), graphNodeID: 42, target: "lab.invalid"}
			if got := tool.validateInput(json.RawMessage(tc.input)) == nil; got != tc.wantValid {
				t.Fatalf("write validity=%t, want %t", got, tc.wantValid)
			}
		})
	}
}

func TestExternalInsertAssetsAcceptsOnlyExactSecretFreeRoots(t *testing.T) {
	for _, tc := range []struct {
		target, input string
		allowed       bool
	}{
		{"lab.invalid", `{"assets":[{"type":"root_domain","domain":"lab.invalid"}]}`, true},
		{"192.0.2.7", `{"assets":[{"type":"ip","ip":"192.0.2.7"}]}`, true},
		{"lab.invalid", `{"assets":[{"type":"root_domain","domain":"outside.invalid"}]}`, false},
		{"192.0.2.7", `{"assets":[{"type":"ip","ip":"192.0.2.8"}]}`, false},
		{"lab.invalid", `{"assets":[{"type":"service","url":"https://lab.invalid/"}]}`, false},
		{"lab.invalid", `{"assets":[{"type":"root_domain","domain":"lab.invalid","auth":[{"password":"x"}]}]}`, false},
		{"lab.invalid", `{"assets":[{"type":"root_domain","domain":"lab.invalid","params":[]}]}`, false},
		{"lab.invalid", `{"assets":[{"type":"root_domain","domain":"lab.invalid","record_value":["192.0.2.7"]}]}`, false},
		{"lab.invalid", `{"assets":[{"type":"root_domain","domain":"lab.invalid","company_id":7}]}`, false},
		{"lab.invalid", `{"assets":[{"type":"root_domain","domain":"lab.invalid"}],"task_id":7}`, false},
		{"lab.invalid", `{"assets":[{"Type":"root_domain","domain":"lab.invalid"}]}`, false},
		{"sub.lab.invalid", `{"assets":[{"type":"root_domain","domain":"sub.lab.invalid"}]}`, false},
		{"192.0.2.0/24", `{"assets":[{"type":"ip","ip":"192.0.2.7"}]}`, false},
		{"https://lab.invalid", `{"assets":[{"type":"root_domain","domain":"lab.invalid"}]}`, false},
	} {
		t.Run(tc.target+"/"+tc.input, func(t *testing.T) {
			tool := externalIntentTool{CoreTool: nativeWorkerTool(t, "insert_assets"), target: tc.target}
			if got := tool.validateInput(json.RawMessage(tc.input)) == nil; got != tc.allowed {
				t.Fatalf("asset input accepted=%t, want %t", got, tc.allowed)
			}
		})
	}
}
