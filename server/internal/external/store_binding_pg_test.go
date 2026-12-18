package external

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// The in-memory broker fixture cannot exercise postgres.update's metadata
// locks. Keep this transaction-scoped test for an isolated Postgres test DSN.
func TestPostgresExternalBindingLocks(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	ctx := context.Background()
	tx, err := pg.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	var briefSchema []byte
	var briefDescription string
	for _, tool := range agent.NewToolSet(nil, "worker").WorkerTools() {
		if tool.Name() == "task_brief" {
			briefSchema, err = json.Marshal(tool.InputSchema())
			briefDescription = tool.Description()
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if briefSchema == nil {
		t.Fatal("task_brief missing from worker tools")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO tools
 (key,system,kind,description,schema,agents,enabled,deferred)
 VALUES ('task_brief',true,'builtin',$1,$2::jsonb,'["worker"]'::jsonb,true,false)
 ON CONFLICT(key) DO UPDATE SET system=true,kind='builtin',description=EXCLUDED.description,
 schema=EXCLUDED.schema,agents=EXCLUDED.agents,enabled=true,deferred=false`, briefDescription, string(briefSchema)); err != nil {
		t.Fatal(err)
	}
	if err := lockBinding(ctx, tx, "task_brief"); err != nil {
		t.Fatalf("native worker binding: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE tools SET enabled=false WHERE key='task_brief'`); err != nil {
		t.Fatal(err)
	}
	if err := lockBinding(ctx, tx, "task_brief"); !errors.Is(err, errForbidden) {
		t.Fatalf("disabled native binding accepted: %v", err)
	}

	var workerID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM agents WHERE key='worker'`).Scan(&workerID); err != nil {
		t.Fatal(err)
	}
	serverName := fmt.Sprintf("external_lock_fixture_%d", time.Now().UnixNano())
	var serverID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO mcp_servers(name,transport,command,enabled)
 VALUES($1,'stdio','fixture',true) RETURNING id`, serverName).Scan(&serverID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_visibility
 (agent_id,resource_kind,resource_id,enabled) VALUES($1,'mcp',$2,true)`, workerID, serverID); err != nil {
		t.Fatal(err)
	}
	mcpTool := "mcp__" + serverName + "__read"
	if err := lockBinding(ctx, tx, mcpTool); err != nil {
		t.Fatalf("stdio MCP binding: %v", err)
	}
	var shadowID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO mcp_servers(name,transport,command,enabled)
 VALUES($1,'stdio','fixture',true) RETURNING id`, serverName+"__shadow").Scan(&shadowID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_visibility
 (agent_id,resource_kind,resource_id,enabled) VALUES($1,'mcp',$2,true)`, workerID, shadowID); err != nil {
		t.Fatal(err)
	}
	shadowTool := "mcp__" + serverName + "__shadow__read"
	if err := lockBinding(ctx, tx, shadowTool); err != nil {
		t.Fatalf("unambiguous base-server binding: %v", err)
	}
	if err := lockBinding(ctx, tx, "mcp__unrelated_server__read"); !errors.Is(err, errForbidden) {
		t.Fatalf("unrelated MCP binding accepted: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE mcp_servers SET enabled=false WHERE id=$1`, serverID); err != nil {
		t.Fatal(err)
	}
	if err := lockBinding(ctx, tx, mcpTool); !errors.Is(err, errForbidden) {
		t.Fatalf("disabled MCP binding accepted: %v", err)
	}
	if err := lockBinding(ctx, tx, shadowTool); !errors.Is(err, errForbidden) {
		t.Fatalf("shadow server stood in for disabled base server: %v", err)
	}
}

func TestPostgresExternalIntentGraphMapping(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	on := true
	created, err := pg.CreateTaskWithOptions("external graph fixture", "record synthetic evidence", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.DeleteTask(created.ID) }()
	if _, err := pg.Exec(`UPDATE tasks SET control_mode='external' WHERE id=$1`, created.ID); err != nil {
		t.Fatal(err)
	}
	p := postgres{db: pg.DB}
	var externalID, graphID int64
	if err := p.update(t.Context(), created.ID, func(now task, l *ledger) error {
		i := &intent{ID: newID(), ControllerID: 1, SessionID: "synthetic-worker", Purpose: "read inert fixture", Target: "lab.invalid"}
		externalID = i.ID
		l.Intents = append(l.Intents, i)
		l.record(now, "intent_created", "", i, nil, 0)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err := pg.QueryRow(`SELECT ledger FROM external_broker WHERE task_id=$1`, created.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var l ledger
	if err := json.Unmarshal(raw, &l); err != nil || len(l.Intents) != 1 {
		t.Fatalf("read mapped ledger: %v", err)
	}
	graphID = l.Intents[0].GraphNodeID
	if l.Intents[0].ID != externalID || graphID <= 0 || graphID == externalID {
		t.Fatalf("ledger id was not mapped to a distinct graph node: %+v", l.Intents[0])
	}
	node, err := pg.Exploration(created.ExplorationID).GetNode(graphID)
	if err != nil || node == nil || node.Kind != db.KindIntent || node.Origin != "external" {
		t.Fatalf("mapped graph node missing or wrong: node=%+v err=%v", node, err)
	}
	var linked bool
	if err := pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_edges
 WHERE exploration_id=$1 AND dst_id=$2 AND rel='spawns')`, created.ExplorationID, graphID).Scan(&linked); err != nil || !linked {
		t.Fatalf("mapped intent has no origin edge: linked=%t err=%v", linked, err)
	}
	var eventNodeID int64
	if err := pg.QueryRow(`SELECT node_id FROM activity WHERE exploration_id=$1
 AND kind='external' AND summary='intent_created' ORDER BY id DESC LIMIT 1`, created.ExplorationID).Scan(&eventNodeID); err != nil || eventNodeID != graphID {
		t.Fatalf("intent event not attached to graph node: node=%d err=%v", eventNodeID, err)
	}
	var childID int64
	if err := p.update(t.Context(), created.ID, func(now task, l *ledger) error {
		i := &intent{ID: newID(), ControllerID: 1, SessionID: "child-worker", Purpose: "follow parent", Target: "lab.invalid", SourceID: externalID}
		childID = i.ID
		l.Intents = append(l.Intents, i)
		l.record(now, "intent_created", "", i, nil, 0)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`SELECT ledger FROM external_broker WHERE task_id=$1`, created.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &l); err != nil || len(l.Intents) != 2 || l.Intents[1].ID != childID {
		t.Fatalf("read child ledger: %v", err)
	}
	childNodeID := l.Intents[1].GraphNodeID
	if childNodeID <= 0 || childNodeID == graphID {
		t.Fatal("child graph node missing")
	}
	if err := pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_edges
 WHERE exploration_id=$1 AND src_id=$2 AND dst_id=$3 AND rel='spawns')`,
		created.ExplorationID, graphID, childNodeID).Scan(&linked); err != nil || !linked {
		t.Fatalf("child intent not linked to source intent: linked=%t err=%v", linked, err)
	}
	if err := p.update(t.Context(), created.ID, func(now task, l *ledger) error {
		i := l.lookupIntent(externalID)
		if i == nil || i.GraphNodeID != graphID {
			return errForbidden
		}
		i.WorkerID = 17
		l.record(now, "worker_opened", "", i, nil, 0)
		i.Closed = true
		l.record(now, "intent_completed", "", i, nil, 0)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	node, err = pg.Exploration(created.ExplorationID).GetNode(graphID)
	if err != nil || node == nil || node.State != "done" || node.Owner != "external:17" {
		t.Fatalf("closed intent graph state was not updated: node=%+v err=%v", node, err)
	}
}
