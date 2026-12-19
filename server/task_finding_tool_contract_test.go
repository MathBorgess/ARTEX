package server

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestTaskFindingToolContractUpgradePreservesOperatorChoices(t *testing.T) {
	skipWithoutDSN(t)
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	s := &Server{m: &Manager{pg: pg}}
	tool := s.toolListTaskFindings()
	schema, err := json.Marshal(tool.InputSchema())
	if err != nil {
		t.Fatal(err)
	}
	const oldDesc = "Read the confirmed vulnerabilities of the given task (with flags/PoCs; each carries id/task_id/intent_id/vulnclass/severity/summary/status), selecting the task via task_id."

	original, err := pg.GetTool(tool.Name())
	if err != nil {
		t.Fatal(err)
	}
	if original == nil {
		if err := pg.SeedTool(tool.Name(), tool.Description(), schema, json.RawMessage(`["worker"]`)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := pg.Exec(`DELETE FROM tools WHERE key=$1`, tool.Name()); err != nil {
				t.Errorf("remove test tool: %v", err)
			}
		})
	} else {
		if !json.Valid(original.Schema) || !json.Valid(original.Exec) {
			t.Fatalf("cannot safely restore original row: %+v", original)
		}
		t.Cleanup(func() {
			if _, err := pg.Exec(`UPDATE tools SET system=$2,description=$3,schema=$4::jsonb,agents=$5::jsonb,enabled=$6,kind=$7,exec=$8::jsonb,deferred=$9 WHERE key=$1`,
				original.Key, original.System, original.Description, string(original.Schema), string(jsonArray(original.Agents)), original.Enabled, original.Kind, string(original.Exec), original.Deferred); err != nil {
				t.Errorf("restore original tool: %v", err)
			}
		})
	}

	// A row that still has the old stock description upgrades without changing
	// operator-selected bindings, the enable switch, or deferred discovery.
	if _, err := pg.Exec(`UPDATE tools SET system=true,kind='builtin',description=$2,schema=$3::jsonb,agents='["worker","auto"]'::jsonb,enabled=false,deferred=true WHERE key=$1`, tool.Name(), oldDesc, string(schema)); err != nil {
		t.Fatal(err)
	}
	s.upgradeTaskFindingToolContract()
	row, err := pg.GetTool(tool.Name())
	if err != nil || row == nil {
		t.Fatalf("get upgraded tool: row=%+v err=%v", row, err)
	}
	if row.Description != tool.Description() || !jsonEqual(row.Schema, schema) || !slices.Equal(row.Agents, []string{"worker", "auto"}) || row.Enabled || !row.Deferred {
		t.Fatalf("stock contract or operator choices changed unexpectedly: %+v", row)
	}
	s.upgradeTaskFindingToolContract()
	row, err = pg.GetTool(tool.Name())
	if err != nil || row == nil || row.Description != tool.Description() || !slices.Equal(row.Agents, []string{"worker", "auto"}) || row.Enabled || !row.Deferred {
		t.Fatalf("second migration changed the row: row=%+v err=%v", row, err)
	}

	// An edited description is an operator-owned contract, even when its schema
	// still matches the old stock schema.
	if _, err := pg.Exec(`UPDATE tools SET description='operator-edited',schema=$2::jsonb WHERE key=$1`, tool.Name(), string(schema)); err != nil {
		t.Fatal(err)
	}
	s.upgradeTaskFindingToolContract()
	row, err = pg.GetTool(tool.Name())
	if err != nil || row == nil || row.Description != "operator-edited" || !jsonEqual(row.Schema, schema) || !slices.Equal(row.Agents, []string{"worker", "auto"}) || row.Enabled || !row.Deferred {
		t.Fatalf("operator-edited description overwritten: row=%+v err=%v", row, err)
	}

	// The same rule applies when only the schema was edited.
	customSchema := json.RawMessage(`{"type":"object","properties":{"task_id":{"type":"string"},"custom":{"type":"string"}},"required":["task_id"]}`)
	if _, err := pg.Exec(`UPDATE tools SET description=$2,schema=$3::jsonb WHERE key=$1`, tool.Name(), oldDesc, string(customSchema)); err != nil {
		t.Fatal(err)
	}
	s.upgradeTaskFindingToolContract()
	row, err = pg.GetTool(tool.Name())
	if err != nil || row == nil || row.Description != oldDesc || !jsonEqual(row.Schema, customSchema) || !slices.Equal(row.Agents, []string{"worker", "auto"}) || row.Enabled || !row.Deferred {
		t.Fatalf("operator-edited schema overwritten: row=%+v err=%v", row, err)
	}
}
