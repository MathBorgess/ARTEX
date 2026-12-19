package server

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestFindingToolContractUpgradePreservesOperatorChoices(t *testing.T) {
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

	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "report_finding" && seed.Key != "list_findings" {
			continue
		}
		t.Run(seed.Key, func(t *testing.T) {
			oldDesc, oldSchema, ok := previousFindingToolContract(seed)
			if !ok {
				t.Fatal("previous default unavailable")
			}
			newSchema, err := json.Marshal(seed.Schema)
			if err != nil {
				t.Fatal(err)
			}
			original, err := pg.GetTool(seed.Key)
			if err != nil {
				t.Fatal(err)
			}
			if original == nil {
				if err := pg.SeedTool(seed.Key, seed.Desc, newSchema, json.RawMessage(`["worker"]`)); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := pg.Exec(`DELETE FROM tools WHERE key=$1`, seed.Key); err != nil {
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
			_, err = pg.Exec(`UPDATE tools SET system=true,kind='builtin',description=$2,schema=$3::jsonb,agents='["worker","auto"]'::jsonb,enabled=true,deferred=false WHERE key=$1`, seed.Key, oldDesc, string(oldSchema))
			if err != nil {
				t.Fatal(err)
			}
			upgradeFindingToolContracts(pg, []agent.ToolSeed{seed})
			row, err := pg.GetTool(seed.Key)
			if err != nil || row == nil || row.Description != seed.Desc || !jsonEqual(row.Schema, newSchema) || !slices.Equal(row.Agents, []string{"worker", "auto"}) {
				t.Fatalf("stock contract did not advance: row=%+v err=%v", row, err)
			}
			if !externalNativeBound(nativeWorkerTool(t, seed.Key), row) {
				t.Fatal("upgraded stock row missing from external worker catalog")
			}
			updated, err := pg.UpgradeBuiltinToolContractIfUnmodified(seed.Key, oldDesc, oldSchema, seed.Desc, newSchema)
			if err != nil || updated {
				t.Fatalf("migration was not idempotent: updated=%v err=%v", updated, err)
			}
			_, err = pg.Exec(`UPDATE tools SET description=$2,schema=$3::jsonb,enabled=false,deferred=true WHERE key=$1`, seed.Key, oldDesc, string(oldSchema))
			if err != nil {
				t.Fatal(err)
			}
			upgradeFindingToolContracts(pg, []agent.ToolSeed{seed})
			row, err = pg.GetTool(seed.Key)
			if err != nil || row.Enabled || !row.Deferred || row.Description != seed.Desc {
				t.Fatalf("disabled/deferred state changed during upgrade: row=%+v err=%v", row, err)
			}
			_, err = pg.Exec(`UPDATE tools SET description='operator-edited',schema=$2::jsonb,enabled=true,deferred=false WHERE key=$1`, seed.Key, string(oldSchema))
			if err != nil {
				t.Fatal(err)
			}
			upgradeFindingToolContracts(pg, []agent.ToolSeed{seed})
			row, err = pg.GetTool(seed.Key)
			if err != nil || row.Description != "operator-edited" || !jsonEqual(row.Schema, oldSchema) || externalNativeBound(nativeWorkerTool(t, seed.Key), row) {
				t.Fatalf("operator edit overwritten or admitted: row=%+v err=%v", row, err)
			}
		})
	}
}

func jsonArray(value []string) json.RawMessage {
	raw, _ := json.Marshal(value)
	return raw
}

func jsonEqual(a, b []byte) bool {
	var left, right any
	if json.Unmarshal(a, &left) != nil || json.Unmarshal(b, &right) != nil {
		return false
	}
	la, _ := json.Marshal(left)
	ra, _ := json.Marshal(right)
	return bytes.Equal(la, ra)
}
