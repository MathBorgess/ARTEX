package server

import (
	"encoding/json"
	"log"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// The external worker admits native tools only when their stored contract
// exactly matches the code contract. SeedTool is first-insert only, so advance
// just rows that still have the previous stock description and schema. An
// operator edit stays untouched and remains excluded by that admission check.
func upgradeFindingToolContracts(pg *db.DB, seeds []agent.ToolSeed) {
	for _, seed := range seeds {
		oldDesc, oldSchema, ok := previousFindingToolContract(seed)
		if !ok {
			continue
		}
		newSchema, err := json.Marshal(seed.Schema)
		if err != nil {
			log.Printf("[tools] marshal %s contract upgrade: %v", seed.Key, err)
			continue
		}
		if _, err := pg.UpgradeBuiltinToolContractIfUnmodified(seed.Key, oldDesc, oldSchema, seed.Desc, newSchema); err != nil {
			log.Printf("[tools] upgrade %s contract: %v", seed.Key, err)
		}
	}
}

func (s *Server) upgradeTaskFindingToolContract() {
	const oldDesc = "Read the confirmed vulnerabilities of the given task (with flags/PoCs; each carries id/task_id/intent_id/vulnclass/severity/summary/status), selecting the task via task_id."
	tool := s.toolListTaskFindings()
	schema, err := json.Marshal(tool.InputSchema())
	if err != nil {
		log.Printf("[tools] marshal list_task_findings contract upgrade: %v", err)
		return
	}
	if _, err := s.m.pg.UpgradeBuiltinToolContractIfUnmodified(tool.Name(), oldDesc, schema, tool.Description(), schema); err != nil {
		log.Printf("[tools] upgrade list_task_findings contract: %v", err)
	}
}

func previousFindingToolContract(seed agent.ToolSeed) (string, json.RawMessage, bool) {
	switch seed.Key {
	case "list_findings":
		const oldDesc = "List the [confirmed findings] of this task and directly related tasks (compact: id+task_id+intent_id+vulnclass+severity+summary+state+status). Related-task entries carry source_task_id/inherited=true and are read-only. Only findings here; for ordinary exploration facts use list_facts, for details node_detail(id)."
		oldSchema, _ := json.Marshal(seed.Schema)
		return oldDesc, oldSchema, true
	case "report_finding":
		const oldDesc = "Record a confirmed finding, with evidence providing verifiable proof such as command output and logs. In a task context, pass the current intent_id. The returned finding_id is the standalone finding record ID; finding_node_id is the exploration node ID (the first line keeps that node number). A finding without bound traffic stays recorded and visible, but cannot close a goal via prove_goal until verified traffic matching its asset host is bound (for non-HTTP goals, prove with an observed tool_output fact tied to a recorded tool_result or an operator_input fact backed by a recorded operator message)."
		old := make(map[string]any, len(seed.Schema))
		for key, value := range seed.Schema {
			old[key] = value
		}
		props, ok := seed.Schema["properties"].(map[string]any)
		if !ok {
			return "", nil, false
		}
		oldProps := make(map[string]any, len(props))
		for key, value := range props {
			oldProps[key] = value
		}
		oldProps["evidence"] = map[string]any{"type": "string", "description": "evidence/PoC text"}
		old["properties"] = oldProps
		old["required"] = []string{"vulnclass", "name", "severity", "summary"}
		oldSchema, _ := json.Marshal(old)
		return oldDesc, oldSchema, true
	default:
		return "", nil, false
	}
}
