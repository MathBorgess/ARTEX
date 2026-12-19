import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import { createTaskSheetReducer, initialCreateTaskSheetState } from "./create-task-sheet.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "1";
const { api } = await import("@/lib/api");
const { ExternalPanel } = await import("../detail/_components/external-sessions.tsx");

function change(state, patch) {
  return createTaskSheetReducer(state, { type: "formFieldChanged", patch });
}

const draft = change(initialCreateTaskSheetState, {
  name: "Demo",
  target: "fixture.invalid",
  scope: "fixture.invalid",
  goal: "Review the fixture",
  controlMode: "external",
});

test("external mode is opt-in, independent of coverage, and resets after creation", async () => {
  const internal = change(initialCreateTaskSheetState, {
    taskMode: "coverage",
    coverageProfile: "auth_access",
    llmProfileIDs: ["42"],
    seedFirstIntent: true,
    targetGateMode: "off",
    turbo: true,
  });
  assert.equal(internal.form.controlMode, "internal");
  const external = change(internal, {
    controlMode: "external",
    target: draft.form.target,
    scope: draft.form.scope,
    goal: draft.form.goal,
  });
  const created = await api.createExternalTask(external.form);
  const task = await api.task(created.id);
  assert.equal(task.control_mode, "external");
  assert.equal(task.task_mode, "coverage");
  assert.equal(task.coverage_profile, "auth_access");
  assert.equal(task.target_gate, true);
  assert.equal(task.turbo, false);
  assert.deepEqual(task.llm_profile_ids, []);
  assert.equal(task.description, draft.form.target);
  assert.deepEqual((await api.externalState(task.id)).scope, [draft.form.scope]);
  await assert.rejects(api.setTaskTargetGate(task.id, false));
  await assert.rejects(api.setTaskTurbo(task.id, true));
  const restored = change(external, { controlMode: "internal" });
  assert.equal(restored.form.turbo, true);
  assert.equal(restored.form.targetGateMode, "off");
  assert.deepEqual(restored.form.llmProfileIDs, ["42"]);
  assert.equal(createTaskSheetReducer(external, { type: "taskCreated" }).form.controlMode, "internal");
});

test("a goal or description cannot substitute for explicit target and scope", async () => {
  for (const key of ["goal", "scope", "target"]) {
    await assert.rejects(api.createExternalTask({ ...draft.form, description: "notes", [key]: "  " }));
  }
});

test("a queued instruction stays on its task without producing activity, workers, calls or nodes", async () => {
  const first = await api.createExternalTask(draft.form);
  const second = await api.createExternalTask(draft.form);
  const internal = await api.createTask({ description: "demo", goal: "demo", turbo: true });
  assert.equal(internal.control_mode, undefined);
  assert.equal(internal.turbo, true);
  await assert.rejects(api.queueExternalInstruction(internal.id, "notes"));
  await assert.rejects(api.queueExternalInstruction(first.id, "   "));
  const receipt = await api.queueExternalInstruction(first.id, "  Review & summarize  ");
  assert.equal(receipt.acked, false);
  assert.equal(receipt.text, "Review & summarize");
  const task = await api.task(first.id);
  const snapshot = await api.externalState(first.id);
  assert.deepEqual(snapshot.instructions, [receipt]);
  assert.deepEqual((await api.externalState(second.id)).instructions, []);
  assert.deepEqual(snapshot.intents, []);
  assert.deepEqual(snapshot.calls, []);
  assert.deepEqual((await api.externalActivity(first.id)).events, []);
  assert.deepEqual((await api.intentsPage(first.id)).items, []);
  assert.deepEqual((await api.activity(first.id)).items, []);
  assert.deepEqual(await api.explorationGraph(first.id), { nodes: [], edges: [] });
  assert.deepEqual(await api.taskCoverageGraph(first.id), { nodes: [], edges: [] });
  assert.deepEqual((await api.explorationNodes(first.id)).items, []);
  const html = renderToStaticMarkup(createElement(ExternalPanel, { task, snapshot }));
  assert.match(html, /Review &amp; summarize/);
  assert.match(html, /Instructions wait for an active harness loop/);
  assert.match(html, /Simulation only/);
  assert.doesNotMatch(html, /Issue token/);
  assert.match(html, /<textarea\b/);
  assert.doesNotMatch(html, /<textarea[^>]*\sdisabled=/);
  const terminal = renderToStaticMarkup(createElement(ExternalPanel, { snapshot, task: { ...task, status: "done" } }));
  assert.match(terminal, /<textarea[^>]*\sdisabled=/);
});
