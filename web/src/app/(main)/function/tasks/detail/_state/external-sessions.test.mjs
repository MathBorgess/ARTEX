import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "0";
const { api } = await import("@/lib/api");
const { ExternalSessions } = await import("../_components/external-sessions.tsx");

const render = (task) => renderToStaticMarkup(createElement(ExternalSessions, { task }));

test("Sessions displays reported IDs and distinguishes the connection from the active loop", async (context) => {
  const fetch = context.mock.method(globalThis, "fetch", async () =>
    Response.json({
      id: "fixture/7",
      control_mode: "external",
      status: "running",
      external: {
        controller: {
          connected: true,
          loop_active: false,
          harness: "Demo client",
          session_id: "controller-session",
          model: "reported-model",
          access_source: "client account",
        },
        workers: [{ id: "worker-1", intent_id: "intent-4", state: "paused", session_id: "sub-session" }],
        calls: [{ id: "call-8", worker_id: "worker-1", intent_id: "intent-4", state: "pending", evidence_id: "ev-1" }],
        instructions: [{ id: "msg-2", state: "acknowledged", text: "<script>demo</script>" }],
      },
    }),
  );
  const task = await api.task("fixture/7");
  const html = render(task);
  for (const value of [
    "Demo client",
    "controller-session",
    "reported-model",
    "client account",
    "worker-1",
    "sub-session",
    "intent-4",
    "paused",
    "call-8",
    "pending",
    "ev-1",
    "msg-2",
    "acknowledged",
    "&lt;script&gt;",
  ])
    assert.ok(html.includes(value), value);
  assert.match(html, /Connected<\/dt><dd[^>]*>On</);
  assert.match(html, /Active loop<\/dt><dd[^>]*>Off</);
  assert.match(html, /<textarea[^>]*\sdisabled=/);
  await assert.rejects(api.queueDemoInstruction(task.id, "test"));
  await assert.rejects(api.createExternalDemo({ target: "fixture", scope: "fixture", goal: "observe" }));
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(fetch.mock.calls[0].arguments[0], "/api/tasks/fixture%2F7");
});

test("an absent snapshot stays unknown, even with an active task and an internal profile", () => {
  const html = render({
    id: "fixture",
    control_mode: "external",
    status: "running",
    active: true,
    llm_profile_id: 1234,
  });
  for (const label of [
    "Connected",
    "Active loop",
    "External harness",
    "Reported model",
    "Session ID",
    "Access source",
  ]) {
    assert.match(html, new RegExp(`${label}</dt><dd[^>]*>unknown</dd>`));
  }
  assert.doesNotMatch(html, /1234|No records yet/);
});

test("a failed refresh stops presenting a previous connection as current", () => {
  const task = {
    id: "fixture",
    control_mode: "external",
    external: { controller: { harness: "Old session", connected: true, loop_active: true } },
  };
  const html = renderToStaticMarkup(createElement(ExternalSessions, { task, stale: true }));
  assert.doesNotMatch(html, /Old session/);
  assert.match(html, /Connected<\/dt><dd[^>]*>unknown</);
  assert.match(html, /Active loop<\/dt><dd[^>]*>unknown</);
});
