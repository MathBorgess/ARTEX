import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "0";
const { api } = await import("@/lib/api");
const { ExternalPanel, ExternalSessions } = await import("../_components/external-sessions.tsx");

const task = {
  id: "17",
  control_mode: "external",
  status: "created",
  target_gate: true,
  turbo: false,
  sandbox_required: true,
};
const root = "/api/tasks/17/external";
const render = (snapshot, activity) => renderToStaticMarkup(createElement(ExternalPanel, { task, snapshot, activity }));
const call = {
  call_id: 456,
  intent_id: 123,
  worker_id: 234,
  controller_id: 345,
  tool: "echo",
  arguments: { message: "<script>fixture</script>" },
  status: "pending_approval",
  expires_at: "2030-01-01T00:00:00Z",
};
const state = {
  active: true,
  lease_valid: true,
  lease_epoch: 1,
  controller_id: 345,
  scope: ["lab.invalid"],
  controller: {
    harness: "Demo",
    session_id: "controller-session",
    model: "reported-model",
    model_source: "client-account",
  },
  intents: [
    {
      intent_id: 123,
      worker_id: 234,
      session_id: "worker-session",
      closed: false,
      target: "lab.invalid",
      purpose: "review",
    },
  ],
  calls: [call],
  instructions: [{ instruction_id: 567, text: "queued fixture", acked: false }],
};

test("live creation uses only explicit exact grants and leaves internal settings behind", async (context) => {
  const fetch = context.mock.method(globalThis, "fetch", async (url) =>
    url === "/api/external/capabilities"
      ? Response.json({ control_mode: "external", broker_protocol: 1 })
      : Response.json(task, { status: 201 }),
  );
  const draft = {
    target: " Lab.invalid ",
    scope: "lab.invalid\n192.0.2.1\nLAB.INVALID",
    name: " Example ",
    taskMode: "coverage",
    coverageEnabled: true,
    coverageProfile: "web_api",
    goal: "Review the lab.invalid offline fixture and record whether the expected label is present.",
    targetGateMode: "off",
    turbo: true,
    llmProfileIDs: ["4"],
    seedFirstIntent: true,
    companyIDs: [3],
    credentials: [{ password: "hidden" }],
    interceptRules: [{ action: "allow", pattern: "other.invalid" }],
  };
  for (const scope of [
    "",
    "other.invalid",
    "Review the fixture",
    "lab.invalid\n*.invalid",
    "lab.invalid\nhttps://lab.invalid/path",
  ]) {
    await assert.rejects(api.createExternalTask({ ...draft, scope }));
  }
  assert.deepEqual(await api.createExternalTask(draft), task);
  assert.equal(fetch.mock.callCount(), 2);
  assert.equal(fetch.mock.calls[0].arguments[0], "/api/external/capabilities");
  const [url, init] = fetch.mock.calls[1].arguments;
  assert.equal(url, "/api/tasks");
  assert.equal(init.method, "POST");
  assert.deepEqual(JSON.parse(init.body), {
    control_mode: "external",
    description: "lab.invalid",
    name: "Example",
    goal: draft.goal,
    target_gate: true,
    turbo: false,
    seed_first_intent: false,
    task_mode: "coverage",
    coverage_enabled: true,
    coverage_profile: "web_api",
    intercept_rules: [
      { enabled: true, action: "allow", kind: "exact_domain", pattern: "lab.invalid" },
      { enabled: true, action: "allow", kind: "exact_ip", pattern: "192.0.2.1" },
    ],
  });
});

test("an old server cannot receive external task creation", async (context) => {
  const fetch = context.mock.method(globalThis, "fetch", async () => Response.json({ error: "not found" }, { status: 404 }));
  await assert.rejects(api.createExternalTask({ target: "lab.invalid", scope: "lab.invalid", goal: "review", name: "Demo", taskMode: "pentest", coverageEnabled: false, coverageProfile: "web_api" }));
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(fetch.mock.calls[0].arguments[0], "/api/external/capabilities");
});

test("the live ledger feeds Sessions without inventing a connection or an active inference loop", async (context) => {
  const event = { cursor: 7, kind: "worker_opened", worker_id: 234, intent_id: 123, controller_id: 345 };
  const fetch = context.mock.method(globalThis, "fetch", async (url) =>
    Response.json(url.endsWith("/state") ? state : { events: [event], next_cursor: 7 }),
  );
  const snapshot = await api.externalState(task.id);
  const page = await api.externalActivity(task.id, 6);
  assert.equal(page.next_cursor, 7);
  assert.deepEqual(
    fetch.mock.calls.map((c) => c.arguments[0]),
    [`${root}/state`, `${root}/activity?cursor=6&limit=100`],
  );
  const html = render(snapshot, page.events);
  for (const value of [
    "Demo",
    "controller-session",
    "reported-model",
    "client-account",
    "worker-session",
    "lab.invalid",
    "worker_opened",
    "pending_approval",
    "456",
    "123",
    "234",
    "345",
    "567",
    "Waiting for harness",
    "&lt;script&gt;",
    "Approve",
    "Deny",
    "ARTEX_EXTERNAL_TOKEN",
    "Rotate token",
    "Revoke token",
  ]) {
    assert.ok(html.includes(value), value);
  }
  assert.match(html, /Valid lease<\/dt><dd[^>]*>On</);
  assert.match(html, /Connected<\/dt><dd[^>]*>unknown</);
  assert.match(html, /Active loop<\/dt><dd[^>]*>unknown</);
  assert.doesNotMatch(html, /<script>|<textarea[^>]*\sdisabled=|Simulation only/);
});

test("instructions use UTF-8 limits and stay queued until acknowledged", async (context) => {
  const fetch = context.mock.method(globalThis, "fetch", async (_, init) =>
    Response.json({ instruction_id: 1, cursor: 1, text: JSON.parse(init.body).text, acked: false }),
  );
  await assert.rejects(api.queueExternalInstruction(task.id, "  "));
  await assert.rejects(api.queueExternalInstruction(task.id, "artex_ext_fixture"));
  await assert.rejects(api.queueExternalInstruction(task.id, "é".repeat(513)));
  const queued = await api.queueExternalInstruction(task.id, "  synthetic  ");
  assert.equal(fetch.mock.callCount(), 1);
  const [url, init] = fetch.mock.calls[0].arguments;
  assert.equal(url, `${root}/instructions`);
  assert.equal(init.method, "POST");
  assert.deepEqual(JSON.parse(init.body), { text: "synthetic" });
  const html = render({
    ...state,
    instructions: [{ ...queued, acked: true }],
    controller: { connected: true, loop_active: false },
  });
  assert.match(html, /Acknowledged/);
  assert.match(html, /Connected<\/dt><dd[^>]*>On</);
  assert.match(html, /Active loop<\/dt><dd[^>]*>Off</);
  assert.doesNotMatch(html, /Waiting for harness/);
});

test("approval is only checking at 202, denial is final and an uncertain decision is never retried", async (context) => {
  const fetch = context.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, `${root}/calls/456/decision`);
    assert.equal(init.method, "POST");
    const { decision } = JSON.parse(init.body);
    assert.deepEqual(JSON.parse(init.body), { decision });
    const approve = decision === "approve";
    return Response.json({ ...call, status: approve ? "checking" : "denied" }, { status: approve ? 202 : 200 });
  });
  for (const [decision, status] of [
    ["approve", "checking"],
    ["deny", "denied"],
  ]) {
    const receipt = await api.decideExternalCall("17", 456, decision);
    assert.equal(receipt.status, status);
    const html = render({ ...state, calls: [receipt] });
    assert.ok(html.includes(status));
    assert.doesNotMatch(html, />Approve<|>Deny<|succeeded/);
  }
  fetch.mock.mockImplementation(async () => {
    throw new Error("lost receipt");
  });
  await assert.rejects(api.decideExternalCall("17", 456, "approve"), /lost receipt/);
  assert.equal(fetch.mock.callCount(), 3);
});

test("closed contexts, unknown effects and escaped results are read-only", () => {
  const html = render({
    ...state,
    intents: [{ ...state.intents[0], closed: true }],
    calls: [
      { ...call, status: "unknown" },
      {
        ...call,
        call_id: 457,
        status: "succeeded",
        evidence_id: "ev-1",
        result: { message: "<img src=x>", untrusted: true },
      },
    ],
  });
  assert.match(html, /Closed/);
  assert.match(html, /ev-1/);
  assert.match(html, /&lt;img src=x&gt;/);
  assert.doesNotMatch(html, />Approve<|>Deny<|<img src=x/);
});

test("a missing snapshot is unknown while null ledger slices are empty", () => {
  const html = renderToStaticMarkup(
    createElement(ExternalSessions, {
      task: { ...task, active: true, llm_profile_id: 1234, external: state },
      stale: true,
    }),
  );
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
  assert.doesNotMatch(html, /1234|No records yet|controller-session|>Approve</);
  assert.match(html, /<textarea[^>]*\sdisabled=/);
  const empty = render(
    {
      active: true,
      controller: {},
      lease_valid: false,
      controller_id: 0,
      lease_epoch: 0,
      expires_at: "0001-01-01T00:00:00Z",
      intents: null,
      calls: null,
      instructions: null,
    },
    [],
  );
  assert.match(empty, /No records yet/);
  assert.match(empty, /Issue token/);
  assert.doesNotMatch(empty, /0001-01-01/);
});

test("a rejected operator session does not fall back to a demo or controller credential", async (context) => {
  const fetch = context.mock.method(globalThis, "fetch", async () =>
    Response.json({ error: "operator session required" }, { status: 403 }),
  );
  await assert.rejects(api.issueExternalCredential(task.id), { status: 403, message: "operator session required" });
  assert.equal(fetch.mock.callCount(), 1);
});

test("missing state fields remain unknown, including worker status and acknowledgement", () => {
  const html = render({
    intents: [{ intent_id: 1, worker_id: 2 }],
    instructions: [{ instruction_id: 3, text: "partial" }],
  });
  assert.doesNotMatch(html, />Open<|>Closed<|>Acknowledged<|>Waiting for harness<|No records yet/);
});
