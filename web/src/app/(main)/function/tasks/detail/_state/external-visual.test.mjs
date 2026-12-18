import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "0";
const { ExternalSessions } = await import("../_components/external-sessions.tsx");
const { ExternalVisual } = await import("../_components/external-visual.tsx");
const { eventReferences, executionGraph } = await import("./external-visual.ts");
const { readExternalActivity, readExternalLedger } = await import("./use-external-ledger.ts");

const intent = {
  controller_id: 12,
  intent_id: 12,
  source_id: 789,
  target: "fixture.invalid",
  purpose: "<b>worker #99</b>",
  closed: true,
  worker_id: 34,
};
const call = {
  controller_id: 12,
  worker_id: 34,
  intent_id: 12,
  call_id: 56,
  tool: "echo",
  status: "succeeded",
  decision: "approve",
  operator: "48",
  evidence_id: "sha256:fixture",
  arguments: { message: "private input" },
  result: { message: "private output" },
  request_key: "private-key",
};
const snapshot = {
  controller_id: 12,
  intents: [intent],
  calls: [call],
  instructions: [{ instruction_id: 1, text: "create worker 789" }],
  token: "artex_ext_hidden",
  authorization: "Bearer hidden",
};
const activity = [
  { kind: "attached" },
  { kind: "enqueued", instruction_id: 1 },
  { kind: "intent_created", intent_id: 12 },
  { kind: "worker_opened", intent_id: 12, worker_id: 34 },
  ...["pending_approval", "checking", "running", "succeeded"].map((kind) => ({
    kind,
    intent_id: 12,
    worker_id: 34,
    call_id: 56,
    tool: "echo",
    ...(kind !== "pending_approval" && { operator: "48" }),
    ...(kind === "succeeded" && { evidence_id: "sha256:fixture" }),
  })),
].map((event, i) => ({
  ...event,
  cursor: i + 1,
  controller_id: 12,
  session_id: "session-123",
  at: "2030-01-01T00:00:00Z",
  secret: "Bearer hidden",
}));

function render(view, props = {}) {
  return renderToStaticMarkup(createElement(ExternalVisual, { view, snapshot, activity, ...props }));
}

test("MCP typed IDs survive duplicate numbers and repeated events, with no nodes inferred from prose", () => {
  assert.deepEqual(
    eventReferences(activity[1]).map((ref) => ref.key),
    ["controller12", "instruction1"],
  );
  assert.deepEqual(
    eventReferences(activity[7]).map((ref) => ref.key),
    ["controller12", "intent12", "worker34", "call56"],
  );
  const [controller] = executionGraph(snapshot, activity);
  assert.equal(controller.key, "controller12");
  assert.equal(controller.children[0].key, "instruction1");
  assert.equal(controller.children[0].lastEvent.cursor, 2);
  const branch = controller.children[1];
  assert.equal(branch.key, "intent12");
  assert.equal(branch.children[0].key, "worker34");
  const calls = branch.children[0].children;
  assert.equal(calls.length, 1);
  assert.equal(calls[0].key, "call56");
  assert.equal(calls[0].lastEvent.cursor, 8);
  assert.equal(calls[0].decision, "approve");
  assert.equal(calls[0].evidence, "sha256:fixture");
  assert.deepEqual(
    executionGraph({ instructions: snapshot.instructions, intents: null, calls: null }, [
      { cursor: 1, kind: "opening worker 99", worker_id: 0, intent_id: -1, call_id: Number.MAX_SAFE_INTEGER + 1 },
    ]),
    [],
  );
});

test("both views render live state without an exploration graph, exposing neither raw payloads nor task secrets", () => {
  for (const view of ["graph", "broadcast"]) {
    const html = render(view);
    for (const text of [
      'data-node="intent12"',
      'data-node="worker34"',
      'data-node="call56"',
      'data-node="instruction1"',
      'data-event="e8"',
      "fixture.invalid",
      "&lt;b&gt;worker #99&lt;/b&gt;",
      "Closed",
      "echo",
      "succeeded",
      "Approval decision",
      "approve",
      "Account #48",
      "sha256:fixture",
      "cursor 8 / 8",
      "Instruction #1",
    ])
      assert.ok(html.includes(text), text);
    assert.doesNotMatch(html, /<b>|worker99|intent789|private|Bearer|artex_ext_|create worker|Issue token|>Approve</);
    assert.ok(html.indexOf('data-event="e8"') < html.indexOf('data-event="e7"'));
    assert.equal(html.indexOf('data-event="e8"') < html.indexOf('data-node="call56"'), view === "broadcast");
  }
  assert.match(render("broadcast"), /session-123/);
});

test("the state decision is independent of the outcome, including accepted checks, later denials and unknown effects", () => {
  for (const status of ["checking", "denied", "unknown"]) {
    const html = render("graph", {
      activity: [],
      snapshot: { ...snapshot, calls: [{ ...call, status, evidence_id: undefined, http_status: 202 }] },
    });
    assert.match(html, /approve/);
    assert.ok(html.includes(status));
    assert.doesNotMatch(html, /succeeded|completed|sha256:fixture|data-event=/i);
  }
});

test("pinning a cursor replays only event facts through that point even after later snapshots arrive", () => {
  assert.doesNotMatch(render("graph", { cursor: 1 }), /data-node="instruction1"/);
  assert.match(render("graph", { cursor: 2 }), /data-node="instruction1"/);
  const before = render("graph", { cursor: 3 });
  assert.match(before, /intent12/);
  assert.doesNotMatch(before, /worker34|call56|worker_opened|Closed|approve|sha256:fixture/);
  const checking = render("broadcast", { cursor: 6 });
  assert.match(checking, /cursor 6 \/ 8/);
  assert.match(checking, /checking/);
  assert.doesNotMatch(checking, /running|succeeded|approve|sha256:fixture|data-event="e7"/);
  const end = render("graph", { cursor: 8 });
  assert.match(end, /sha256:fixture/);
  assert.doesNotMatch(end, /Approval decision|Closed/);
});

test("empty, failed and activity-only reads stay distinct", () => {
  const empty = { intents: null, calls: null };
  assert.match(render("graph", { snapshot: empty, activity: [] }), /No records yet/);
  assert.match(render("graph", { snapshot: empty }), /data-node="call56"/);
  const partial = render("graph", { failed: "activity", activity: undefined });
  assert.match(partial, /Failed to load/);
  assert.match(partial, /data-node="call56"/);
  assert.doesNotMatch(partial, /No activity records/);
  const pinned = render("graph", { cursor: 6, failed: "activity", activity: undefined });
  assert.match(pinned, /Failed to load/);
  assert.doesNotMatch(pinned, /No records yet|sha256:fixture/);
  assert.doesNotMatch(render("broadcast", { stale: true }), /call56|succeeded/);
});

function page(start, length) {
  return {
    events: Array.from({ length }, (_, i) => ({ cursor: start + i + 1, kind: "issued" })),
    next_cursor: start + length,
  };
}

test("full pages drain through an empty tail, poll only deltas and allow replay outside the latest 100", async (context) => {
  const signal = new AbortController().signal;
  const responses = [page(0, 100), page(100, 100), { events: null, next_cursor: 200 }, page(200, 2), page(202, 0)];
  const fetch = context.mock.method(globalThis, "fetch", async () => Response.json(responses.shift()));
  const first = await readExternalActivity("17", [], signal);
  assert.equal(first.length, 200);
  const second = await readExternalActivity("17", first, signal);
  assert.equal(second.length, 202);
  assert.equal(await readExternalActivity("17", second, signal), second);
  assert.deepEqual(
    fetch.mock.calls.map(({ arguments: [url] }) => url),
    [0, 100, 200, 200, 202].map((cursor) => `/api/tasks/17/external/activity?cursor=${cursor}&limit=100`),
  );
  for (const {
    arguments: [, init],
  } of fetch.mock.calls) {
    assert.equal(init.cache, "no-store");
    assert.equal(init.signal, signal);
    assert.equal(init.method ?? "GET", "GET");
    assert.equal(init.headers.Authorization, undefined);
  }
  const live = render("broadcast", { activity: second });
  assert.match(live, /data-event="e202"/);
  assert.doesNotMatch(live, /data-event="e177"/);
  const replay = render("broadcast", { activity: second, cursor: 25 });
  assert.match(replay, /data-event="e1"/);
  assert.doesNotMatch(replay, /data-event="e26"/);
});

test("bad pages, retried reads and aborts never advance or corrupt the committed cursor", async (context) => {
  const history = page(0, 2).events;
  const controller = new AbortController();
  const fetch = context.mock.method(globalThis, "fetch");
  for (const invalid of [
    { events: null, next_cursor: 3 },
    { next_cursor: 2 },
    { events: [{ cursor: 3 }], next_cursor: 2 },
    { events: [{ cursor: 2 }, { cursor: 3 }], next_cursor: 4 },
    { events: [{ cursor: 4 }, { cursor: 3 }], next_cursor: 4 },
    page(2, 101),
  ]) {
    fetch.mock.mockImplementation(async () => Response.json(invalid));
    await assert.rejects(readExternalActivity("17", history, controller.signal), /Invalid external activity/);
  }
  fetch.mock.mockImplementation(async () => Response.json(page(2, 100)));
  await assert.rejects(readExternalActivity("17", history, controller.signal), /Invalid external activity/);
  assert.deepEqual(history, page(0, 2).events);
  fetch.mock.mockImplementation(async () => Response.json(page(2, 1)));
  const resumed = await readExternalActivity("17", history, controller.signal);
  assert.deepEqual(resumed, page(0, 3).events);
  fetch.mock.mockImplementation(async () => {
    controller.abort();
    return Response.json(page(3, 100));
  });
  await assert.rejects(readExternalActivity("17", resumed, controller.signal), { name: "AbortError" });
  assert.deepEqual(resumed, page(0, 3).events);
});

test("a poll reads state after activity and never substitutes raw errors or credentials for missing data", async (context) => {
  const root = "/api/tasks/17/external";
  const signal = new AbortController().signal;
  const fetch = context.mock.method(globalThis, "fetch", async (url) =>
    Response.json(url.endsWith("/state") ? snapshot : { events: activity, next_cursor: 8 }),
  );
  const ledger = await readExternalLedger("17", [], signal);
  assert.deepEqual(ledger, { snapshot, activity });
  const sessions = renderToStaticMarkup(
    createElement(ExternalSessions, { ...ledger, task: { id: "17", control_mode: "external" } }),
  );
  for (const html of [sessions, render("graph", ledger), render("broadcast", ledger)]) {
    for (const field of ["12", "34", "56", "echo", "checking", "succeeded", "approve", "sha256:fixture"]) {
      assert.ok(html.includes(field), field);
    }
  }
  assert.deepEqual(
    fetch.mock.calls.map((c) => c.arguments[0]),
    [`${root}/activity?cursor=0&limit=100`, `${root}/state`],
  );
  fetch.mock.mockImplementation(async (url) =>
    url.endsWith("/state") ? Response.json(snapshot) : Response.json({ error: "private" }, { status: 503 }),
  );
  assert.deepEqual(await readExternalLedger("17", activity, signal), { snapshot, failed: "activity" });
  fetch.mock.mockImplementation(async (url) =>
    url.endsWith("/state")
      ? Response.json({ error: "operator session required" }, { status: 403 })
      : Response.json(page(8, 0)),
  );
  await assert.rejects(readExternalLedger("17", activity, signal), { status: 403 });
  assert.equal(fetch.mock.callCount(), 6);
  fetch.mock.mockImplementation(async () => Response.json({ error: "operator session required" }, { status: 403 }));
  await assert.rejects(readExternalLedger("17", activity, signal), { status: 403 });
  assert.equal(fetch.mock.callCount(), 7);
});
