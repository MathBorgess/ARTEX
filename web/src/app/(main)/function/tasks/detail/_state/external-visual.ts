import type { ExternalEvent, ExternalHarness } from "@/lib/types";

type Entity = "controller" | "intent" | "worker" | "call" | "instruction";
type Reference = { key: string; kind: Entity; id: number };
export type ExecutionNode = Reference & {
  children: ExecutionNode[];
  target?: string;
  purpose?: string;
  tool?: string;
  status?: string;
  closed?: boolean;
  decision?: string;
  operator?: string;
  evidence?: string;
  lastEvent?: { cursor: number; kind: string };
};

// Match visual_state's typed IDs. Only explicit broker identifiers can make
// a node or an edge, including when the activity is ahead of the snapshot.
function reference(kind: Entity, id?: number): Reference | undefined {
  if (id && Number.isSafeInteger(id) && id > 0) return { key: kind + id, kind, id };
}

export function eventReferences(event: ExternalEvent) {
  return [
    reference("controller", event.controller_id),
    reference("intent", event.intent_id),
    reference("worker", event.worker_id),
    reference("call", event.call_id),
    reference("instruction", event.instruction_id),
  ].filter((ref) => ref !== undefined);
}

export function executionGraph(snapshot: ExternalHarness | undefined, events: ExternalEvent[], cursor?: number) {
  const nodes = new Map<string, ExecutionNode>();
  const parents = new Map<string, string>();
  function record(ref: Reference | undefined, parent?: Reference) {
    if (!ref) return;
    let node = nodes.get(ref.key);
    if (!node) {
      node = { ...ref, children: [] };
      nodes.set(ref.key, node);
    }
    if (parent) parents.set(ref.key, parent.key);
    return node;
  }

  // Replay has no historical snapshots. Show only recorded event facts up to
  // this cursor. A later decision or evidence must not appear on an earlier call.
  for (const event of events) {
    if (cursor !== undefined && event.cursor > cursor) break;
    const controller = record(reference("controller", event.controller_id));
    const intent = record(reference("intent", event.intent_id), controller);
    const worker = record(reference("worker", event.worker_id), intent);
    const call = record(reference("call", event.call_id), worker);
    const instruction = record(reference("instruction", event.instruction_id), controller);
    if (call) {
      call.tool = event.tool ?? call.tool;
      call.evidence = event.evidence_id ?? call.evidence;
      call.operator = event.operator ?? call.operator;
    }
    for (const node of [controller, intent, worker, call, instruction]) {
      if (node) node.lastEvent = { cursor: event.cursor, kind: event.kind };
    }
  }

  if (cursor === undefined && snapshot) {
    record(reference("controller", snapshot.controller_id));
    for (const item of snapshot.intents ?? []) {
      const controller = record(reference("controller", item.controller_id));
      const intent = record(reference("intent", item.intent_id), controller);
      if (!intent) continue;
      intent.target = item.target;
      intent.purpose = item.purpose;
      intent.closed = item.closed;
      const worker = record(reference("worker", item.worker_id), intent);
      if (worker) worker.closed = item.closed;
    }
    for (const item of snapshot.calls ?? []) {
      const controller = record(reference("controller", item.controller_id));
      const intent = record(reference("intent", item.intent_id), controller);
      const worker = record(reference("worker", item.worker_id), intent);
      const call = record(reference("call", item.call_id), worker);
      if (!call) continue;
      call.tool = item.tool;
      call.status = item.status;
      call.decision = item.decision;
      call.operator = item.operator;
      call.evidence = item.evidence_id ?? call.evidence;
    }
  }

  const roots: ExecutionNode[] = [];
  for (const node of nodes.values()) {
    const parent = parents.get(node.key);
    const children = parent ? nodes.get(parent)?.children : undefined;
    (children ?? roots).push(node);
  }
  return roots;
}
