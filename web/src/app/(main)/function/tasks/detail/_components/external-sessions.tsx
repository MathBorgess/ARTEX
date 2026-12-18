"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import { setVisibleInterval } from "@/lib/polling";
import type { ExternalCall, ExternalEvent, ExternalHarness, Task } from "@/lib/types";

import { ExternalCredential } from "./external-credential";

function reported(value?: string | boolean | number | null) {
  if (typeof value === "boolean") return value ? t("On") : t("Off");
  return String(value ?? "").trim() || t("unknown");
}

// A JSON null is an empty Go slice. An absent field has no reported state.
function records<T>(items?: T[] | null): T[] | undefined {
  if (items === null) return [];
  return items;
}

function binaryState(value: boolean, yes: string, no: string) {
  if (typeof value === "boolean") return value ? yes : no;
}

function Records({
  title,
  headers,
  rows,
}: {
  title: string;
  headers: string[];
  rows?: { id: number; cells: (string | number | boolean | undefined)[] }[];
}) {
  return (
    <section className="min-w-0 rounded-xl border p-4">
      <h3 className="mb-2 font-medium">{title}</h3>
      {rows?.length ? (
        <div className="max-h-72 overflow-auto">
          <table className="w-full text-left text-xs" aria-label={title}>
            <thead className="sticky top-0 bg-card text-muted-foreground">
              <tr>
                {headers.map((header) => (
                  <th key={header} className="py-2 pr-4 font-medium">
                    {header}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map(({ id, cells }) => (
                <tr key={id} className="border-t align-top">
                  {cells.map((cell, index) => (
                    <td key={headers[index]} className="wrap-anywhere max-w-lg whitespace-pre-wrap py-2 pr-4">
                      {reported(cell)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="text-muted-foreground text-xs">{rows ? t("No records yet.") : t("unknown")}</p>
      )}
    </section>
  );
}

function InstructionForm({ task, refresh, unavailable }: { task: Task; refresh: () => void; unavailable: boolean }) {
  const [text, setText] = React.useState("");
  const [pending, setPending] = React.useState(false);
  const [message, setMessage] = React.useState("");
  const disabled = unavailable || pending || ["done", "failed", "timeout"].includes(task.status);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (disabled || !text.trim()) return;
    setPending(true);
    setMessage("");
    try {
      const receipt = await api.queueExternalInstruction(task.id, text);
      setText("");
      setMessage(`${t("Queued")} #${receipt.instruction_id}`);
    } catch (error) {
      setMessage(
        error instanceof Error ? error.message : t("Request unconfirmed. Check the latest state before trying again."),
      );
    } finally {
      refresh();
      setPending(false);
    }
  }

  return (
    <form onSubmit={submit} className="grid gap-2 rounded-xl border p-4">
      <label htmlFor="external-instruction" className="font-medium">
        {t("Instruction")}
      </label>
      <p id="queue-note" className="text-muted-foreground text-xs">
        {t(
          "Instructions wait for an active harness loop. Connecting alone does not start it. There is no internal fallback.",
        )}
      </p>
      <textarea
        id="external-instruction"
        aria-describedby="queue-note queue-mode"
        className="min-h-20 rounded-lg border bg-transparent p-2 disabled:opacity-50"
        disabled={disabled}
        value={text}
        onChange={(event) => setText(event.target.value)}
      />
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span id="queue-mode" className="text-muted-foreground text-xs">
          {MOCK ? t("Simulation only. No execution.") : t("Use 1–1024 bytes of synthetic text. Never include secrets.")}
        </span>
        <button
          type="submit"
          disabled={disabled || !text.trim()}
          className="rounded-lg bg-primary px-3 py-2 font-medium text-primary-foreground text-xs disabled:opacity-50"
        >
          {t("Queue instruction")}
        </button>
      </div>
      <span role="status" className="text-xs">
        {message}
      </span>
    </form>
  );
}

function PendingCall({
  id,
  call,
  target,
  refresh,
}: {
  id: string;
  call: ExternalCall;
  target?: string;
  refresh: (error?: string) => void;
}) {
  const [busy, setBusy] = React.useState(false);
  async function decide(decision: "approve" | "deny") {
    if (busy) return;
    setBusy(true);
    try {
      await api.decideExternalCall(id, call.call_id, decision);
      // 202 means checking. Only the next broker snapshot can establish success.
      refresh();
    } catch (error) {
      refresh((error as Error).message);
    }
  }

  return (
    <section className="wrap-anywhere grid gap-2 rounded-xl border p-4 text-sm">
      <h3 className="font-medium">
        {t("Pending approval")} · {call.tool} #{call.call_id}
      </h3>
      <p className="text-muted-foreground text-xs">
        {t("Target")} {reported(target)} · {t("Worker")} #{call.worker_id} · {t("Intent")} #{call.intent_id} ·{" "}
        {t("Expires at")} {call.expires_at}
      </p>
      <pre className="whitespace-pre-wrap rounded-lg bg-muted p-2 text-xs">
        {JSON.stringify(call.arguments, null, 2)}
      </pre>
      <div className="flex gap-2">
        <Button
          size="sm"
          disabled={busy || !target || call.tool !== "echo" || !call.arguments?.message}
          onClick={() => void decide("approve")}
        >
          {t("Approve")}
        </Button>
        <Button size="sm" variant="destructive" disabled={busy} onClick={() => void decide("deny")}>
          {t("Deny")}
        </Button>
      </div>
    </section>
  );
}

type PanelProps = {
  task: Task;
  snapshot?: ExternalHarness;
  activity?: ExternalEvent[];
  refresh: (error?: string) => void;
};

export function ExternalPanel({ task, snapshot, activity, refresh }: PanelProps) {
  const controller = snapshot?.controller;
  const fields = [
    [t("External harness"), reported(controller?.harness)],
    [t("Version"), reported(controller?.version)],
    [t("Controller ID"), reported(snapshot?.controller_id || undefined)],
    [t("Valid lease"), reported(snapshot?.lease_valid)],
    [t("Expires at"), reported(snapshot?.lease_epoch ? snapshot.expires_at : undefined)],
    [t("Task active"), reported(snapshot?.active)],
    [t("Connected"), reported(controller?.connected)],
    [t("Active loop"), reported(controller?.loop_active)],
    [t("Session ID"), reported(controller?.session_id)],
    [t("Reported model"), reported(controller?.model)],
    [t("Access source"), reported(controller?.model_source)],
    [t("Authorized scope"), reported(snapshot?.lease_valid === false ? undefined : snapshot?.scope?.join(", "))],
    [t("Calls remaining"), reported(snapshot?.calls_remaining)],
    [t("Network target gate"), reported(task.target_gate)],
    [t("Turbo"), reported(task.turbo)],
    ["Sandbox", reported(task.sandbox_required ? t("Required") : undefined)],
  ];
  const intents = records(snapshot?.intents);
  const calls = records(snapshot?.calls);
  const instructions = records(snapshot?.instructions);
  return (
    <div className="grid min-w-0 gap-4 text-sm">
      {(calls ?? [])
        .filter((c) => c.status === "pending_approval")
        .map((call) => (
          <PendingCall
            key={call.call_id}
            id={task.id}
            call={call}
            target={intents?.find((i) => i.intent_id === call.intent_id && i.worker_id === call.worker_id)?.target}
            refresh={refresh}
          />
        ))}
      <div className="grid gap-4 xl:grid-cols-[3fr_2fr]">
        <section className="min-w-0 rounded-xl border p-4">
          <h2 className="mb-3 font-medium">{t("External harness")}</h2>
          <dl className="grid grid-cols-2 gap-3 md:grid-cols-3">
            {fields.map(([label, value]) => (
              <div key={label}>
                <dt className="text-muted-foreground text-xs">{label}</dt>
                <dd className="wrap-anywhere">{value}</dd>
              </div>
            ))}
          </dl>
        </section>
        <div className="grid min-w-0 gap-4">
          {!MOCK && <ExternalCredential key={task.id} id={task.id} state={snapshot} refresh={refresh} />}
          <InstructionForm task={task} refresh={refresh} unavailable={!snapshot} />
        </div>
      </div>
      <Records
        title={t("Instruction queue")}
        headers={["ID", t("State"), t("Instruction")]}
        rows={instructions?.map((m) => ({
          id: m.instruction_id,
          cells: [m.instruction_id, binaryState(m.acked, t("Acknowledged"), t("Waiting for harness")), m.text],
        }))}
      />
      <Records
        title={t("Workers")}
        headers={[t("Worker"), t("State"), t("Intent"), t("Session ID"), t("Reported model")]}
        rows={intents?.flatMap((i) =>
          i.worker_id
            ? [
                {
                  id: i.worker_id,
                  cells: [
                    i.worker_id,
                    binaryState(i.closed, t("Closed"), t("Open")),
                    i.intent_id,
                    i.session_id,
                    i.model,
                  ],
                },
              ]
            : [],
        )}
      />
      <Records
        title={t("Calls")}
        headers={[
          "ID",
          t("State"),
          t("Tool"),
          t("Worker"),
          t("Intent"),
          t("Arguments"),
          t("Actions"),
          t("Account"),
          t("Untrusted output"),
          t("Evidence"),
        ]}
        rows={calls
          ?.slice()
          .reverse()
          .map((c) => ({
            id: c.call_id,
            cells: [
              c.call_id,
              c.status,
              c.tool,
              c.worker_id,
              c.intent_id,
              JSON.stringify(c.arguments),
              c.decision,
              c.operator,
              c.result?.message,
              c.evidence_id,
            ],
          }))}
      />
      <Records
        title={t("Intents")}
        headers={["ID", t("Target"), t("Description"), t("Session ID"), t("Source")]}
        rows={intents?.map((i) => ({
          id: i.intent_id,
          cells: [i.intent_id, i.target, i.purpose, i.session_id, i.source_id],
        }))}
      />
      <Records
        title={t("Activity feed")}
        headers={[
          "ID",
          t("Time"),
          t("State"),
          t("Controller ID"),
          t("Session ID"),
          t("Reported model"),
          t("Worker"),
          t("Intent"),
          t("Calls"),
          t("Instruction"),
          t("Evidence"),
        ]}
        rows={activity
          ?.slice()
          .reverse()
          .map((e) => ({
            id: e.cursor,
            cells: [
              e.cursor,
              e.at,
              e.kind,
              e.controller_id,
              e.session_id,
              e.reported_model,
              e.worker_id,
              e.intent_id,
              e.call_id,
              e.instruction_id,
              e.evidence_id,
            ],
          }))}
      />
    </div>
  );
}

// TaskDetail is keyed by task ID. Restart reads after a write so a slower,
// pre-decision poll cannot restore stale approval controls.
export function ExternalSessions({ task, stale }: { task: Task; stale?: boolean }) {
  const [snapshot, setSnapshot] = React.useState<ExternalHarness>();
  const [activity, setActivity] = React.useState<ExternalEvent[]>();
  const [loadError, setLoadError] = React.useState("");
  const [actionError, setActionError] = React.useState("");
  const reload = React.useRef<() => void>(undefined);

  function refresh(error = "") {
    setSnapshot(undefined);
    setActionError(error);
    reload.current?.();
  }

  React.useEffect(() => {
    let cursor = 0;
    let events: ExternalEvent[] = [];
    let pending: AbortController | undefined;
    async function load() {
      if (pending) return;
      pending = new AbortController();
      const { signal } = pending;
      try {
        const state = await api.externalState(task.id, signal);
        if (signal.aborted) return;
        setSnapshot(state);
        setLoadError("");
      } catch (error) {
        if (signal.aborted) return;
        setSnapshot(undefined);
        setActivity(undefined);
        setLoadError(t("Load failed: {error}", { error: (error as Error).message }));
        pending = undefined;
        return;
      }
      try {
        // Catch up a bounded ledger one page at a time, then poll just the delta.
        while (!signal.aborted) {
          const page = await api.externalActivity(task.id, cursor, signal);
          if (signal.aborted) return;
          const batch = page.events ?? [];
          if (page.next_cursor <= cursor) break;
          cursor = page.next_cursor;
          events = [...events, ...batch].slice(-100);
          if (batch.length < 100) break;
        }
        setActivity(events);
      } catch {
        if (!signal.aborted) setActivity(undefined);
      } finally {
        if (!signal.aborted) pending = undefined;
      }
    }
    reload.current = () => {
      pending?.abort();
      pending = undefined;
      void load();
    };
    void load();
    const stop = setVisibleInterval(load, 5000);
    return () => {
      reload.current = undefined;
      pending?.abort();
      stop();
    };
  }, [task.id]);

  return (
    <>
      {loadError && (
        <p role="alert" className="mb-3 text-destructive">
          {loadError}
        </p>
      )}
      {actionError && (
        <p role="alert" className="mb-3 text-destructive">
          {actionError}
        </p>
      )}
      <ExternalPanel
        task={task}
        snapshot={stale ? undefined : snapshot}
        activity={stale || !snapshot ? undefined : activity}
        refresh={refresh}
      />
    </>
  );
}
