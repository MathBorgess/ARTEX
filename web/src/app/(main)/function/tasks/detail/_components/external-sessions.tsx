"use client";

import * as React from "react";

import { t } from "@/i18n";
import { mergeActivities } from "@/lib/activity-merge";
import { api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import { setVisibleInterval } from "@/lib/polling";
import type { Activity, Task } from "@/lib/types";

function reported(value?: string | boolean | null) {
  if (typeof value === "boolean") return value ? t("On") : t("Off");
  return String(value ?? "").trim() || t("unknown");
}

function Records({
  title,
  headers,
  rows,
}: {
  title: string;
  headers: string[];
  rows?: { id: string; cells: (string | undefined)[] }[];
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
                    <td key={headers[index]} className="max-w-lg py-2 pr-4 whitespace-pre-wrap wrap-anywhere">
                      {reported(cell)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">{rows ? t("No records yet.") : t("unknown")}</p>
      )}
    </section>
  );
}

function InstructionForm({ task, refresh }: { task: Task; refresh: () => void }) {
  const [text, setText] = React.useState("");
  const [pending, setPending] = React.useState(false);
  const [message, setMessage] = React.useState("");
  const disabled = !MOCK || pending || ["done", "failed", "timeout"].includes(task.status);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (disabled || !text.trim()) return;
    setPending(true);
    setMessage("");
    try {
      const receipt = await api.queueDemoInstruction(task.id, text);
      setText("");
      setMessage(`${t("Queued")} #${receipt.id}`);
      refresh();
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setPending(false);
    }
  }

  return (
    <form onSubmit={submit} className="grid gap-2 rounded-xl border p-4">
      <label htmlFor="external-instruction" className="font-medium">
        {t("Instruction")}
      </label>
      <p id="queue-note" className="text-xs text-muted-foreground">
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
        <span id="queue-mode" className="text-xs text-muted-foreground">
          {MOCK ? t("Simulation only. No execution.") : t("Available in mock mode only.")}
        </span>
        <button
          type="submit"
          disabled={disabled || !text.trim()}
          className="rounded-lg bg-primary px-3 py-2 text-xs font-medium text-primary-foreground disabled:opacity-50"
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

// Sessions and Broadcast share the persisted intent IDs. A queued instruction is never an activity.
function ExternalHistory({ taskId }: { taskId: string }) {
  const [page, setPage] = React.useState<Awaited<ReturnType<typeof api.intentsPage>> | null>();
  const [activity, setActivity] = React.useState<Activity[] | null>();
  React.useEffect(() => {
    let disposed = false;
    let loading = false;
    let cursor = 0;
    let history: Activity[] = [];
    async function load() {
      if (loading) return;
      loading = true;
      const [intents, events] = await Promise.allSettled([
        api.intentsPage(taskId),
        api.activity(taskId, { since: cursor, limit: 100 }),
      ]);
      loading = false;
      if (disposed) return;
      setPage(intents.status === "fulfilled" ? intents.value : null);
      if (events.status === "fulfilled") {
        cursor = Math.max(cursor, events.value.cursor);
        history = mergeActivities(history, events.value.items).slice(-100);
        setActivity(history);
      } else {
        setActivity(null);
      }
    }
    void load();
    const stop = setVisibleInterval(load, 5000);
    return () => {
      disposed = true;
      stop();
    };
  }, [taskId]);

  if (page === undefined) return <p>{t("Loading…")}</p>;
  return (
    <>
      <Records
        title={page?.hasMore ? t("Latest {count} intents", { count: page.items.length }) : t("Intents")}
        headers={["ID", t("State"), t("Source")]}
        rows={page?.items.map(({ id, state, origin }) => ({ id, cells: [id, state, origin] }))}
      />
      <Records
        title={t("Activity feed")}
        headers={["ID", t("Worker"), t("Intent"), t("Tool"), t("Summary")]}
        rows={activity?.map((item) => ({
          id: String(item.seq),
          cells: [String(item.seq), item.worker, item.intent_id, item.tool, item.summary],
        }))}
      />
    </>
  );
}

export function ExternalSessions({ task, refresh, stale }: { task: Task; refresh: () => void; stale?: boolean }) {
  const snapshot = stale ? undefined : task.external;
  const controller = snapshot?.controller;
  const fields = [
    [t("External harness"), reported(controller?.harness)],
    [t("Version"), reported(controller?.version)],
    [t("Connected"), reported(controller?.connected)],
    [t("Active loop"), reported(controller?.loop_active)],
    [t("Session ID"), reported(controller?.session_id)],
    [t("Reported model"), reported(controller?.model)],
    [t("Access source"), reported(controller?.access_source)],
    [t("Target"), reported(snapshot?.target)],
    [t("Authorized scope"), reported(snapshot?.scope)],
    [t("Network target gate"), reported(stale ? undefined : task.target_gate)],
    [t("Turbo"), reported(stale ? undefined : task.turbo)],
    ["Sandbox", reported(snapshot?.sandbox)],
    ["Egress", reported(snapshot?.egress)],
  ];

  return (
    <div className="grid min-w-0 gap-4 text-sm">
      <div className="grid gap-4 xl:grid-cols-[3fr_2fr]">
        <section className="rounded-xl border p-4">
          <h2 className="mb-3 font-medium">{t("External harness")}</h2>
          <dl className="grid grid-cols-2 gap-3 md:grid-cols-3">
            {fields.map(([label, value]) => (
              <div key={label}>
                <dt className="text-xs text-muted-foreground">{label}</dt>
                <dd className="wrap-anywhere">{value}</dd>
              </div>
            ))}
          </dl>
        </section>
        <InstructionForm task={task} refresh={refresh} />
      </div>
      <Records
        title={t("Instruction queue")}
        headers={["ID", t("State"), t("Instruction")]}
        rows={snapshot?.instructions?.map(({ id, state, text }) => ({ id, cells: [id, state, text] }))}
      />
      <Records
        title={t("Workers")}
        headers={[t("Worker"), t("State"), t("Intent"), t("Session ID"), t("Reported model")]}
        rows={snapshot?.workers?.map((w) => ({ id: w.id, cells: [w.id, w.state, w.intent_id, w.session_id, w.model] }))}
      />
      <Records
        title={t("Calls")}
        headers={["ID", t("State"), t("Tool"), t("Worker"), t("Intent"), t("Evidence")]}
        rows={snapshot?.calls?.map((c) => ({
          id: c.id,
          cells: [c.id, c.state, c.tool, c.worker_id, c.intent_id, c.evidence_id],
        }))}
      />
      <ExternalHistory taskId={task.id} />
    </div>
  );
}
