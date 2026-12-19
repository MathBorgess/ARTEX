"use client";

import * as React from "react";

import { api, EXTERNAL_ACTIVITY_LIMIT } from "@/lib/api";
import { ApiError } from "@/lib/api-fetch";
import { setVisibleInterval } from "@/lib/polling";
import type { ExternalEvent, ExternalHarness } from "@/lib/types";

export type ExternalLedger = {
  snapshot?: ExternalHarness;
  activity?: ExternalEvent[];
  failed?: "state" | "activity";
};

// The broker pages an append-only slice: cursor N skips the first N events.
// Commit the delta only after validating every page. A failed or aborted read
// can resume from the last good cursor without holes or duplicate events.
export async function readExternalActivity(taskId: string, history: ExternalEvent[], signal: AbortSignal) {
  let cursor = history.at(-1)?.cursor ?? 0;
  const delta: ExternalEvent[] = [];
  for (;;) {
    const page = await api.externalActivity(taskId, cursor, signal);
    signal.throwIfAborted();
    if (page.events !== null && !Array.isArray(page.events)) throw new Error("Invalid external activity page");
    const batch = page.events ?? [];
    if (
      batch.length > EXTERNAL_ACTIVITY_LIMIT ||
      page.next_cursor !== cursor + batch.length ||
      batch.some((event, i) => event.cursor !== cursor + i + 1)
    ) {
      throw new Error("Invalid external activity page");
    }
    delta.push(...batch);
    cursor = page.next_cursor;
    if (batch.length < EXTERNAL_ACTIVITY_LIMIT) return delta.length ? history.concat(delta) : history;
  }
}

// Activity can advance between requests. Read the snapshot last so a new
// receipt in the timeline is never paired with an older pending approval.
export async function readExternalLedger(
  taskId: string,
  history: ExternalEvent[],
  signal: AbortSignal,
): Promise<ExternalLedger> {
  const activity = await readExternalActivity(taskId, history, signal).catch((error: unknown) => {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) throw error;
    return undefined;
  });
  signal.throwIfAborted();
  const snapshot = await api.externalState(taskId, signal);
  return activity ? { snapshot, activity } : { snapshot, failed: "activity" };
}

// TaskDetail is keyed by task ID. Keep one cursor while switching between the
// three ledger views, and stop polling when none of them is visible.
export function useExternalLedger(taskId?: string) {
  const [ledger, setLedger] = React.useState<ExternalLedger>({});
  const reload = React.useRef<() => void>(undefined);

  React.useEffect(() => {
    if (!taskId) {
      setLedger({});
      return;
    }
    let history: ExternalEvent[] = [];
    let pending: AbortController | undefined;
    const load = async () => {
      if (pending) return;
      pending = new AbortController();
      const { signal } = pending;
      try {
        const next = await readExternalLedger(taskId, history, signal);
        if (signal.aborted) return;
        if (next.activity) history = next.activity;
        setLedger(next);
      } catch {
        if (!signal.aborted) setLedger({ failed: "state" });
      } finally {
        if (!signal.aborted) pending = undefined;
      }
    };
    // A slow pre-decision poll must never restore stale approval controls.
    reload.current = () => {
      pending?.abort();
      pending = undefined;
      setLedger({});
      void load();
    };
    void load();
    const stop = setVisibleInterval(load, 5000);
    return () => {
      reload.current = undefined;
      pending?.abort();
      stop();
    };
  }, [taskId]);

  return { ...ledger, refresh: () => reload.current?.() };
}
