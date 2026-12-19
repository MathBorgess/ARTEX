"use client";

import * as React from "react";

import { ArrowLeftIcon, ArrowRightIcon, RadioIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { intlLocale, t } from "@/i18n";
import { toneClasses } from "@/lib/status";
import type { ExternalEvent } from "@/lib/types";
import { cn } from "@/lib/utils";

import { type ExecutionNode, eventReferences, executionGraph } from "../_state/external-visual";
import type { ExternalLedger } from "../_state/use-external-ledger";

type Seek = (cursor?: number) => void;

const labels = {
  controller: t("Controller ID"),
  intent: t("Intent"),
  worker: t("Worker"),
  instruction: t("Instruction"),
};

function Entity({ kind, id }: Pick<ExecutionNode, "kind" | "id">) {
  const tone = {
    controller: "slate",
    intent: "blue",
    worker: "violet",
    call: "amber",
    instruction: "neutral",
  } as const;
  return (
    <span className={cn("wrap-anywhere rounded-md border px-1.5 py-0.5 font-medium text-xs", toneClasses[tone[kind]])}>
      {kind === "call" ? t("Tool call ID: {value}", { value: String(id) }) : `${labels[kind]} #${id}`}
    </span>
  );
}

function Evidence({ id }: { id: string }) {
  return (
    <p className="wrap-anywhere text-muted-foreground text-xs">
      {t("Evidence")} <code className="select-all text-foreground">{id}</code>
    </p>
  );
}

function ExecutionTree({ nodes, cursor, seek }: { nodes: ExecutionNode[]; cursor?: number; seek: Seek }) {
  return (
    <ul className="grid min-w-0 gap-2">
      {nodes
        .slice()
        .reverse()
        .map((node) => (
          <li key={node.key} data-node={node.key} className="relative min-w-0">
            <div
              className={cn(
                "wrap-anywhere grid gap-1.5 rounded-lg border bg-card p-2.5 text-xs",
                cursor !== undefined && node.lastEvent?.cursor === cursor && "border-primary bg-primary/5",
              )}
            >
              <div className="flex flex-wrap items-center gap-2">
                <Entity kind={node.kind} id={node.id} />
                {node.tool && <code>{node.tool}</code>}
                {node.closed !== undefined && <span>{node.closed ? t("Closed") : t("Open")}</span>}
                {node.status && <strong className="font-mono">{node.status}</strong>}
                {node.lastEvent && (
                  <button
                    type="button"
                    title={t("Replay")}
                    onClick={() => seek(node.lastEvent?.cursor)}
                    className="ml-auto cursor-pointer font-mono text-muted-foreground underline-offset-2 hover:underline"
                  >
                    {cursor !== undefined && node.lastEvent.kind} #{node.lastEvent.cursor}
                  </button>
                )}
              </div>
              {node.target && <code>{node.target}</code>}
              {node.purpose && <p className="whitespace-pre-wrap text-muted-foreground">{node.purpose}</p>}
              {node.decision && (
                <p>
                  {t("Approval decision")} <strong>{node.decision}</strong>
                  {node.operator && ` · ${t("Account")} #${node.operator}`}
                </p>
              )}
              {node.evidence && <Evidence id={node.evidence} />}
            </div>
            {node.children.length > 0 && (
              <div className="ml-3 border-l pt-2 pl-4 [&>ul>li]:before:absolute [&>ul>li]:before:top-5 [&>ul>li]:before:-left-4 [&>ul>li]:before:w-4 [&>ul>li]:before:border-t">
                <ExecutionTree nodes={node.children} cursor={cursor} seek={seek} />
              </div>
            )}
          </li>
        ))}
    </ul>
  );
}

const timestamp = new Intl.DateTimeFormat(intlLocale, { dateStyle: "medium", timeStyle: "medium" });

function Timeline({ events, detailed, seek }: { events: ExternalEvent[]; detailed: boolean; seek: Seek }) {
  return (
    <ol className="ml-2 border-l pl-4">
      {events.map((event) => (
        <li key={event.cursor} data-event={`e${event.cursor}`} className="relative grid gap-2 border-b py-3 first:pt-0">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              title={t("Replay")}
              onClick={() => seek(event.cursor)}
              className="cursor-pointer font-medium font-mono text-primary hover:underline"
            >
              <span className="absolute -left-[21px] mt-1.5 size-2 rounded-full bg-primary ring-4 ring-card" />#
              {event.cursor}
            </button>
            <strong className="font-mono">{event.kind}</strong>
            {event.tool && <code>{event.tool}</code>}
            <time className="ml-auto text-muted-foreground text-xs" dateTime={event.at} title={event.at}>
              {Number.isNaN(Date.parse(event.at)) ? t("unknown") : timestamp.format(Date.parse(event.at))}
            </time>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {eventReferences(event).map((ref) => (
              <Entity key={ref.key} id={ref.id} kind={ref.kind} />
            ))}
          </div>
          {event.operator && (
            <p className="text-xs">
              {t("Account")} #{event.operator}
            </p>
          )}
          {event.evidence_id && <Evidence id={event.evidence_id} />}
          {detailed && (
            <div className="wrap-anywhere flex flex-wrap gap-x-4 text-muted-foreground text-xs">
              {event.session_id && (
                <span>
                  {t("Session ID")} {event.session_id}
                </span>
              )}
              {event.reported_model && (
                <span>
                  {t("Reported model")} {event.reported_model}
                </span>
              )}
            </div>
          )}
        </li>
      ))}
    </ol>
  );
}

type VisualProps = ExternalLedger & {
  view: "graph" | "broadcast";
  cursor?: number;
  seek: Seek;
  stale?: boolean;
};

export function ExternalVisual({ view, snapshot, activity, failed, stale, cursor, seek: onSeek }: VisualProps) {
  const timelinePane = React.useRef<HTMLElement>(null);
  const graphPane = React.useRef<HTMLElement>(null);
  function seek(next?: number) {
    // Keep the selected event in view when paging from the bottom of a pane.
    timelinePane.current?.scrollTo(0, 0);
    graphPane.current?.scrollTo(0, 0);
    onSeek(next);
  }
  const broadcast = view === "broadcast";
  const latest = activity?.at(-1)?.cursor ?? 0;
  const position = cursor ?? latest;
  const live = cursor === undefined;
  if (stale || failed === "state")
    return (
      <p role="alert" className="text-destructive">
        {t("Failed to load")}
      </p>
    );
  if (!snapshot) return <p role="status">{t("Loading…")}</p>;

  const nodes = executionGraph(snapshot, activity ?? [], cursor);
  // The validated history starts at cursor 1. Page backwards from a fixed
  // cursor so new events never displace a replay.
  const events = activity?.slice(Math.max(0, position - 25), position).reverse();
  const earlier = events?.at(-1)?.cursor;
  const missingHistory = !live && (!activity || position > latest);
  const unknown = missingHistory || (live && (snapshot.intents === undefined || snapshot.calls === undefined));
  const graph = (
    <section ref={graphPane} className="max-h-[65vh] min-w-0 overflow-auto rounded-xl border bg-muted/20 p-4">
      <h3 className="mb-4 font-medium">
        {t("Execution")} · {live ? t("Current") : t("History · Read-only")}
      </h3>
      {nodes.length > 0 ? (
        <ExecutionTree nodes={nodes} cursor={cursor} seek={seek} />
      ) : (
        <p className="text-muted-foreground">{unknown ? t("unknown") : t("No records yet.")}</p>
      )}
    </section>
  );
  const timeline = (
    <section
      ref={timelinePane}
      className="wrap-anywhere max-h-[65vh] min-w-0 overflow-auto rounded-xl border bg-card p-4"
    >
      <h3 className="mb-4 font-medium">
        {t("Activity feed")} · {t("Newest first")}
      </h3>
      {failed === "activity" && (
        <p role="alert" className="text-destructive">
          {t("Failed to load")}
        </p>
      )}
      {!failed && !events && <p role="status">{t("Loading activity stream…")}</p>}
      {events?.length === 0 && <p className="text-muted-foreground">{t("No activity records.")}</p>}
      {events && <Timeline events={events} detailed={broadcast} seek={seek} />}
      {earlier !== undefined && earlier > 1 && (
        <Button className="mt-3" size="sm" variant="outline" onClick={() => seek(earlier - 1)}>
          {t("Earlier history")}
        </Button>
      )}
    </section>
  );

  return (
    <div className="grid min-w-0 gap-4">
      <div className="flex flex-wrap items-center gap-3 rounded-xl border bg-card px-4 py-3">
        <h2 className="font-medium">{t("External harness")}</h2>
        {latest > 0 && (
          <>
            <span className="font-mono text-xs">
              cursor {position} / {latest}
            </span>
            <input
              type="range"
              min={1}
              max={latest}
              value={position}
              aria-label={t("Replay")}
              onChange={(e) => seek(e.target.valueAsNumber)}
              className="min-w-20 flex-1 accent-primary"
            />
            <div className="flex gap-1">
              <Button
                size="icon-sm"
                variant="outline"
                aria-label={t("Previous")}
                disabled={position <= 1}
                onClick={() => seek(position - 1)}
              >
                <ArrowLeftIcon />
              </Button>
              <Button
                size="icon-sm"
                variant="outline"
                aria-label={t("Next")}
                disabled={position >= latest}
                onClick={() => seek(position + 1)}
              >
                <ArrowRightIcon />
              </Button>
            </div>
          </>
        )}
        {(!live || activity) && (
          <Button
            size="sm"
            variant={live ? "secondary" : "default"}
            aria-pressed={live}
            onClick={() => seek(undefined)}
          >
            <RadioIcon />
            {t("Live")}
          </Button>
        )}
        {!live && (
          <p className="w-full text-muted-foreground text-xs">
            {t("Replay shows recorded events only. Select Live to see current approval decisions.")}
          </p>
        )}
      </div>
      <div className="grid min-w-0 items-start gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        {broadcast ? timeline : graph}
        {broadcast ? graph : timeline}
      </div>
    </div>
  );
}
