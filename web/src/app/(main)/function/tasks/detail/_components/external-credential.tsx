"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { ExternalHarness } from "@/lib/types";

type Credential = Awaited<ReturnType<typeof api.issueExternalCredential>>;

// Only this mounted task can show the issuance receipt. Keep it out of task
// snapshots, query caches, navigation, error messages and the operator login.
export function ExternalCredential({
  id,
  state,
  refresh,
}: {
  id: string;
  state?: ExternalHarness;
  refresh: () => void;
}) {
  const [receipt, setReceipt] = React.useState<Credential>();
  const [busy, setBusy] = React.useState(false);
  const [failed, setFailed] = React.useState(false);
  const [copyStatus, setCopyStatus] = React.useState("");
  const [reveal, setReveal] = React.useState(false);

  React.useEffect(() => {
    if (!receipt) return;
    const clear = () => setReceipt(undefined);
    if (state && (!state.lease_valid || state.expires_at !== receipt.expires_at)) {
      clear();
      return;
    }
    const timer = setTimeout(clear, Math.max(0, Date.parse(receipt.expires_at) - Date.now()));
    window.addEventListener("pagehide", clear);
    return () => {
      clearTimeout(timer);
      window.removeEventListener("pagehide", clear);
    };
  }, [receipt, state]);

  async function change(issue: boolean) {
    if (busy || !state) return;
    if (
      state.lease_valid &&
      !window.confirm(t("This revokes the current token and closes its worker contexts. Continue?"))
    )
      return;
    setBusy(true);
    setReceipt(undefined);
    setFailed(false);
    setCopyStatus("");
    setReveal(false);
    try {
      if (issue) setReceipt(await api.issueExternalCredential(id));
      else await api.revokeExternalCredential(id);
    } catch {
      // A transport failure may follow a committed rotation. Never auto-retry.
      setFailed(true);
    } finally {
      refresh();
      setBusy(false);
    }
  }

  async function copy() {
    if (!receipt) return;
    try {
      await navigator.clipboard.writeText(receipt.token);
      setCopyStatus(t("Copied"));
    } catch {
      setCopyStatus(t("Copy failed; select the text manually to copy"));
    }
  }

  return (
    <section className="grid min-w-0 gap-2 rounded-xl border p-4">
      <h3 className="font-medium">{t("Task token")}</h3>
      <p className="text-muted-foreground text-xs">
        {t("Set ARTEX_EXTERNAL_TOKEN for the MCP server. You can copy the token only here after issuance.")}
      </p>
      {receipt && (!state || (state.lease_valid && state.expires_at === receipt.expires_at)) && (
        <div className="flex flex-wrap items-center gap-2">
          <code className="wrap-anywhere select-all rounded bg-muted px-2 py-1 text-xs">
            {reveal ? receipt.token : "••••••••••••"}
          </code>
          <Button size="sm" onClick={() => void copy()}>
            {t("Copy")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => setReveal(!reveal)}>
            {reveal ? t("Hide token") : t("Show token")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setReceipt(undefined)}>
            {t("Dismiss")}
          </Button>
          <span className="text-xs" role="status">
            {copyStatus}
          </span>
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        <Button
          size="sm"
          variant="outline"
          disabled={busy || !state?.active || state.lease_valid === undefined}
          onClick={() => void change(true)}
        >
          {state?.lease_valid ? t("Rotate token") : t("Issue token")}
        </Button>
        <Button
          size="sm"
          variant="destructive"
          disabled={busy || !state?.lease_valid}
          onClick={() => void change(false)}
        >
          {t("Revoke token")}
        </Button>
      </div>
      {failed && (
        <p role="alert" className="text-destructive text-xs">
          {t("Request unconfirmed. Check the latest state before trying again.")}
        </p>
      )}
    </section>
  );
}
