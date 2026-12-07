"use client";

import Link from "next/link";
import { useMemo } from "react";

import { Plate } from "@/components/ui/plate";
import { EmptyNotice, QueryView } from "@/components/ui/query-view";
import Reveal, { staggerDelay } from "@/components/ui/reveal";
import { SeverityTag } from "@/components/ui/severity-tag";
import type { AlertPage } from "@/lib/api/alerts";
import { MAX_ALERTS_PER_REQUEST } from "@/lib/api/alerts";
import { useAlerts } from "@/lib/api/use-alerts";
import { buildInventory, type InventoryEntry } from "@/lib/assets";
import { CATEGORY_LABELS, timeAgo } from "@/lib/format";

const COLUMNS = "md:grid-cols-[minmax(0,1.6fr)_6rem_5rem_5rem_minmax(0,1.4fr)_7rem]";

function NameCell({ entry }: { entry: InventoryEntry }) {
  const name = <span className="min-w-0 truncate font-mono text-sm">{entry.name}</span>;
  return (
    <div className="flex min-w-0 items-center gap-2">
      {entry.kind === "source" ? (
        <Link href={`/alerts?source=${encodeURIComponent(entry.name)}`} className="min-w-0 truncate text-accent hover:underline">
          {name}
        </Link>
      ) : (
        name
      )}
      <span className="shrink-0 rounded border border-border px-1.5 py-0.5 text-xs text-muted-foreground">
        {entry.kind === "asset" ? "Asset" : "Source"}
      </span>
    </div>
  );
}

function Inventory({ page }: { page: AlertPage }) {
  const rows = useMemo(() => buildInventory(page.alerts), [page.alerts]);
  if (rows.length === 0) {
    return (
      <Plate>
        <EmptyNotice title="No assets or sources yet">
          Entries appear here once alerts exist. Analyse a log file in{" "}
          <Link className="text-accent underline underline-offset-2" href="/alerts">Threat Alerts</Link>.
        </EmptyNotice>
      </Plate>
    );
  }
  return (
    <Plate title={`${rows.length} distinct ${rows.length === 1 ? "entry" : "entries"}`} id="inventory">
      <div role="table" aria-label="Assets and sources">
        <div role="row" className={`hidden gap-3 border-b border-border pb-2 text-xs text-muted-foreground md:grid ${COLUMNS}`}>
          <span role="columnheader">Name</span>
          <span role="columnheader">Highest severity</span>
          <span role="columnheader">Alerts</span>
          <span role="columnheader">Open</span>
          <span role="columnheader">Alert types</span>
          <span role="columnheader">Last alert</span>
        </div>
        {rows.map((entry, index) => (
          <Reveal key={entry.name} delay={staggerDelay(Math.min(index, 10))} duration={400}>
            <div
              role="row"
              className={`grid items-center gap-x-3 gap-y-1 border-b border-border/60 py-2.5 last:border-b-0 ${COLUMNS}`}
            >
              <div role="cell"><NameCell entry={entry} /></div>
              <div role="cell"><SeverityTag severity={entry.topSeverity} /></div>
              <div role="cell" className="font-mono text-sm tabular-nums">
                <span className="text-xs text-muted-foreground md:hidden">Alerts </span>{entry.total}
              </div>
              <div role="cell" className="font-mono text-sm tabular-nums">
                <span className="text-xs text-muted-foreground md:hidden">Open </span>{entry.open}
              </div>
              <div role="cell" className="text-sm text-muted-foreground">
                {entry.categories.map((category) => CATEGORY_LABELS[category] ?? category).join(", ")}
              </div>
              <div role="cell" className="text-xs text-muted-foreground">{timeAgo(entry.lastSeen)}</div>
            </div>
          </Reveal>
        ))}
      </div>
      {page.total > page.alerts.length && (
        <p className="mt-3 text-xs text-muted-foreground">
          Built from the {page.alerts.length} most recent of {page.total} alerts.
        </p>
      )}
    </Plate>
  );
}

export function AssetsView() {
  const { state, retry, autoRetrying } = useAlerts({ sort: "newest", limit: MAX_ALERTS_PER_REQUEST });
  return (
    <div className="space-y-5">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold">Assets &amp; Inventory</h1>
        <p className="text-sm text-muted-foreground">
          Every asset or source that has raised an alert, with its alert history. This is derived from stored alerts,
          not a scan: a system that has never alerted does not appear here.
        </p>
      </header>
      <QueryView state={state} retry={retry} autoRetrying={autoRetrying} rows={6}>
        {(page) => <Inventory page={page} />}
      </QueryView>
    </div>
  );
}
