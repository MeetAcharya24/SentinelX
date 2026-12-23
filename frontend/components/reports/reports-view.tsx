"use client";

import { Printer } from "lucide-react";
import Link from "next/link";
import { type ReactNode, useCallback, useState } from "react";

import { Button } from "@/components/ui/button";
import { Plate } from "@/components/ui/plate";
import { EmptyNotice, ErrorNotice, QueryView } from "@/components/ui/query-view";
import { SEVERITY_COLOR } from "@/components/ui/severity-tag";
import { CATEGORIES, SEVERITIES, STATUSES } from "@/lib/api/alerts";
import { ApiError } from "@/lib/api/client";
import { getModelSummary } from "@/lib/api/network";
import { getPhishingModel } from "@/lib/api/phishing";
import { useApiQuery } from "@/lib/api/use-api-query";
import { CATEGORY_LABELS, formatDateTime, STATUS_LABELS } from "@/lib/format";
import {
  buildReport,
  formatDuration,
  loadReportAlerts,
  MIN_BREAKDOWN_SAMPLE,
  MIN_TIMING_SAMPLE,
  type Report,
  REPORT_RANGES,
  type ReportRange,
  type Timing,
} from "@/lib/reports";

const SEVERITY_LABELS = { critical: "Critical", high: "High", medium: "Medium", low: "Low" } as const;
const percent = (value: number) => `${(value * 100).toFixed(1)}%`;

function RangePicker({ value, onChange }: { value: ReportRange; onChange: (range: ReportRange) => void }) {
  return (
    <div role="group" aria-label="Date range" className="inline-flex flex-wrap gap-1 rounded-lg border border-border p-1 print:hidden">
      {(Object.keys(REPORT_RANGES) as ReportRange[]).map((range) => (
        <button
          key={range}
          type="button"
          aria-pressed={value === range}
          onClick={() => onChange(range)}
          className={
            value === range
              ? "rounded-md bg-primary px-3 py-1 text-sm font-medium text-primary-foreground"
              : "rounded-md px-3 py-1 text-sm text-muted-foreground hover:bg-secondary hover:text-foreground"
          }
        >
          {REPORT_RANGES[range].label}
        </button>
      ))}
    </div>
  );
}

/** One labelled count with a bar scaled to the largest count in the same breakdown. */
function Breakdown({ title, id, rows }: { title: string; id: string; rows: { label: string; count: number; color?: string }[] }) {
  const max = Math.max(1, ...rows.map((row) => row.count));
  return (
    <Plate title={title} id={id}>
      <dl className="space-y-2">
        {rows.map((row) => (
          <div key={row.label} className="grid grid-cols-[minmax(0,9rem)_1fr_2.5rem] items-center gap-3 text-sm">
            <dt className="truncate text-muted-foreground">{row.label}</dt>
            <div aria-hidden className="h-1.5 rounded-full bg-secondary">
              <div
                className="h-1.5 rounded-full"
                style={{ width: `${(row.count / max) * 100}%`, background: row.color ?? "var(--accent)" }}
              />
            </div>
            <dd className="text-right font-mono tabular-nums">{row.count}</dd>
          </div>
        ))}
      </dl>
    </Plate>
  );
}

function TimingFigure({ label, timing, reached }: { label: string; timing: Timing; reached: string }) {
  return (
    <div className="space-y-1">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      {timing.measured ? (
        <dd>
          <span className="font-mono text-2xl tabular-nums">{formatDuration(timing.meanMs)}</span>
          <span className="block text-xs text-muted-foreground">
            Mean over {timing.count} alerts {reached} in this range.
          </span>
        </dd>
      ) : (
        <dd className="text-sm">
          Not enough data: {timing.count === 0 ? "no alerts" : `only ${timing.count} ${timing.count === 1 ? "alert" : "alerts"}`}{" "}
          {reached} in this range (a mean needs at least {MIN_TIMING_SAMPLE}).
        </dd>
      )}
    </div>
  );
}

function TopEntries({ report }: { report: Report }) {
  return (
    <Plate title="Top sources and assets" id="top">
      <ol className="divide-y divide-border/60">
        {report.top.map((entry) => (
          <li key={entry.name} className="flex items-center justify-between gap-3 py-2 text-sm">
            <span className="min-w-0 truncate font-mono">
              {entry.name}{" "}
              <span className="font-sans text-xs text-muted-foreground">({entry.kind === "asset" ? "asset" : "source"})</span>
            </span>
            <span className="shrink-0 font-mono tabular-nums">
              {entry.total} <span className="font-sans text-xs text-muted-foreground">alerts, {entry.open} open</span>
            </span>
          </li>
        ))}
      </ol>
      <p className="mt-2 text-xs text-muted-foreground print:hidden">
        Same grouping as <Link href="/assets" className="text-accent hover:underline">Assets &amp; Inventory</Link>, ranked by alert count.
      </p>
    </Plate>
  );
}

function Metrics({ rows, caveat }: { rows: [string, string][]; caveat: ReactNode }) {
  return (
    <>
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-sm">
        {rows.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-muted-foreground">{label}</dt>
            <dd className="text-right font-mono text-[0.8125rem]">{value}</dd>
          </div>
        ))}
      </dl>
      <p className="mt-3 text-xs text-muted-foreground">{caveat}</p>
    </>
  );
}

type ModelMetricsShape = { precision: number; recall: number; f1: number; false_positive_rate: number };
const metricRows = (name: string, m: ModelMetricsShape): [string, string][] => [
  ["Model", name],
  ["Precision", m.precision.toFixed(3)],
  ["Recall", m.recall.toFixed(3)],
  ["F1", m.f1.toFixed(3)],
  ["False positive rate", percent(m.false_positive_rate)],
];

function ModelState<T>({ query, children }: { query: ReturnType<typeof useApiQuery<T>>; children: (data: T) => ReactNode }) {
  const { state, retry, autoRetrying } = query;
  if (state.status === "error" && state.error instanceof ApiError && state.error.code === "model_unavailable") {
    return <ErrorNotice message={state.error.message} />;
  }
  return (
    <QueryView state={state} retry={retry} autoRetrying={autoRetrying} rows={4}>
      {children}
    </QueryView>
  );
}

function DetectorPerformance() {
  const network = useApiQuery(getModelSummary);
  const phishing = useApiQuery(getPhishingModel);
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Plate title="Network anomaly detector" id="detector-network">
        <ModelState query={network}>
          {({ model }) => (
            <Metrics
              rows={metricRows(model.name, model.test_metrics)}
              caveat={
                <>
                  Measured on {model.test_metrics.test_rows.toLocaleString("en")} held-out flows (
                  {percent(model.test_metrics.test_attack_share)} attacks), untuned. These figures describe the dataset, not
                  your network.
                </>
              }
            />
          )}
        </ModelState>
      </Plate>
      <Plate title="Phishing classifier" id="detector-phishing">
        <ModelState query={phishing}>
          {({ model }) => (
            <Metrics
              rows={metricRows(model.name, model.test_metrics)}
              caveat={
                <>
                  Measured on {model.test_metrics.test_rows.toLocaleString("en")} held-out messages from two public corpora (
                  {percent(model.test_metrics.test_attack_share)} phishing). These figures describe the model&apos;s test set, not
                  your mailbox, and are likely optimistic: the two corpora differ in source and era.
                </>
              }
            />
          )}
        </ModelState>
      </Plate>
    </div>
  );
}

function ReportBody({ report }: { report: Report }) {
  if (report.total === 0) {
    return (
      <Plate>
        <EmptyNotice title="No alerts in this range">
          Choose a longer range, or analyse a log file or email in{" "}
          <Link className="text-accent underline underline-offset-2" href="/alerts">Threat Alerts</Link>.
        </EmptyNotice>
      </Plate>
    );
  }
  const small = report.analysed < MIN_BREAKDOWN_SAMPLE;
  return (
    <div className="space-y-4">
      <Plate title="Summary" id="summary">
        <p>
          <span className="font-mono text-3xl tabular-nums">{report.total}</span>{" "}
          <span className="text-sm text-muted-foreground">{report.total === 1 ? "alert" : "alerts"} created in this range</span>
        </p>
        {report.analysed < report.total && (
          <p className="mt-2 text-sm">
            The figures below are built from the {report.analysed} most recent of {report.total} alerts.
          </p>
        )}
        {small && (
          <p className="mt-2 text-sm text-muted-foreground">
            Fewer than {MIN_BREAKDOWN_SAMPLE} alerts: the breakdowns below are counts, too few to read as trends.
          </p>
        )}
      </Plate>
      <div className="grid gap-4 lg:grid-cols-3">
        <Breakdown
          title="By severity"
          id="by-severity"
          rows={SEVERITIES.map((s) => ({ label: SEVERITY_LABELS[s], count: report.bySeverity[s], color: SEVERITY_COLOR[s] }))}
        />
        <Breakdown
          title="By category"
          id="by-category"
          rows={CATEGORIES.map((c) => ({ label: CATEGORY_LABELS[c] ?? c, count: report.byCategory[c] }))}
        />
        <Breakdown
          title="By status"
          id="by-status"
          rows={STATUSES.map((s) => ({ label: STATUS_LABELS[s] ?? s, count: report.byStatus[s] }))}
        />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Plate title="Response times" id="timing">
          <dl className="space-y-4">
            <TimingFigure label="Mean time to acknowledge" timing={report.timeToAcknowledge} reached="responded to" />
            <TimingFigure label="Mean time to resolve" timing={report.timeToResolve} reached="closed" />
          </dl>
          <p className="mt-3 text-xs text-muted-foreground">
            From each alert&apos;s recorded status changes: acknowledge is its first change away from open, resolve its first
            change to resolved or false positive. Alerts still open are not counted.
          </p>
        </Plate>
        <TopEntries report={report} />
      </div>
    </div>
  );
}

export function ReportsView() {
  const [range, setRange] = useState<ReportRange>("30d");
  const fetcher = useCallback(
    async (signal: AbortSignal) => buildReport(await loadReportAlerts(range, signal), range),
    [range],
  );
  const { state, retry, autoRetrying } = useApiQuery(fetcher);
  const report = state.status === "success" ? state.data : null;

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold">Reports</h1>
          <p className="text-sm text-muted-foreground print:hidden">
            Alert volume, triage speed and detector quality for a date range, built from stored alerts.
          </p>
          {report && (
            <p className="text-sm text-muted-foreground">
              {REPORT_RANGES[report.range].label}
              {report.from ? ` (since ${formatDateTime(report.from)})` : ""} · generated {formatDateTime(report.generatedAt)}
            </p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <RangePicker value={range} onChange={setRange} />
          <Button type="button" variant="outline" size="sm" disabled={!report} onClick={() => window.print()} className="print:hidden">
            <Printer aria-hidden /> Print or save as PDF
          </Button>
        </div>
      </header>
      <QueryView state={state} retry={retry} autoRetrying={autoRetrying} rows={6}>
        {(data) => <ReportBody report={data} />}
      </QueryView>
      <section aria-labelledby="detectors-heading" className="space-y-3">
        <h2 id="detectors-heading" className="text-lg font-semibold">Detector performance</h2>
        <DetectorPerformance />
      </section>
    </div>
  );
}
