import {
  type Alert,
  type AlertCategory,
  type AlertPage,
  type AlertStatus,
  getAlerts,
  CATEGORIES,
  MAX_ALERTS_PER_REQUEST,
  SEVERITIES,
  type Severity,
  STATUSES,
} from "@/lib/api/alerts";
import { buildInventory, type InventoryEntry } from "@/lib/assets";

const DAY_MS = 86_400_000;

export const REPORT_RANGES = {
  "7d": { label: "Last 7 days", days: 7 },
  "30d": { label: "Last 30 days", days: 30 },
  "90d": { label: "Last 90 days", days: 90 },
  all: { label: "All time", days: null },
} as const;
export type ReportRange = keyof typeof REPORT_RANGES;

/** A report reads at most this many alerts (five pages); beyond it, it says it is partial. */
export const MAX_REPORT_ALERTS = 5 * MAX_ALERTS_PER_REQUEST;

/** Fewer measured alerts than this and a mean time is not shown: one or two say little. */
export const MIN_TIMING_SAMPLE = 3;

/** Fewer alerts than this in a range and the breakdowns carry a small-sample note. */
export const MIN_BREAKDOWN_SAMPLE = 10;

export const TOP_ENTRIES = 5;

export type Timing =
  | { measured: true; meanMs: number; count: number }
  | { measured: false; count: number };

export type Report = {
  range: ReportRange;
  from: string | null;
  generatedAt: string;
  total: number;
  /** How many alerts the figures were built from (less than `total` only past the cap). */
  analysed: number;
  bySeverity: Record<Severity, number>;
  byCategory: Record<AlertCategory, number>;
  byStatus: Record<AlertStatus, number>;
  timeToAcknowledge: Timing;
  timeToResolve: Timing;
  top: InventoryEntry[];
};

/** Reads every alert created in the range, newest first, up to `MAX_REPORT_ALERTS`. */
export async function loadReportAlerts(
  range: ReportRange,
  signal: AbortSignal,
  now = Date.now(),
): Promise<{ alerts: Alert[]; total: number; from: string | null }> {
  const days = REPORT_RANGES[range].days;
  const from = days === null ? null : new Date(now - days * DAY_MS).toISOString();
  const alerts: Alert[] = [];
  let total = 0;
  for (let offset = 0; offset < MAX_REPORT_ALERTS; offset += MAX_ALERTS_PER_REQUEST) {
    const page: AlertPage = await getAlerts(
      { sort: "newest", limit: MAX_ALERTS_PER_REQUEST, offset, ...(from ? { created_from: from } : {}) },
      signal,
    );
    alerts.push(...page.alerts);
    total = page.total;
    if (alerts.length >= total || page.alerts.length === 0) break;
  }
  return { alerts, total, from };
}

function countBy<K extends string>(keys: readonly K[], values: K[]): Record<K, number> {
  const counts = Object.fromEntries(keys.map((key) => [key, 0])) as Record<K, number>;
  for (const value of values) if (value in counts) counts[value] += 1;
  return counts;
}

/**
 * Time from an alert's creation to the first status in `targets`, taken from its recorded
 * status history; null when it never reached one.
 */
export function timeToStatus(alert: Alert, targets: readonly AlertStatus[]): number | null {
  const change = alert.status_history.find((entry) => targets.includes(entry.status));
  if (!change) return null;
  return Math.max(0, new Date(change.changed_at).getTime() - new Date(alert.created_at).getTime());
}

function meanTiming(alerts: Alert[], targets: readonly AlertStatus[]): Timing {
  const times = alerts
    .map((alert) => timeToStatus(alert, targets))
    .filter((ms): ms is number => ms !== null);
  if (times.length < MIN_TIMING_SAMPLE) return { measured: false, count: times.length };
  return { measured: true, count: times.length, meanMs: times.reduce((a, b) => a + b, 0) / times.length };
}

// Acknowledging is any first response, so a direct resolve or false-positive call counts too.
const RESPONDED: readonly AlertStatus[] = ["acknowledged", "resolved", "false_positive"];
const CLOSED: readonly AlertStatus[] = ["resolved", "false_positive"];

export function buildReport(
  loaded: { alerts: Alert[]; total: number; from: string | null },
  range: ReportRange,
  now = Date.now(),
): Report {
  const { alerts, total, from } = loaded;
  return {
    range,
    from,
    generatedAt: new Date(now).toISOString(),
    total,
    analysed: alerts.length,
    bySeverity: countBy(SEVERITIES, alerts.map((alert) => alert.severity)),
    byCategory: countBy(CATEGORIES, alerts.map((alert) => alert.category)),
    byStatus: countBy(STATUSES, alerts.map((alert) => alert.status)),
    timeToAcknowledge: meanTiming(alerts, RESPONDED),
    timeToResolve: meanTiming(alerts, CLOSED),
    top: [...buildInventory(alerts)]
      .sort((a, b) => b.total - a.total || a.name.localeCompare(b.name))
      .slice(0, TOP_ENTRIES),
  };
}

/** "3 d 4 h", "2 h 5 min", "4 min", "40 s": two units at most. */
export function formatDuration(ms: number): string {
  const seconds = Math.round(ms / 1000);
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return minutes % 60 ? `${hours} h ${minutes % 60} min` : `${hours} h`;
  const days = Math.floor(hours / 24);
  return hours % 24 ? `${days} d ${hours % 24} h` : `${days} d`;
}
