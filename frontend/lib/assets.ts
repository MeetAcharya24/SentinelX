import { type Alert, type AlertCategory, SEVERITIES, type Severity } from "@/lib/api/alerts";

export type InventoryEntry = {
  name: string;
  /** "asset" when alerts name an affected asset, "source" when only a source address is known. */
  kind: "asset" | "source";
  total: number;
  open: number;
  topSeverity: Severity;
  lastSeen: string;
  categories: AlertCategory[];
};

const RANK = new Map<Severity, number>(SEVERITIES.map((severity, index) => [severity, index]));
const rank = (severity: Severity) => RANK.get(severity) ?? SEVERITIES.length;

/**
 * Derives the inventory from stored alerts: one entry per distinct asset, or per source when
 * an alert names no asset (the same identity the dashboard's "affected sources" count uses).
 */
export function buildInventory(alerts: Alert[]): InventoryEntry[] {
  const entries = new Map<string, InventoryEntry>();
  for (const alert of alerts) {
    const name = alert.asset ?? alert.source;
    const entry = entries.get(name);
    if (!entry) {
      entries.set(name, {
        name,
        kind: alert.asset ? "asset" : "source",
        total: 1,
        open: alert.status === "open" ? 1 : 0,
        topSeverity: alert.severity,
        lastSeen: alert.created_at,
        categories: [alert.category],
      });
      continue;
    }
    entry.total += 1;
    if (alert.status === "open") entry.open += 1;
    if (rank(alert.severity) < rank(entry.topSeverity)) entry.topSeverity = alert.severity;
    if (alert.created_at > entry.lastSeen) entry.lastSeen = alert.created_at;
    if (!entry.categories.includes(alert.category)) entry.categories.push(alert.category);
  }
  return [...entries.values()].sort(
    (a, b) =>
      rank(a.topSeverity) - rank(b.topSeverity) || b.open - a.open || a.name.localeCompare(b.name),
  );
}
