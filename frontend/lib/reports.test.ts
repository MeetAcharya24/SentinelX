import { describe, expect, it, vi } from "vitest";

import type { Alert, AlertStatus } from "@/lib/api/alerts";
import { buildReport, formatDuration, loadReportAlerts, MAX_REPORT_ALERTS, timeToStatus } from "@/lib/reports";

const MIN = 60_000;
const base = Date.parse("2026-12-10T00:00:00Z");
const at = (ms: number) => new Date(base + ms).toISOString();

function alert(id: number, overrides: Partial<Alert> = {}, history: [AlertStatus, number][] = []): Alert {
  return {
    id,
    created_at: at(0),
    occurred_at: null,
    severity: "high",
    confidence: 80,
    category: "brute_force",
    source: `203.0.113.${id}`,
    asset: null,
    title: "Burst of failed logins",
    evidence: [],
    status: history.length ? history[history.length - 1][0] : "open",
    demo: false,
    created_by: null,
    notes: [],
    status_history: [["open", 0] as [AlertStatus, number], ...history].map(([status, ms]) => ({
      status,
      changed_at: at(ms),
      changed_by: null,
    })),
    ...overrides,
  };
}

const loaded = (alerts: Alert[], total = alerts.length) => ({ alerts, total, from: null });

describe("timeToStatus", () => {
  it("measures from creation to the first matching status change", () => {
    const a = alert(1, {}, [["acknowledged", 5 * MIN], ["resolved", 20 * MIN]]);
    expect(timeToStatus(a, ["acknowledged", "resolved"])).toBe(5 * MIN);
    expect(timeToStatus(a, ["resolved"])).toBe(20 * MIN);
  });

  it("is null for an alert that never reached the status", () => {
    expect(timeToStatus(alert(1), ["resolved"])).toBeNull();
  });
});

describe("buildReport", () => {
  it("counts by severity, category and status, with zeroes for what never occurred", () => {
    const report = buildReport(
      loaded([
        alert(1, { severity: "critical", category: "phishing" }),
        alert(2, { severity: "critical" }, [["false_positive", MIN]]),
        alert(3, { severity: "low", category: "network_anomaly" }),
      ]),
      "30d",
    );
    expect(report.bySeverity).toEqual({ critical: 2, high: 0, medium: 0, low: 1 });
    expect(report.byCategory).toMatchObject({ phishing: 1, brute_force: 1, network_anomaly: 1, known_bad_source: 0 });
    expect(report.byStatus).toEqual({ open: 2, acknowledged: 0, false_positive: 1, resolved: 0 });
  });

  it("averages response times only once at least three alerts were measured", () => {
    const two = buildReport(
      loaded([alert(1, {}, [["acknowledged", 2 * MIN]]), alert(2, {}, [["acknowledged", 4 * MIN]]), alert(3)]),
      "7d",
    );
    expect(two.timeToAcknowledge).toEqual({ measured: false, count: 2 });
    expect(two.timeToResolve).toEqual({ measured: false, count: 0 });

    const three = buildReport(
      loaded([
        alert(1, {}, [["acknowledged", 2 * MIN], ["resolved", 10 * MIN]]),
        alert(2, {}, [["acknowledged", 4 * MIN], ["resolved", 20 * MIN]]),
        // A direct false-positive call is both the first response and the closure.
        alert(3, {}, [["false_positive", 6 * MIN]]),
      ]),
      "7d",
    );
    expect(three.timeToAcknowledge).toEqual({ measured: true, count: 3, meanMs: 4 * MIN });
    expect(three.timeToResolve).toEqual({ measured: true, count: 3, meanMs: 12 * MIN });
  });

  it("ranks sources and assets by alert count, using the inventory's grouping", () => {
    const report = buildReport(
      loaded([
        alert(1, { source: "10.0.0.5" }),
        alert(2, { source: "10.0.0.9", asset: "web-01" }),
        alert(3, { source: "10.0.0.7", asset: "web-01" }),
        alert(4, { source: "10.0.0.5" }),
        alert(5, { source: "10.0.0.5", severity: "low" }),
      ]),
      "all",
    );
    expect(report.top.map((entry) => [entry.name, entry.total])).toEqual([
      ["10.0.0.5", 3],
      ["web-01", 2],
    ]);
  });

  it("keeps the true total when only part of the range was read", () => {
    const report = buildReport(loaded([alert(1)], 1500), "all");
    expect([report.total, report.analysed]).toEqual([1500, 1]);
  });
});

describe("loadReportAlerts", () => {
  it("pages through the range and stops at the cap", async () => {
    const fetch = vi.fn(async (url: string) => {
      const offset = Number(new URL(url).searchParams.get("offset"));
      const alerts = Array.from({ length: 200 }, (_, i) => alert(offset + i + 1));
      return new Response(JSON.stringify({ success: true, data: { total: 5000, limit: 200, offset, alerts }, error: null }));
    });
    vi.stubGlobal("fetch", fetch);

    const result = await loadReportAlerts("7d", new AbortController().signal, base);

    expect(result.alerts).toHaveLength(MAX_REPORT_ALERTS);
    expect(result.total).toBe(5000);
    expect(fetch).toHaveBeenCalledTimes(MAX_REPORT_ALERTS / 200);
    expect(new URL(fetch.mock.calls[0][0]).searchParams.get("created_from")).toBe("2026-12-03T00:00:00.000Z");
  });

  it("sends no start date for all time and stops when everything is read", async () => {
    const fetch = vi.fn(async () =>
      new Response(JSON.stringify({ success: true, data: { total: 2, limit: 200, offset: 0, alerts: [alert(1), alert(2)] }, error: null })),
    );
    vi.stubGlobal("fetch", fetch);

    const result = await loadReportAlerts("all", new AbortController().signal);

    expect(result.from).toBeNull();
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(new URL((fetch.mock.calls[0] as unknown as [string])[0]).searchParams.has("created_from")).toBe(false);
  });
});

describe("formatDuration", () => {
  it("uses at most two units", () => {
    expect(formatDuration(40_000)).toBe("40 s");
    expect(formatDuration(4 * MIN)).toBe("4 min");
    expect(formatDuration(125 * MIN)).toBe("2 h 5 min");
    expect(formatDuration(76 * 60 * MIN)).toBe("3 d 4 h");
  });
});
