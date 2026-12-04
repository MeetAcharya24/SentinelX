import { describe, expect, it } from "vitest";

import type { Alert } from "@/lib/api/alerts";
import { buildInventory } from "@/lib/assets";

function alert(overrides: Partial<Alert>): Alert {
  return {
    id: 1,
    created_at: "2026-12-01T10:00:00Z",
    occurred_at: null,
    severity: "low",
    confidence: 50,
    category: "network_anomaly",
    source: "10.0.0.1",
    asset: null,
    title: "t",
    evidence: [],
    status: "open",
    demo: false,
    created_by: null,
    notes: [],
    status_history: [],
    ...overrides,
  };
}

describe("buildInventory", () => {
  it("groups by asset when present, otherwise by source", () => {
    const rows = buildInventory([
      alert({ id: 1, source: "1.1.1.1", asset: "web-01" }),
      alert({ id: 2, source: "2.2.2.2", asset: "web-01" }),
      alert({ id: 3, source: "3.3.3.3" }),
    ]);
    expect(rows.map((r) => [r.name, r.kind, r.total])).toEqual(
      expect.arrayContaining([
        ["web-01", "asset", 2],
        ["3.3.3.3", "source", 1],
      ]),
    );
    expect(rows).toHaveLength(2);
  });

  it("tracks open count, highest severity, latest alert and categories", () => {
    const [row] = buildInventory([
      alert({ id: 1, severity: "low", status: "resolved", created_at: "2026-12-01T09:00:00Z" }),
      alert({ id: 2, severity: "critical", category: "brute_force", created_at: "2026-12-02T09:00:00Z" }),
      alert({ id: 3, severity: "medium", status: "open", created_at: "2026-12-01T12:00:00Z" }),
    ]);
    expect(row.total).toBe(3);
    expect(row.open).toBe(2);
    expect(row.topSeverity).toBe("critical");
    expect(row.lastSeen).toBe("2026-12-02T09:00:00Z");
    expect(row.categories).toEqual(["network_anomaly", "brute_force"]);
  });

  it("orders by highest severity, then open alerts, then name", () => {
    const rows = buildInventory([
      alert({ id: 1, source: "b", severity: "high" }),
      alert({ id: 2, source: "a", severity: "high" }),
      alert({ id: 3, source: "c", severity: "critical" }),
      alert({ id: 4, source: "d", severity: "high" }),
      alert({ id: 5, source: "d", severity: "high" }),
    ]);
    expect(rows.map((r) => r.name)).toEqual(["c", "d", "a", "b"]);
  });

  it("returns nothing for no alerts", () => {
    expect(buildInventory([])).toEqual([]);
  });
});
