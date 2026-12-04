import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AssetsView } from "@/components/assets/assets-view";
import type { Alert } from "@/lib/api/alerts";

const base: Alert = {
  id: 1,
  created_at: "2026-12-01T10:00:00Z",
  occurred_at: null,
  severity: "high",
  confidence: 80,
  category: "brute_force",
  source: "203.0.113.45",
  asset: null,
  title: "t",
  evidence: [],
  status: "open",
  demo: true,
  created_by: null,
  notes: [],
  status_history: [],
};

let page = { total: 2, limit: 200, offset: 0, alerts: [base, { ...base, id: 2, asset: "web-01", source: "9.9.9.9" }] };
vi.mock("@/lib/api/use-alerts", () => ({
  useAlerts: () => ({ state: { status: "success", data: page }, retry: vi.fn() }),
}));

afterEach(cleanup);

describe("AssetsView", () => {
  it("lists distinct assets and sources, linking sources to their alerts", () => {
    render(<AssetsView />);
    expect(screen.getByText("web-01")).toBeTruthy();
    expect(screen.getByRole("link", { name: /203\.0\.113\.45/ }).getAttribute("href")).toBe("/alerts?source=203.0.113.45");
    expect(screen.getByText("2 distinct entries")).toBeTruthy();
  });

  it("says when the list is built from a subset of alerts", () => {
    page = { ...page, total: 450 };
    render(<AssetsView />);
    expect(screen.getByText(/most recent of 450 alerts/)).toBeTruthy();
  });

  it("shows an empty state with no alerts", () => {
    page = { total: 0, limit: 200, offset: 0, alerts: [] };
    render(<AssetsView />);
    expect(screen.getByText("No assets or sources yet")).toBeTruthy();
  });
});
