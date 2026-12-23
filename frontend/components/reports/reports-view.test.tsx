import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ReportsView } from "@/components/reports/reports-view";
import type { Alert } from "@/lib/api/alerts";

/** The Reports page through the real request client, with only `fetch` stubbed. */

const metrics = { precision: 0.9, recall: 0.8, f1: 0.85, accuracy: 0.9, false_positive_rate: 0.05, test_rows: 1184, test_attack_share: 0.27 };
const model = (name: string) => ({ model: { name, trained_at: "2026-11-26T11:05:11Z", training_rows: 10, test_metrics: metrics }, threshold: 0.5 });

const created = "2026-12-20T10:00:00Z";
const alert = (id: number, extra: Partial<Alert> = {}): Alert => ({
  id,
  created_at: created,
  occurred_at: null,
  severity: "critical",
  confidence: 90,
  category: "phishing",
  source: "billing@example.net",
  asset: null,
  title: "Phishing email",
  evidence: [],
  status: "open",
  demo: true,
  created_by: null,
  notes: [],
  status_history: [{ status: "open", changed_at: created, changed_by: null }],
  ...extra,
});

const ok = (data: unknown) => new Response(JSON.stringify({ success: true, data, error: null }));

function stubApi(alerts: Alert[], phishing: () => Response = () => ok(model("TF-IDF + logistic regression"))) {
  const fetch = vi.fn(async (url: string) => {
    const path = new URL(url).pathname;
    if (path === "/api/v1/network/model") return ok(model("Random Forest"));
    if (path === "/api/v1/phishing/model") return phishing();
    return ok({ total: alerts.length, limit: 200, offset: 0, alerts });
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

afterEach(cleanup);

describe("ReportsView", () => {
  it("summarises the range and says when the sample is too small to measure response times", async () => {
    stubApi([alert(1), alert(2, { severity: "low", category: "brute_force", source: "203.0.113.4" })]);
    render(<ReportsView />);

    const summary = await screen.findByRole("region", { name: "Summary" });
    expect(summary.textContent).toMatch(/2\s*alerts created in this range/);
    expect(summary.textContent).toMatch(/too few to read as trends/);
    const timing = screen.getByRole("region", { name: "Response times" });
    expect(timing.textContent).toMatch(/Not enough data: no alerts responded to/);
    expect(within(screen.getByRole("region", { name: "By severity" })).getByText("Critical").nextSibling?.nextSibling?.textContent).toBe("1");
  });

  it("shows both detectors with their own caveats", async () => {
    stubApi([alert(1)]);
    render(<ReportsView />);

    const phishing = await screen.findByRole("region", { name: "Phishing classifier" });
    await waitFor(() => expect(phishing.textContent).toMatch(/not\s+your mailbox/));
    expect(phishing.textContent).toMatch(/0\.900/);
    const network = screen.getByRole("region", { name: "Network anomaly detector" });
    await waitFor(() => expect(network.textContent).toMatch(/not your network/));
  });

  it("asks the API for a new range when the range changes", async () => {
    const fetch = stubApi([]);
    render(<ReportsView />);
    expect(await screen.findByText("No alerts in this range")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "All time" }));
    await waitFor(() =>
      expect(fetch.mock.calls.some(([url]) => url.includes("/alerts") && !url.includes("created_from"))).toBe(true),
    );
    expect(screen.getByRole("button", { name: "All time" }).getAttribute("aria-pressed")).toBe("true");
  });

  it("never labels preloaded alerts as demo data", async () => {
    stubApi([alert(1)]);
    render(<ReportsView />);
    await screen.findByRole("region", { name: "Summary" });
    expect(document.body.textContent).not.toMatch(/demo/i);
  });
});
