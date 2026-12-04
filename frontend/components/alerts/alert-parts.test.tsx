import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { EvidenceList, timelineEvents } from "@/components/alerts/alert-parts";
import type { Alert, Evidence } from "@/lib/api/alerts";

const match: Evidence = {
  kind: "threat_intel_match",
  name: "feodo_tracker",
  description: "Source address 203.0.113.45 is listed in Feodo Tracker (abuse.ch).",
  value: null,
  examples: ["203.0.113.45"],
};

describe("EvidenceList", () => {
  afterEach(cleanup);

  it("labels a feed match and credits abuse.ch beneath it", () => {
    render(<EvidenceList evidence={[match]} />);

    expect(screen.getByText("Threat intelligence")).toBeTruthy();
    expect(screen.getByRole("link", { name: "ThreatFox" }).getAttribute("href")).toBe("https://threatfox.abuse.ch/");
    expect(screen.getByRole("link", { name: "Feodo Tracker" })).toBeTruthy();
  });

  it("shows no credit when no evidence came from the feeds", () => {
    render(<EvidenceList evidence={[{ ...match, kind: "rule_match" }]} />);

    expect(screen.queryByRole("link", { name: "ThreatFox" })).toBeNull();
  });
});

const alert: Alert = {
  id: 7,
  created_at: "2026-12-01T10:00:00Z",
  occurred_at: null,
  severity: "high",
  confidence: 80,
  category: "brute_force",
  source: "203.0.113.45",
  asset: null,
  title: "Burst of failed logins",
  evidence: [],
  status: "resolved",
  demo: false,
  created_by: "ana@example.com",
  notes: [{ id: 1, created_at: "2026-12-01T11:00:00Z", text: "Checked the VPN logs.", author: "bo@example.com" }],
  status_history: [
    { status: "open", changed_at: "2026-12-01T10:00:00Z", changed_by: "ana@example.com" },
    { status: "false_positive", changed_at: "2026-12-01T10:30:00Z", changed_by: "bo@example.com" },
  ],
};

describe("timelineEvents", () => {
  it("says who uploaded the alert, changed its status and wrote each note", () => {
    expect(timelineEvents(alert).map((event) => event.text)).toEqual([
      "Alert generated (high, 80% confidence), uploaded by ana@example.com",
      "Status set to false positive by bo@example.com",
      "Note from bo@example.com: Checked the VPN logs.",
    ]);
  });

  it("does not repeat the opening status as a separate event", () => {
    const texts = timelineEvents(alert).map((event) => event.text);

    expect(texts.some((text) => text.startsWith("Status set to open"))).toBe(false);
  });

  it("leaves out the author for seeded data and old notes", () => {
    const seeded: Alert = {
      ...alert,
      created_by: null,
      notes: [{ id: 1, created_at: "2026-12-01T11:00:00Z", text: "Old note.", author: null }],
      status_history: [{ status: "open", changed_at: "2026-12-01T10:00:00Z", changed_by: null }],
    };

    expect(timelineEvents(seeded).map((event) => event.text)).toEqual([
      "Alert generated (high, 80% confidence)",
      "Note: Old note.",
    ]);
  });
});
