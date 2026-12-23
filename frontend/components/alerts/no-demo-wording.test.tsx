import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AlertDetail } from "@/components/alerts/alert-detail";
import { EmailAnalysisForm } from "@/components/alerts/email-analysis";
import { LogUpload } from "@/components/alerts/log-upload";
import type { Alert } from "@/lib/api/alerts";
import * as authApi from "@/lib/auth/api";
import { AuthProvider } from "@/lib/auth/auth-context";

/**
 * Alerts preloaded with the workspace keep their `demo` flag in the data, but nothing a visitor
 * reads calls them demo data, and an upload never asks to be labelled as fake.
 */

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/alerts",
}));
vi.mock("@/lib/auth/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/auth/api")>()),
  getMe: vi.fn(),
}));

const preloaded: Alert = {
  id: 3,
  created_at: "2026-12-01T10:00:00Z",
  occurred_at: null,
  severity: "critical",
  confidence: 92,
  category: "phishing",
  source: "billing@example.net",
  asset: null,
  title: "Phishing email",
  evidence: [],
  status: "open",
  demo: true,
  created_by: null,
  notes: [],
  status_history: [],
};

afterEach(cleanup);

describe("no demo wording", () => {
  it("shows a preloaded alert without calling it demo data", () => {
    vi.mocked(authApi.getMe).mockResolvedValue(null);
    render(
      <AuthProvider>
        <AlertDetail alert={preloaded} onUpdated={() => {}} />
      </AuthProvider>,
    );
    expect(document.body.textContent).not.toMatch(/demo/i);
  });

  it("offers no 'label as demo' option on either upload form", async () => {
    vi.mocked(authApi.getMe).mockResolvedValue({ id: 1, email: "ana@example.com", created_at: "2026-12-01T00:00:00Z" });
    render(
      <AuthProvider>
        <LogUpload onAnalyzed={() => {}} />
        <EmailAnalysisForm onAnalyzed={() => {}} />
      </AuthProvider>,
    );
    await screen.findByRole("form", { name: "Analyse a log file" });
    expect(screen.queryAllByRole("checkbox")).toHaveLength(0);
    expect(document.body.textContent).not.toMatch(/demo/i);
  });
});
