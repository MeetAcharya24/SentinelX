import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { EmailAnalysisForm } from "@/components/alerts/email-analysis";
import type { Alert } from "@/lib/api/alerts";
import { ApiError } from "@/lib/api/client";
import * as phishingApi from "@/lib/api/phishing";
import type { PhishingVerdict } from "@/lib/api/phishing";

vi.mock("next/navigation", () => ({ usePathname: () => "/alerts" }));
vi.mock("@/components/auth/login-prompt", () => ({
  RequireLogin: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}));
vi.mock("@/lib/api/phishing", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api/phishing")>()),
  classifyEmail: vi.fn(),
  analyzeEmail: vi.fn(),
}));

const PHISH: PhishingVerdict = {
  label: "phishing",
  confidence: 0.99,
  phishing_probability: 0.99,
  threshold: 0.5,
  signals: [
    {
      code: "reply_to_mismatch",
      severity: "suspicious",
      description: "Reply-To domain differs from the sender domain",
      examples: ["mail-collect.example.net"],
    },
  ],
  model_terms: { toward_phishing: [{ term: "verify", weight: 0.4 }], toward_legitimate: [] },
  links_found: [],
  attachments_found: [],
};
const CLEAN: PhishingVerdict = {
  ...PHISH,
  label: "legitimate",
  confidence: 0.9,
  phishing_probability: 0.1,
  signals: [],
  model_terms: { toward_phishing: [], toward_legitimate: [] },
};
const STORED = { id: 7, severity: "critical" } as Alert;

const onAnalyzed = vi.fn();

beforeEach(() => {
  vi.mocked(phishingApi.classifyEmail).mockReset();
  vi.mocked(phishingApi.analyzeEmail).mockReset();
  onAnalyzed.mockReset();
});
afterEach(cleanup);

function submitText(text: string) {
  render(<EmailAnalysisForm onAnalyzed={onAnalyzed} />);
  fireEvent.change(screen.getByLabelText("Email text"), { target: { value: text } });
  fireEvent.click(screen.getByRole("button", { name: "Analyse email" }));
}

describe("EmailAnalysisForm", () => {
  it("asks for an email before calling the API", () => {
    render(<EmailAnalysisForm onAnalyzed={onAnalyzed} />);
    fireEvent.click(screen.getByRole("button", { name: "Analyse email" }));

    expect(screen.getByRole("alert").textContent).toContain("Paste an email");
    expect(phishingApi.classifyEmail).not.toHaveBeenCalled();
  });

  it("shows the label, confidence, signals and a link to the stored alert", async () => {
    vi.mocked(phishingApi.classifyEmail).mockResolvedValue(PHISH);
    vi.mocked(phishingApi.analyzeEmail).mockResolvedValue({ analyzed: 1, alerts: [STORED], duplicates: 0 });

    submitText("Subject: URGENT\n\nverify now");

    await screen.findByText("Phishing");
    expect(screen.getByText(/confidence 99%/)).toBeTruthy();
    expect(screen.getByText("Reply-To domain differs from the sender domain")).toBeTruthy();
    expect(screen.getByRole("link", { name: "critical alert #7" }).getAttribute("href")).toBe(
      "/investigations/7",
    );
    expect(phishingApi.analyzeEmail).toHaveBeenCalledWith("Subject: URGENT\n\nverify now", "text/plain", false);
    expect(onAnalyzed).toHaveBeenCalledTimes(1);
  });

  it("says nothing was stored for a clean email", async () => {
    vi.mocked(phishingApi.classifyEmail).mockResolvedValue(CLEAN);
    vi.mocked(phishingApi.analyzeEmail).mockResolvedValue({ analyzed: 1, alerts: [], duplicates: 0 });

    submitText("Subject: Notes\n\nSee you Thursday.");

    await screen.findByText("Legitimate");
    expect(screen.getByText("Nothing flagged, so no alert was stored.")).toBeTruthy();
  });

  it("shows the API's message when the email is rejected and stores nothing", async () => {
    vi.mocked(phishingApi.classifyEmail).mockRejectedValue(
      new ApiError("invalid_email", "The email could not be read.", 422),
    );

    submitText("garbage");

    await waitFor(() => expect(screen.getByRole("alert").textContent).toBe("The email could not be read."));
    expect(phishingApi.analyzeEmail).not.toHaveBeenCalled();
    expect(onAnalyzed).not.toHaveBeenCalled();
  });
});
