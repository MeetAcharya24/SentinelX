import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AnalystChat, metricLabel } from "@/components/analyst/analyst-chat";
import { resetApiProof } from "@/lib/api/api-awake";
import type { ChatReply } from "@/lib/api/analyst";
import { AuthProvider } from "@/lib/auth/auth-context";

/** The workspace analyst page through the real auth context and request client, `fetch` stubbed. */

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/analyst",
}));

const ana = { id: 1, email: "ana@example.com", created_at: "2026-12-01T00:00:00Z" };
const critical = {
  id: 12,
  cite: "alert:12",
  title: "Burst of failed logins",
  severity: "critical" as const,
  status: "open" as const,
  category: "brute_force",
  confidence: 90,
  source: "198.51.100.7",
  asset: null,
  created_at: "2026-12-20T10:00:00Z",
};
const reply: ChatReply = {
  answer: [{ text: "2 alerts are open: 1 critical, 1 high.", cites: ["metric:status:open", "metric:open_severity:critical"] }],
  not_in_data: ["The stored alerts do not include raw logs."],
  suggested_steps: [{ text: "Review ALT-0012 first.", cites: ["alert:12"] }],
  mode: "deterministic",
  provider: "builtin:v1",
  model: null,
  generated_at: "2026-12-23T08:00:00Z",
  fallback_reason: null,
  advisory: "Advisory only: the analyst reads stored alerts and suggests checks; it never changes, blocks or contacts anything.",
  snapshot: {
    metrics: { "metric:status:open": 2, "metric:open_severity:critical": 1 },
    recent_high: [critical],
    open_by_priority: [critical],
  },
};

const ok = (data: unknown) => new Response(JSON.stringify({ success: true, data, error: null }));

function stubApi(user: typeof ana | null, chat: () => Promise<Response> = async () => ok(reply)) {
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    void init;
    const path = new URL(url).pathname;
    if (path === "/api/v1/auth/me") return ok(user);
    if (path === "/api/v1/analyst/chat") return chat();
    return new Promise<Response>(() => {});
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

const renderPage = () =>
  render(
    <AuthProvider>
      <AnalystChat />
    </AuthProvider>,
  );

afterEach(() => {
  cleanup();
  resetApiProof();
});

describe("AnalystChat", () => {
  it("asks a visitor to log in instead of showing the question box", async () => {
    stubApi(null);
    renderPage();

    expect(await screen.findByRole("link", { name: "Log in" })).toBeTruthy();
    expect(screen.queryByLabelText("Ask about your alerts")).toBeNull();
  });

  it("answers a starter question with every statement's backing figure or alert", async () => {
    const fetch = stubApi(ana);
    renderPage();

    fireEvent.click(await screen.findByRole("button", { name: "What should I prioritize?" }));

    const conversation = screen.getByRole("list", { name: "Conversation" });
    await within(conversation).findByText("2 alerts are open: 1 critical, 1 high.");
    expect(within(conversation).getByText("Open alerts: 2")).toBeTruthy();
    expect(within(conversation).getByText("Critical open alerts: 1")).toBeTruthy();
    const link = within(conversation).getByRole("link", { name: /ALT-0012 · critical, open/ });
    expect(link.getAttribute("href")).toBe("/investigations/12");
    expect(within(conversation).getByText("The stored alerts do not include raw logs.")).toBeTruthy();
    expect(conversation.textContent).toMatch(/never changes, blocks or contacts anything/);

    const [, init] = fetch.mock.calls.find(([url]) => url.endsWith("/api/v1/analyst/chat"))!;
    expect(JSON.parse(String(init?.body))).toEqual({ question: "What should I prioritize?", history: [] });
  });

  it("sends earlier turns as context with a follow-up", async () => {
    const fetch = stubApi(ana);
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "What's my current alert posture?" }));
    await screen.findByText("2 alerts are open: 1 critical, 1 high.");

    fireEvent.change(screen.getByLabelText("Ask about your alerts"), { target: { value: "And the high one?" } });
    fireEvent.click(screen.getByRole("button", { name: "Ask" }));

    await waitFor(() => expect(fetch.mock.calls.filter(([url]) => url.endsWith("/chat"))).toHaveLength(2));
    const [, init] = fetch.mock.calls.filter(([url]) => url.endsWith("/chat"))[1];
    expect(JSON.parse(String(init?.body)).history).toEqual([
      { role: "user", text: "What's my current alert posture?" },
      { role: "assistant", text: "2 alerts are open: 1 critical, 1 high." },
    ]);
  });

  it("shows the API's message and lets the question be asked again", async () => {
    let calls = 0;
    stubApi(ana, async () => {
      calls += 1;
      return calls === 1
        ? new Response(
            JSON.stringify({ success: false, data: null, error: { code: "question_limit_reached", message: "Question limit reached (30 per hour).", details: null } }),
            { status: 429 },
          )
        : ok(reply);
    });
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "What should I prioritize?" }));

    expect((await screen.findByRole("alert")).textContent).toMatch(/Question limit reached/);
    fireEvent.click(screen.getByRole("button", { name: "Ask again" }));
    expect(await screen.findByText("Review ALT-0012 first.")).toBeTruthy();
  });
});

describe("metricLabel", () => {
  it("names each kind of figure", () => {
    expect(metricLabel("metric:total")).toBe("All alerts");
    expect(metricLabel("metric:status:false_positive")).toBe("False positive alerts");
    expect(metricLabel("metric:category:brute_force")).toBe("Brute force alerts");
    expect(metricLabel("metric:open_category:network_anomaly")).toBe("Network anomaly open alerts");
  });
});
