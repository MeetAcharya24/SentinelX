import { act, cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { SystemHealth } from "@/components/dashboard/system-health";
import { Topbar } from "@/components/shell/topbar";
import { resetApiProof } from "@/lib/api/api-awake";
import { apiGet } from "@/lib/api/client";
import { AuthProvider } from "@/lib/auth/auth-context";

/**
 * These tests drive the real top bar and System health card through the real request client
 * with only `fetch` stubbed, so what is asserted is what a visitor sees. The top bar shows one
 * message ("Waking up the demo API") until the first successful reply and nothing after that;
 * the dashboard's System health card is a separate surface and keeps reporting live state.
 */

const WAKING = /Waking up the demo API/;
const BACKEND_PLUMBING = /Checking API|API online|API error|built-in analyst|hosted analyst/;
const HEALTH_BODY = {
  status: "ok",
  version: "1.0.0",
  environment: "test",
  analyst: { mode: "deterministic", provider: null },
  threatfox_configured: false,
};

const envelope = (data: unknown) =>
  new Response(JSON.stringify({ success: true, data, error: null }), { status: 200 });

type Handler = (call: number) => Promise<Response>;
const asleep: Handler = () => Promise.reject(new TypeError("Failed to fetch"));
const unanswered: Handler = () => new Promise<Response>(() => {});
const answers = (data: unknown): Handler => () => Promise.resolve(envelope(data));

/** Routes `fetch` by path; `calls` counts requests per path so a handler can vary over time. */
function stubApi(routes: Record<string, Handler>) {
  const calls: Record<string, number> = {};
  vi.stubGlobal(
    "fetch",
    vi.fn((url: string) => {
      const path = new URL(url).pathname;
      calls[path] = (calls[path] ?? 0) + 1;
      return (routes[path] ?? unanswered)(calls[path]);
    }),
  );
  return calls;
}

function renderBanners() {
  return render(
    <AuthProvider>
      <Topbar />
      <SystemHealth />
    </AuthProvider>,
  );
}

const settle = () => act(async () => {});
const advance = (ms: number) => act(async () => vi.advanceTimersByTimeAsync(ms));
/** How long the chip holds back before it may render for the first time in a session. */
const CHIP_DELAY_MS = 200; // literal on purpose: the test pins the contract, not the constant
const pastChipDelay = () => advance(CHIP_DELAY_MS);
// The System health card's plate header is also a `banner`; the top bar renders first.
const topbar = () => within(screen.getAllByRole("banner")[0]);
/** The top bar's status chip: the waking message, wherever it is in the header. */
const chip = () => topbar().queryAllByText(WAKING);
/** The dashboard card's own waking message (every match that is not in the top bar). */
const card = () => screen.queryAllByText(WAKING).length - chip().length;

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  resetApiProof();
});

describe("top bar status chip, before the first success", () => {
  it("shows the waking message while the API is unreachable", async () => {
    stubApi({ "/health": asleep, "/api/v1/auth/me": asleep });
    renderBanners();
    await settle();
    await pastChipDelay();
    expect(chip()).toHaveLength(1);
    expect(card()).toBe(1);
  });

  it("shows the waking message, not 'Checking API', while the first request is still unanswered", async () => {
    // A cold free-tier host holds the connection open instead of failing it.
    stubApi({ "/health": unanswered, "/api/v1/auth/me": unanswered });
    renderBanners();
    await settle();
    await pastChipDelay();
    expect(chip()).toHaveLength(1);
    expect(topbar().queryAllByText(BACKEND_PLUMBING)).toHaveLength(0);
  });

  it("does not render at all before the delay has elapsed", async () => {
    stubApi({ "/health": unanswered, "/api/v1/auth/me": unanswered });
    renderBanners();
    await settle();
    expect(chip()).toHaveLength(0);

    await advance(CHIP_DELAY_MS - 1);
    expect(chip()).toHaveLength(0);

    await advance(1);
    expect(chip()).toHaveLength(1);
  });

  it("never renders when the first reply lands before the delay (a warm load)", async () => {
    // /health answers after 50 ms, well inside the delay: nothing may flash up and back down.
    const slowAnswer: Handler = () =>
      new Promise<Response>((resolve) => setTimeout(() => resolve(envelope(HEALTH_BODY)), 50));
    stubApi({ "/health": slowAnswer, "/api/v1/auth/me": slowAnswer });
    renderBanners();
    await settle();

    // Step through the whole delay and well beyond it; the chip must be absent at every step.
    for (let elapsed = 0; elapsed <= 2 * CHIP_DELAY_MS; elapsed += 10) {
      expect(chip(), `chip rendered at ${elapsed}ms`).toHaveLength(0);
      await advance(10);
    }
    expect(topbar().queryByRole("status")).toBeNull();
  });

  it("never renders when a data request succeeds before the delay, even with /health still unanswered", async () => {
    stubApi({ "/health": unanswered, "/api/v1/auth/me": unanswered, "/api/v1/alerts": answers([]) });
    renderBanners();
    await settle();
    await advance(50);
    await act(async () => {
      await apiGet("/api/v1/alerts");
    });

    await advance(4 * CHIP_DELAY_MS);
    expect(chip()).toHaveLength(0);
  });
});

describe("top bar status chip, after the first success", () => {
  it("is gone once /health answers, with no 'API online' or version text in its place", async () => {
    stubApi({ "/health": answers(HEALTH_BODY), "/api/v1/auth/me": answers(null) });
    renderBanners();
    await settle();
    expect(chip()).toHaveLength(0);
    expect(topbar().queryAllByText(BACKEND_PLUMBING)).toHaveLength(0);
    expect(topbar().queryByRole("status")).toBeNull();
  });

  it("is gone when a data request succeeds, even though /health has not answered", async () => {
    // Each first /health check failed while the host was starting; the API then answers other
    // requests (what the network log showed) while /health stays unanswered.
    stubApi({
      "/health": (call) => (call <= 2 ? asleep(call) : unanswered(call)),
      "/api/v1/auth/me": asleep,
    });
    renderBanners();
    await settle();
    await pastChipDelay();
    expect(chip()).toHaveLength(1);

    stubApi({ "/health": unanswered, "/api/v1/alerts": answers([]) });
    await act(async () => {
      await apiGet("/api/v1/alerts");
    });

    expect(chip()).toHaveLength(0);
    expect(topbar().queryAllByText(BACKEND_PLUMBING)).toHaveLength(0);
  });

  it("stays gone when a stale /health failure lands after a data request succeeded", async () => {
    // /health is in flight when the API starts answering; its failure arrives last.
    const failHealth: Array<() => void> = [];
    stubApi({
      "/health": () =>
        new Promise<Response>((_, reject) =>
          failHealth.push(() => reject(new TypeError("Failed to fetch"))),
        ),
      "/api/v1/auth/me": answers(null),
      "/api/v1/alerts": answers([]),
    });
    renderBanners();
    await settle();
    await act(async () => {
      await apiGet("/api/v1/alerts");
    });

    stubApi({ "/health": unanswered });
    await act(async () => failHealth.forEach((fail) => fail()));
    await act(async () => vi.advanceTimersByTimeAsync(60_000));

    expect(chip()).toHaveLength(0);
    expect(topbar().queryAllByText(BACKEND_PLUMBING)).toHaveLength(0);
  });

  it("never returns while /health keeps failing for good, however long it runs", async () => {
    // A /health that is blocked or broken for good (every call fails) must not bring anything
    // back to the top bar once real requests have answered.
    const calls = stubApi({
      "/health": asleep,
      "/api/v1/auth/me": answers(null),
      "/api/v1/alerts": answers([]),
    });
    renderBanners();
    await settle();
    await act(async () => {
      await apiGet("/api/v1/alerts");
    });

    for (let second = 0; second < 120; second += 10) {
      await act(async () => vi.advanceTimersByTimeAsync(10_000));
      expect(chip(), `chip back after ${second + 10}s`).toHaveLength(0);
      expect(topbar().queryAllByText(BACKEND_PLUMBING), `plumbing back after ${second + 10}s`).toHaveLength(0);
    }
    // Several failed checks per banner, not just one, so this really is "repeatedly".
    expect(calls["/health"]).toBeGreaterThan(6);
  });

  it("never returns even after nothing has succeeded for far longer than the proof-of-life window", async () => {
    stubApi({ "/health": asleep, "/api/v1/auth/me": answers(null) });
    renderBanners();
    await settle();
    expect(chip()).toHaveLength(0);

    stubApi({ "/health": asleep, "/api/v1/auth/me": asleep });
    await act(async () => vi.advanceTimersByTimeAsync(10 * 60_000));

    expect(chip()).toHaveLength(0);
    expect(topbar().queryAllByText(BACKEND_PLUMBING)).toHaveLength(0);
  });
});

describe("dashboard System health card", () => {
  const checking = () => screen.queryAllByText(/Checking…/).length;

  it("says the API is waking before the first reply, as the top bar does", async () => {
    stubApi({ "/health": asleep, "/api/v1/auth/me": asleep });
    renderBanners();
    await settle();
    await pastChipDelay();

    expect(card()).toBe(1);
    expect(chip()).toHaveLength(1);
  });

  it("shows the full per-row detail once /health answers", async () => {
    stubApi({ "/health": answers(HEALTH_BODY), "/api/v1/auth/me": answers(null) });
    renderBanners();
    await settle();

    expect(screen.getByText("Online, v1.0.0")).toBeTruthy();
    expect(screen.getByText("Built-in explanations")).toBeTruthy();
    expect(card()).toBe(0);
    expect(checking()).toBe(0);
  });

  it("reads 'Online' with unreported sub-rows, never 'Checking…', when /health is blocked but other requests answer", async () => {
    const calls = stubApi({
      "/health": asleep,
      "/api/v1/auth/me": answers(null),
      "/api/v1/network/model": asleep,
    });
    renderBanners();
    await settle();

    for (let second = 0; second < 60; second += 10) {
      expect(checking(), `'Checking…' at ${second}s`).toBe(0);
      expect(card(), `waking at ${second}s`).toBe(0);
      await act(async () => vi.advanceTimersByTimeAsync(10_000));
    }
    expect(calls["/health"]).toBeGreaterThan(3);
    expect(screen.getByText("API")).toBeTruthy();
    expect(screen.getByText("Online")).toBeTruthy();
    expect(screen.getAllByText("Not reported")).toHaveLength(2);
  });

  it("reads 'Online' when /health never answers at all (a hung request)", async () => {
    stubApi({ "/health": unanswered, "/api/v1/auth/me": answers(null) });
    renderBanners();
    await settle();
    await advance(60_000);

    expect(checking()).toBe(0);
    expect(screen.getByText("Online")).toBeTruthy();
  });

  it("never goes back to waking or 'Checking…' after nothing has succeeded for far longer than the proof-of-life window", async () => {
    stubApi({ "/health": asleep, "/api/v1/auth/me": answers(null) });
    renderBanners();
    await settle();
    expect(screen.getByText("Online")).toBeTruthy();

    stubApi({ "/health": asleep, "/api/v1/auth/me": asleep });
    await act(async () => vi.advanceTimersByTimeAsync(10 * 60_000));

    expect(card()).toBe(0);
    expect(checking()).toBe(0);
    expect(chip()).toHaveLength(0);
    expect(screen.getByText("Online")).toBeTruthy();
  });

  it("keeps reporting a real network-detector result once the API has answered", async () => {
    stubApi({
      "/health": asleep,
      "/api/v1/auth/me": answers(null),
      "/api/v1/network/model": answers({ model: { name: "Random Forest" }, threshold: 0.5 }),
    });
    renderBanners();
    await settle();

    expect(screen.getByText("Random Forest, trained")).toBeTruthy();
  });
});
