import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { SystemHealth } from "@/components/dashboard/system-health";
import { Topbar } from "@/components/shell/topbar";
import { setApiAwake } from "@/lib/api/api-awake";
import { apiGet } from "@/lib/api/client";
import { AuthProvider } from "@/lib/auth/auth-context";

/**
 * These tests drive the real banner components through the real request client with only
 * `fetch` stubbed, so what is asserted is what a visitor sees: the "Waking up" text in the
 * top bar and in the dashboard's System health card.
 */

const WAKING = /Waking up the demo API/;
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
const banners = () => screen.queryAllByText(WAKING);

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  setApiAwake(false);
});

describe("waking banner", () => {
  it("shows while the API is unreachable", async () => {
    stubApi({ "/health": asleep, "/api/v1/auth/me": asleep });
    renderBanners();
    await settle();
    expect(banners()).toHaveLength(2);
  });

  it("clears once /health answers (control)", async () => {
    stubApi({ "/health": answers(HEALTH_BODY), "/api/v1/auth/me": answers(null) });
    renderBanners();
    await settle();
    expect(banners()).toHaveLength(0);
  });

  it("clears when a data request succeeds, even though /health has not answered", async () => {
    // Each banner's first /health check failed while the host was starting; the API then
    // answers other requests (what the network log showed) while /health stays unanswered.
    stubApi({
      "/health": (call) => (call <= 2 ? asleep(call) : unanswered(call)),
      "/api/v1/auth/me": asleep,
    });
    renderBanners();
    await settle();
    expect(banners()).toHaveLength(2);

    stubApi({ "/health": unanswered, "/api/v1/alerts": answers([]) });
    await act(async () => {
      await apiGet("/api/v1/alerts");
    });

    expect(banners()).toHaveLength(0);
  });

  it("does not come back when a stale /health failure lands after a data request succeeded", async () => {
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

    expect(banners()).toHaveLength(0);
  });

  it("never regresses to waking while real requests keep succeeding, however often /health fails", async () => {
    // A /health that is blocked or broken for good (every call fails) must not outvote
    // /api/v1/alerts and /auth/me answering with 200s.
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
      await act(async () => {
        await apiGet("/api/v1/alerts");
      });
      expect(banners(), `banner back after ${second + 10}s`).toHaveLength(0);
    }
    // Several failed checks per banner, not just one, so this really is "repeatedly".
    expect(calls["/health"]).toBeGreaterThan(6);
  });

  it("does show waking again once no request has succeeded for a long while", async () => {
    stubApi({ "/health": asleep, "/api/v1/auth/me": answers(null) });
    renderBanners();
    await settle();
    expect(banners()).toHaveLength(0);

    await act(async () => vi.advanceTimersByTimeAsync(10 * 60_000));

    expect(banners()).toHaveLength(2);
  });
});
