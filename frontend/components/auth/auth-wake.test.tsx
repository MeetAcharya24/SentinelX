import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AuthForm, SLOW_FIRST_REPLY_MS } from "@/components/auth/auth-form";
import { resetApiProof } from "@/lib/api/api-awake";
import { WAKE_REQUEST_TIMEOUT_MS, WAKE_RETRY_BUDGET_MS } from "@/lib/api/wake-retry";
import { AuthProvider } from "@/lib/auth/auth-context";

/**
 * Login and signup against an API that is still waking up, driven through the real form, auth
 * context and request client with only `fetch` stubbed, so what is asserted is what a visitor
 * sees while a free-tier instance boots.
 */

const navigation = vi.hoisted(() => ({ replace: vi.fn() }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: navigation.replace }),
  useSearchParams: () => new URLSearchParams(),
}));

const WAKING = /Waking up the API/;
const WAKE_FAILED = /did not wake up in time/;
const ana = { id: 1, email: "ana@example.com", created_at: "2026-12-01T00:00:00Z" };

const envelope = (data: unknown, status = 200) =>
  new Response(JSON.stringify({ success: true, data, error: null }), { status });
const apiError = (code: string, message: string, status: number) =>
  new Response(JSON.stringify({ success: false, data: null, error: { code, message, details: null } }), {
    status,
  });

type Handler = (call: number, init?: RequestInit) => Promise<Response>;
const asleep: Handler = () => Promise.reject(new TypeError("Failed to fetch"));
/** What the host serves while the instance is down: its own HTML page, not the API's JSON. */
const hostPage: Handler = () => Promise.resolve(new Response("<html>503</html>", { status: 503 }));
const unanswered: Handler = () => new Promise<Response>(() => {});
/** Never answers, but gives up like a real fetch when its signal aborts. */
const holdsUntilAborted: Handler = (_call, init) =>
  new Promise<Response>((_resolve, reject) => {
    init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
  });
const answers = (data: unknown): Handler => () => Promise.resolve(envelope(data));
/** Uses `first` for the first `count` calls, then `then`. */
const sequence = (count: number, first: Handler, then: Handler): Handler => (call, init) =>
  call <= count ? first(call, init) : then(call, init);

function stubApi(routes: Record<string, Handler>) {
  const calls: Record<string, number> = {};
  vi.stubGlobal(
    "fetch",
    vi.fn((url: string, init?: RequestInit) => {
      const path = new URL(url).pathname;
      calls[path] = (calls[path] ?? 0) + 1;
      return (routes[path] ?? unanswered)(calls[path], init);
    }),
  );
  return calls;
}

const advance = (ms: number) => act(async () => vi.advanceTimersByTimeAsync(ms));

function submit(mode: "login" | "signup") {
  render(
    <AuthProvider>
      <AuthForm mode={mode} />
    </AuthProvider>,
  );
  fireEvent.change(screen.getByLabelText("Email"), { target: { value: "ana@example.com" } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "correct horse battery" } });
  fireEvent.click(screen.getByRole("button", { name: mode === "login" ? "Log in" : "Create account" }));
}

beforeEach(() => {
  vi.useFakeTimers();
  navigation.replace.mockReset();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  resetApiProof();
});

describe("login while the API is waking", () => {
  it("retries through failed attempts, says it is waking, then logs in", async () => {
    const calls = stubApi({
      "/api/v1/auth/me": asleep,
      "/api/v1/auth/login": sequence(2, asleep, answers(ana)),
    });
    submit("login");
    await advance(0);

    expect(screen.getByRole("status").textContent).toMatch(WAKING);
    expect(screen.queryByRole("alert")).toBeNull();

    await advance(2_000 + 4_000);
    expect(calls["/api/v1/auth/login"]).toBe(3);
    expect(navigation.replace).toHaveBeenCalledWith("/");
    expect(screen.queryByText(WAKING)).toBeNull();
  });

  it("treats the host's own 503 page as waking, not as an answer", async () => {
    const calls = stubApi({
      "/api/v1/auth/me": asleep,
      "/api/v1/auth/login": sequence(1, hostPage, answers(ana)),
    });
    submit("login");
    await advance(2_000);

    expect(calls["/api/v1/auth/login"]).toBe(2);
    expect(navigation.replace).toHaveBeenCalledWith("/");
  });

  it("says it is waking when a first request is held open without a reply", async () => {
    stubApi({ "/api/v1/auth/me": unanswered, "/api/v1/auth/login": unanswered });
    submit("login");
    await advance(SLOW_FIRST_REPLY_MS - 1);
    expect(screen.queryByText(WAKING)).toBeNull();

    await advance(1);
    expect(screen.getByRole("status").textContent).toMatch(WAKING);
  });

  it("gives up on one held attempt after the request timeout and tries again", async () => {
    const calls = stubApi({
      "/api/v1/auth/me": asleep,
      "/api/v1/auth/login": sequence(1, holdsUntilAborted, answers(ana)),
    });
    submit("login");
    await advance(WAKE_REQUEST_TIMEOUT_MS - 1);
    expect(calls["/api/v1/auth/login"]).toBe(1);

    await advance(1 + 2_000);
    expect(calls["/api/v1/auth/login"]).toBe(2);
    expect(navigation.replace).toHaveBeenCalledWith("/");
  });

  it("shows a plain message with Try again once the retry budget runs out", async () => {
    const calls = stubApi({ "/api/v1/auth/me": asleep, "/api/v1/auth/login": asleep });
    submit("login");
    await advance(WAKE_RETRY_BUDGET_MS);

    expect(screen.getByRole("alert").textContent).toMatch(WAKE_FAILED);
    expect(screen.getByRole("alert").textContent).not.toMatch(/backend is running|Failed to fetch/);
    expect(screen.queryByText(WAKING)).toBeNull();
    const before = calls["/api/v1/auth/login"];

    stubApi({ "/api/v1/auth/me": asleep, "/api/v1/auth/login": answers(ana) });
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    await advance(0);
    expect(before).toBeGreaterThan(3);
    expect(navigation.replace).toHaveBeenCalledWith("/");
  });

  it("does not retry a real answer such as a wrong password", async () => {
    const calls = stubApi({
      "/api/v1/auth/me": answers(null),
      "/api/v1/auth/login": () =>
        Promise.resolve(apiError("invalid_credentials", "That email and password do not match an account.", 401)),
    });
    submit("login");
    await advance(30_000);

    expect(calls["/api/v1/auth/login"]).toBe(1);
    expect(screen.getByRole("alert").textContent).toMatch(/do not match an account/);
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
  });
});

describe("signup while the API is waking", () => {
  it("logs in instead when a retried signup finds the account the lost attempt made", async () => {
    const calls = stubApi({
      "/api/v1/auth/me": asleep,
      "/api/v1/auth/signup": sequence(1, asleep, () =>
        Promise.resolve(apiError("email_taken", "An account with that email already exists.", 409)),
      ),
      "/api/v1/auth/login": answers(ana),
    });
    submit("signup");
    await advance(2_000);

    expect(calls["/api/v1/auth/signup"]).toBe(2);
    expect(calls["/api/v1/auth/login"]).toBe(1);
    expect(navigation.replace).toHaveBeenCalledWith("/");
  });

  it("reports a taken email as usual when the password does not match it", async () => {
    stubApi({
      "/api/v1/auth/me": asleep,
      "/api/v1/auth/signup": sequence(1, asleep, () =>
        Promise.resolve(apiError("email_taken", "An account with that email already exists.", 409)),
      ),
      "/api/v1/auth/login": () =>
        Promise.resolve(apiError("invalid_credentials", "That email and password do not match an account.", 401)),
    });
    submit("signup");
    await advance(2_000);

    expect(screen.getByRole("alert").textContent).toMatch(/already exists/);
    expect(navigation.replace).not.toHaveBeenCalled();
  });

  it("never tries a login when the first signup attempt was answered", async () => {
    const calls = stubApi({
      "/api/v1/auth/me": answers(null),
      "/api/v1/auth/signup": () =>
        Promise.resolve(apiError("email_taken", "An account with that email already exists.", 409)),
    });
    submit("signup");
    await advance(0);

    expect(calls["/api/v1/auth/login"]).toBeUndefined();
    expect(screen.getByRole("alert").textContent).toMatch(/already exists/);
  });
});
