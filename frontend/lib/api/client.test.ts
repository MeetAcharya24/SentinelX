import { afterEach, describe, expect, it, vi } from "vitest";

import { isApiAwake, setApiAwake } from "@/lib/api/api-awake";
import {
  API_BASE_URL,
  ApiError,
  apiGet,
  apiPatch,
  apiPost,
  apiPostJson,
  setUnauthenticatedHandler,
} from "@/lib/api/client";

function stubFetch(response: Response | Error) {
  const fetchMock = vi.fn(() =>
    response instanceof Error ? Promise.reject(response) : Promise.resolve(response),
  );
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status });
}

describe("apiGet", () => {
  it("returns the data payload of a successful envelope", async () => {
    const fetchMock = stubFetch(
      jsonResponse({ success: true, data: { status: "ok" }, error: null }),
    );

    const data = await apiGet<{ status: string }>("/health");

    expect(data).toEqual({ status: "ok" });
    expect(fetchMock.mock.calls[0]).toContain(`${API_BASE_URL}/health`);
  });

  it("marks the API awake on any reply in the envelope, but not on a host error page", async () => {
    setApiAwake(false);
    stubFetch(jsonResponse({ success: true, data: {}, error: null }));
    await apiGet("/alerts");
    expect(isApiAwake()).toBe(true);

    setApiAwake(false);
    stubFetch(new Response("<html>Bad gateway</html>", { status: 502 }));
    await apiGet("/alerts").catch(() => null);
    expect(isApiAwake()).toBe(false);
  });

  it("throws an ApiError carrying the backend error code and status", async () => {
    stubFetch(
      jsonResponse(
        {
          success: false,
          data: null,
          error: { code: "http_404", message: "Not Found", details: null },
        },
        404,
      ),
    );

    const error = await apiGet("/missing").catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ code: "http_404", message: "Not Found", status: 404 });
  });

  it("reports a network error when the backend is unreachable", async () => {
    stubFetch(new TypeError("Failed to fetch"));

    await expect(apiGet("/health")).rejects.toMatchObject({ code: "network_error" });
  });

  it("rejects a failure envelope that carries no error object", async () => {
    stubFetch(jsonResponse({ success: false, data: null, error: null }, 500));

    await expect(apiGet("/health")).rejects.toMatchObject({
      code: "invalid_response",
      status: 500,
    });
  });

  it("rejects responses that are not a valid envelope", async () => {
    stubFetch(new Response("<html>Bad gateway</html>", { status: 502 }));

    await expect(apiGet("/health")).rejects.toMatchObject({
      code: "invalid_response",
      status: 502,
    });
  });
});

describe("session cookie", () => {
  const ok = () => jsonResponse({ success: true, data: {}, error: null });
  // A Response body can be read once, so each call gets a fresh one.
  const stubFreshFetch = () => {
    const fetchMock = vi.fn(() => Promise.resolve(ok()));
    vi.stubGlobal("fetch", fetchMock);
    return fetchMock;
  };
  const initOf = (fetchMock: ReturnType<typeof stubFreshFetch>, call: number) =>
    (fetchMock.mock.calls[call] as unknown as [string, RequestInit])[1];

  it("is sent with reads and writes alike", async () => {
    const fetchMock = stubFreshFetch();

    await apiGet("/api/v1/alerts");
    await apiPost("/api/v1/alerts/1/analysis/refresh");
    await apiPatch("/api/v1/alerts/1", { status: "resolved" });
    await apiPostJson("/api/v1/auth/login", { email: "a@b.c", password: "x" });

    for (const call of [0, 1, 2, 3]) expect(initOf(fetchMock, call).credentials).toBe("include");
  });

  it("is the only credential: no token header is ever attached", async () => {
    const fetchMock = stubFreshFetch();

    await apiPost("/api/v1/alerts/1/analysis/refresh");

    expect(initOf(fetchMock, 0).headers).not.toHaveProperty("X-Demo-Write-Token");
  });

  it("sends JSON bodies as JSON", async () => {
    const fetchMock = stubFreshFetch();

    await apiPostJson("/api/v1/auth/signup", { email: "a@b.c", password: "long enough pw" });

    const init = initOf(fetchMock, 0);
    expect(init.method).toBe("POST");
    expect((init.headers as Record<string, string>)["Content-Type"]).toBe("application/json");
    expect(JSON.parse(init.body as string)).toEqual({ email: "a@b.c", password: "long enough pw" });
  });
});

describe("unauthenticated handler", () => {
  const notAuthenticated = () =>
    jsonResponse(
      { success: false, data: null, error: { code: "not_authenticated", message: "Log in.", details: null } },
      401,
    );

  afterEach(() => setUnauthenticatedHandler(null));

  it("is told when the API refuses for want of a session", async () => {
    const handler = vi.fn();
    setUnauthenticatedHandler(handler);
    stubFetch(notAuthenticated());

    await expect(apiPatch("/api/v1/alerts/1", { note: "n" })).rejects.toMatchObject({
      code: "not_authenticated",
      status: 401,
    });

    expect(handler).toHaveBeenCalledOnce();
  });

  it("is not told about other errors", async () => {
    const handler = vi.fn();
    setUnauthenticatedHandler(handler);
    stubFetch(
      jsonResponse(
        { success: false, data: null, error: { code: "invalid_credentials", message: "No.", details: null } },
        401,
      ),
    );

    await expect(apiPostJson("/api/v1/auth/login", {})).rejects.toBeInstanceOf(ApiError);

    expect(handler).not.toHaveBeenCalled();
  });
});
