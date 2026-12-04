import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { setApiAwake } from "@/lib/api/api-awake";
import { ApiError, apiPatch } from "@/lib/api/client";
import * as authApi from "@/lib/auth/api";
import { AuthProvider, useAuth } from "@/lib/auth/auth-context";

vi.mock("@/lib/auth/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/auth/api")>()),
  getMe: vi.fn(),
  login: vi.fn(),
  signup: vi.fn(),
  logout: vi.fn(),
}));

const ana = { id: 1, email: "ana@example.com", created_at: "2026-12-01T00:00:00Z" };

function Probe() {
  const auth = useAuth();
  return (
    <div>
      <p data-testid="state">
        {auth.status === "authenticated" ? `in:${auth.user.email}` : auth.status}
      </p>
      <button onClick={() => void auth.login("ana@example.com", "pw")}>login</button>
      <button onClick={() => void auth.logout().catch(() => undefined)}>logout</button>
    </div>
  );
}

const state = () => screen.getByTestId("state").textContent;
const renderProbe = () =>
  render(
    <AuthProvider>
      <Probe />
    </AuthProvider>,
  );

beforeEach(() => {
  vi.mocked(authApi.getMe).mockResolvedValue(null);
  setApiAwake(false);
});
afterEach(cleanup);

describe("AuthProvider", () => {
  it("starts as loading, then a visitor when the API says nobody is logged in", async () => {
    renderProbe();

    expect(state()).toBe("loading");
    await waitFor(() => expect(state()).toBe("anonymous"));
  });

  it("knows the logged-in account from the API", async () => {
    vi.mocked(authApi.getMe).mockResolvedValue(ana);

    renderProbe();

    await waitFor(() => expect(state()).toBe("in:ana@example.com"));
  });

  it("logs in and out", async () => {
    vi.mocked(authApi.login).mockResolvedValue(ana);
    vi.mocked(authApi.logout).mockResolvedValue({ logged_out: true });
    renderProbe();
    await waitFor(() => expect(state()).toBe("anonymous"));

    act(() => screen.getByText("login").click());
    await waitFor(() => expect(state()).toBe("in:ana@example.com"));
    act(() => screen.getByText("logout").click());

    await waitFor(() => expect(state()).toBe("anonymous"));
  });

  it("is logged out even when the logout request itself fails", async () => {
    vi.mocked(authApi.getMe).mockResolvedValue(ana);
    vi.mocked(authApi.logout).mockRejectedValue(new ApiError("network_error", "down"));
    renderProbe();
    await waitFor(() => expect(state()).toBe("in:ana@example.com"));

    act(() => screen.getByText("logout").click());

    await waitFor(() => expect(state()).toBe("anonymous"));
  });

  it("drops to logged out when any request is refused for want of a session", async () => {
    vi.mocked(authApi.getMe).mockResolvedValue(ana);
    renderProbe();
    await waitFor(() => expect(state()).toBe("in:ana@example.com"));
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              success: false,
              data: null,
              error: { code: "not_authenticated", message: "Log in.", details: null },
            }),
            { status: 401 },
          ),
        ),
      ),
    );

    await act(async () => {
      await apiPatch("/api/v1/alerts/1", { note: "n" }).catch(() => undefined);
    });

    expect(state()).toBe("anonymous");
  });

  it("asks again once the API is awake if the first answer never arrived", async () => {
    vi.mocked(authApi.getMe)
      .mockRejectedValueOnce(new ApiError("network_error", "waking"))
      .mockResolvedValue(ana);
    renderProbe();
    await waitFor(() => expect(state()).toBe("anonymous"));

    act(() => setApiAwake(true));

    await waitFor(() => expect(state()).toBe("in:ana@example.com"));
  });
});
