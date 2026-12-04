import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AuthForm } from "@/components/auth/auth-form";
import { RequireLogin } from "@/components/auth/login-prompt";
import { AccountMenu } from "@/components/shell/account-menu";
import { ApiError } from "@/lib/api/client";
import * as authApi from "@/lib/auth/api";
import { AuthProvider } from "@/lib/auth/auth-context";

const navigation = vi.hoisted(() => ({
  replace: vi.fn(),
  search: new URLSearchParams(),
  path: "/investigations/3",
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: navigation.replace }),
  useSearchParams: () => navigation.search,
  usePathname: () => navigation.path,
}));

vi.mock("@/lib/auth/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/auth/api")>()),
  getMe: vi.fn(),
  login: vi.fn(),
  signup: vi.fn(),
  logout: vi.fn(),
}));

const ana = { id: 1, email: "ana@example.com", created_at: "2026-12-01T00:00:00Z" };
const inProvider = (node: ReactNode) => render(<AuthProvider>{node}</AuthProvider>);

beforeEach(() => {
  vi.mocked(authApi.getMe).mockResolvedValue(null);
  navigation.search = new URLSearchParams();
  navigation.replace.mockReset();
});
afterEach(cleanup);

function fill(email: string, password: string) {
  fireEvent.change(screen.getByLabelText("Email"), { target: { value: email } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: password } });
}

describe("AuthForm (login)", () => {
  it("logs in and goes to the page the visitor came from", async () => {
    vi.mocked(authApi.login).mockResolvedValue(ana);
    navigation.search = new URLSearchParams("next=/alerts");
    inProvider(<AuthForm mode="login" />);

    fill("ana@example.com", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));

    await waitFor(() => expect(navigation.replace).toHaveBeenCalledWith("/alerts"));
    expect(authApi.login).toHaveBeenCalledWith("ana@example.com", "correct horse battery");
  });

  it("never follows an address on another site", async () => {
    vi.mocked(authApi.login).mockResolvedValue(ana);
    navigation.search = new URLSearchParams("next=https://evil.example/steal");
    inProvider(<AuthForm mode="login" />);

    fill("ana@example.com", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));

    await waitFor(() => expect(navigation.replace).toHaveBeenCalledWith("/"));
  });

  it("shows the API's message for a wrong password and stays on the page", async () => {
    vi.mocked(authApi.login).mockRejectedValue(
      new ApiError("invalid_credentials", "That email and password do not match an account.", 401),
    );
    inProvider(<AuthForm mode="login" />);

    fill("ana@example.com", "wrong password!");
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));

    expect((await screen.findByRole("alert")).textContent).toMatch(/do not match an account/);
    expect(navigation.replace).not.toHaveBeenCalled();
  });

  it("sends someone who is already logged in on their way", async () => {
    vi.mocked(authApi.getMe).mockResolvedValue(ana);
    inProvider(<AuthForm mode="login" />);

    await waitFor(() => expect(navigation.replace).toHaveBeenCalledWith("/"));
  });
});

describe("AuthForm (signup)", () => {
  it("refuses a short password before anything is sent", async () => {
    inProvider(<AuthForm mode="signup" />);

    fill("ana@example.com", "short");
    fireEvent.click(screen.getByRole("button", { name: "Create account" }));

    expect((await screen.findByRole("alert")).textContent).toMatch(/at least 10/);
    expect(authApi.signup).not.toHaveBeenCalled();
  });

  it("creates the account with a long enough password", async () => {
    vi.mocked(authApi.signup).mockResolvedValue(ana);
    inProvider(<AuthForm mode="signup" />);

    fill("ana@example.com", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "Create account" }));

    await waitFor(() => expect(navigation.replace).toHaveBeenCalledWith("/"));
    expect(authApi.signup).toHaveBeenCalledWith("ana@example.com", "correct horse battery");
  });

  it("says when the email is taken", async () => {
    vi.mocked(authApi.signup).mockRejectedValue(
      new ApiError("email_taken", "An account with that email already exists.", 409),
    );
    inProvider(<AuthForm mode="signup" />);

    fill("ana@example.com", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "Create account" }));

    expect((await screen.findByRole("alert")).textContent).toMatch(/already exists/);
  });
});

describe("RequireLogin", () => {
  it("shows a visitor an invitation, not the write controls", async () => {
    inProvider(
      <RequireLogin action="add a note">
        <button>Add note</button>
      </RequireLogin>,
    );

    expect(await screen.findByText(/to add a note/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Add note" })).toBeNull();
    expect(screen.getByRole("link", { name: "Log in" }).getAttribute("href")).toBe(
      "/login?next=%2Finvestigations%2F3",
    );
    expect(screen.getByRole("link", { name: "sign up" }).getAttribute("href")).toBe(
      "/signup?next=%2Finvestigations%2F3",
    );
  });

  it("shows a logged-in user the controls", async () => {
    vi.mocked(authApi.getMe).mockResolvedValue(ana);
    inProvider(
      <RequireLogin action="add a note">
        <button>Add note</button>
      </RequireLogin>,
    );

    expect(await screen.findByRole("button", { name: "Add note" })).toBeTruthy();
    expect(screen.queryByText(/to add a note/)).toBeNull();
  });

  it("shows nothing while the session is still being checked", () => {
    vi.mocked(authApi.getMe).mockReturnValue(new Promise(() => undefined));
    const { container } = inProvider(
      <RequireLogin action="add a note">
        <button>Add note</button>
      </RequireLogin>,
    );

    expect(container.textContent).toBe("");
  });
});

describe("AccountMenu", () => {
  it("offers a visitor the way in", async () => {
    inProvider(<AccountMenu />);

    expect((await screen.findByRole("link", { name: "Log in" })).getAttribute("href")).toBe("/login");
    expect(screen.getByRole("link", { name: "Sign up" }).getAttribute("href")).toBe("/signup");
  });

  it("shows who is logged in and logs them out", async () => {
    vi.mocked(authApi.getMe).mockResolvedValue(ana);
    vi.mocked(authApi.logout).mockResolvedValue({ logged_out: true });
    inProvider(<AccountMenu />);

    expect(await screen.findByText("ana@example.com")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Log out" }));

    await waitFor(() => expect(screen.getByRole("link", { name: "Log in" })).toBeTruthy());
    expect(authApi.logout).toHaveBeenCalledOnce();
  });
});
