import { apiGet, apiPostJson } from "@/lib/api/client";
import { WAKE_REQUEST_TIMEOUT_MS } from "@/lib/api/wake-retry";

export type User = { id: number; email: string; created_at: string };

export const MIN_PASSWORD_LENGTH = 10;
/** bcrypt reads only the first 72 bytes, so the API refuses longer passwords outright. */
export const MAX_PASSWORD_BYTES = 72;

/** The logged-in account, or `null` for a visitor (not an error: browsing is public). */
export function getMe(signal?: AbortSignal): Promise<User | null> {
  return apiGet<User | null>("/api/v1/auth/me", signal);
}

// Login and signup are often the first thing a visitor does, so they may be the request that
// wakes a sleeping free-tier API: each attempt is allowed a whole cold start.
const AUTH_OPTIONS = { timeoutMs: WAKE_REQUEST_TIMEOUT_MS };

export function signup(email: string, password: string): Promise<User> {
  return apiPostJson<User>("/api/v1/auth/signup", { email, password }, AUTH_OPTIONS);
}

export function login(email: string, password: string): Promise<User> {
  return apiPostJson<User>("/api/v1/auth/login", { email, password }, AUTH_OPTIONS);
}

export function logout(): Promise<{ logged_out: boolean }> {
  return apiPostJson<{ logged_out: boolean }>("/api/v1/auth/logout", {});
}

/** A problem with a new password that can be told to the person before anything is sent. */
export function passwordProblem(password: string): string | null {
  if (password.length < MIN_PASSWORD_LENGTH) {
    return `Use at least ${MIN_PASSWORD_LENGTH} characters.`;
  }
  if (new TextEncoder().encode(password).length > MAX_PASSWORD_BYTES) {
    return `Use at most ${MAX_PASSWORD_BYTES} bytes (about ${MAX_PASSWORD_BYTES} plain characters).`;
  }
  return null;
}

/**
 * Where to go after logging in. Only a path on this site is honoured: an absolute or
 * protocol-relative address in `?next=` would turn the login page into an open redirect.
 */
export function safeNext(next: string | null | undefined): string {
  if (!next || !next.startsWith("/") || next.startsWith("//") || next.includes("\\")) return "/";
  return next;
}
