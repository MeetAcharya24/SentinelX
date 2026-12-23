import { setApiAwake } from "@/lib/api/api-awake";

export const API_BASE_URL = (
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000"
).replace(/\/+$/, "");

/**
 * Called when the API says the session is missing or expired (`not_authenticated`), so the
 * signed-in state shown in the interface can follow the server instead of drifting from it.
 */
let onUnauthenticated: (() => void) | null = null;

export function setUnauthenticatedHandler(handler: (() => void) | null): void {
  onUnauthenticated = handler;
}

export type ApiErrorDetail = { field: string; message: string };

export class ApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number | null = null,
    readonly details: ApiErrorDetail[] | null = null,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

type Envelope<T> =
  | { success: true; data: T; error: null }
  | {
      success: false;
      data: null;
      error: { code: string; message: string; details: ApiErrorDetail[] | null };
    };

function isEnvelope(value: unknown): value is Envelope<unknown> {
  if (typeof value !== "object" || value === null) return false;
  const { success, error } = value as { success?: unknown; error?: unknown };
  if (success === true) return true;
  if (success !== false || typeof error !== "object" || error === null) return false;
  const { code, message } = error as { code?: unknown; message?: unknown };
  return typeof code === "string" && typeof message === "string";
}

export function toApiError(error: unknown): ApiError {
  if (error instanceof ApiError) return error;
  return new ApiError("unknown_error", "Something went wrong.");
}

type RequestOptions = RequestInit & {
  /** Give up after this long and report a network error (fetch itself never times out). */
  timeoutMs?: number;
};

async function request<T>(path: string, { timeoutMs, ...init }: RequestOptions): Promise<T> {
  const timeout = timeoutMs === undefined ? null : new AbortController();
  const timer = timeout ? setTimeout(() => timeout.abort(), timeoutMs) : undefined;
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      signal: timeout ? timeout.signal : init.signal,
      // The session lives in an httpOnly cookie the page cannot read; `include` is what makes
      // the browser send it to the API's origin (and accept the one login sets).
      credentials: "include",
      headers: { Accept: "application/json", ...init.headers },
    });
  } catch (error) {
    if (init.signal?.aborted) throw error;
    throw new ApiError(
      "network_error",
      timeout?.signal.aborted
        ? "The SentinelX API took too long to answer."
        : "Cannot reach the SentinelX API. Check that the backend is running.",
    );
  } finally {
    clearTimeout(timer);
  }

  const body: unknown = await response.json().catch(() => null);
  // Any reply in the API's own envelope, success or error, proves it is up.
  if (isEnvelope(body)) setApiAwake(true);
  if (!isEnvelope(body)) {
    throw new ApiError(
      "invalid_response",
      "The API returned an unexpected response.",
      response.status,
    );
  }
  if (!body.success) {
    const { code, message, details } = body.error;
    if (code === "not_authenticated") onUnauthenticated?.();
    throw new ApiError(code, message, response.status, details);
  }
  return body.data as T;
}

/** GETs a backend path and unwraps the response envelope, or throws `ApiError`. */
export function apiGet<T>(path: string, signal?: AbortSignal): Promise<T> {
  return request<T>(path, { signal });
}

/** POSTs with no body (an action such as a refresh) and unwraps the envelope. */
export function apiPost<T>(path: string): Promise<T> {
  return request<T>(path, { method: "POST" });
}

/** POSTs a JSON body (for example login credentials) and unwraps the envelope. */
export function apiPostJson<T>(
  path: string,
  body: unknown,
  options: { timeoutMs?: number } = {},
): Promise<T> {
  return request<T>(path, {
    ...options,
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

/** PATCHes JSON to a backend path and unwraps the envelope. */
export function apiPatch<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

/** POSTs a raw body (for example a CSV file) and unwraps the envelope. */
export function apiPostRaw<T>(path: string, body: BodyInit, contentType: string): Promise<T> {
  return request<T>(path, { method: "POST", headers: { "Content-Type": contentType }, body });
}
