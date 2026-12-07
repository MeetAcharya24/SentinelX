import type { ApiError } from "@/lib/api/client";

/**
 * Whether the health check has confirmed the API is up. A free-tier API that has been idle
 * answers nothing for up to a minute, so data requests that fail meanwhile wait for this
 * signal and re-fire, instead of leaving "Retry" as the only way out.
 */
let awake = false;
// When any reply last proved the API up (repeats count even while `awake` is already true).
let lastProofAt: number | null = null;
const listeners = new Set<() => void>();

/** How long a real reply keeps counting as proof the API is up. */
export const PROOF_OF_LIFE_MS = 5 * 60_000;

// Set by the first reply and never cleared by a later failure: the interface drops its
// "waking up" notice for good once a visitor has seen the API answer.
let everAnswered = false;

export const isApiAwake = () => awake;

/** True once any reply has proven the API up, for the rest of the page session. */
export const hasApiEverAnswered = () => everAnswered;

/** Forgets all proof of life, including the session-long flag. For tests that share module state. */
export function resetApiProof(): void {
  everAnswered = false;
  setApiAwake(false);
}

/**
 * True if any request got a real answer lately. A dedicated health endpoint failing must not
 * outvote that: `/health` can be blocked by a browser extension or filter list while every
 * other endpoint answers normally.
 */
export function hasRecentProofOfLife(): boolean {
  return lastProofAt !== null && Date.now() - lastProofAt < PROOF_OF_LIFE_MS;
}

export function setApiAwake(next: boolean): void {
  lastProofAt = next ? Date.now() : null;
  if (next) everAnswered = true;
  if (awake === next) return;
  awake = next;
  listeners.forEach((listener) => listener());
}

export function subscribeApiAwake(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Network failures and non-envelope replies (the host's own 502/503 page) mean "not up yet". */
export function isWakeError(error: ApiError): boolean {
  return error.code === "network_error" || error.code === "invalid_response";
}
