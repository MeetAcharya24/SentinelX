import type { ApiError } from "@/lib/api/client";

/**
 * Whether the health check has confirmed the API is up. A free-tier API that has been idle
 * answers nothing for up to a minute, so data requests that fail meanwhile wait for this
 * signal and re-fire, instead of leaving "Retry" as the only way out.
 */
let awake = false;
const listeners = new Set<() => void>();

export const isApiAwake = () => awake;

export function setApiAwake(next: boolean): void {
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
