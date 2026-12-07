"use client";

import { useCallback, useEffect, useState } from "react";

import { isApiAwake, isWakeError, subscribeApiAwake } from "@/lib/api/api-awake";
import { nextDelay } from "@/lib/api/use-api-health";

import { type ApiError, toApiError } from "@/lib/api/client";

export type QueryState<T> =
  | { status: "loading" }
  | { status: "success"; data: T }
  | { status: "error"; error: ApiError };

/**
 * Re-fires allowed when the API already reports awake but a data request still failed. The
 * health check stops polling once it has seen the API up, so a free-tier instance that falls
 * asleep later still reads as awake: with the backoff delays (2, 4, 8, then 10 s) nine retries
 * span about 75 s, longer than a cold start, before the card leaves only "Try again".
 */
const MAX_AWAKE_RETRIES = 9;

type Fetcher<T> = (signal: AbortSignal) => Promise<T>;

/**
 * Runs a fetcher on mount and exposes loading / success / error state plus a
 * retry. `fetcher` must be referentially stable (module-level or memoised).
 */
export function useApiQuery<T>(fetcher: Fetcher<T>) {
  const [state, setState] = useState<QueryState<T>>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [autoRetries, setAutoRetries] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    fetcher(controller.signal).then(
      (data) => {
        if (controller.signal.aborted) return;
        setAutoRetries(0);
        setState({ status: "success", data });
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        setState({ status: "error", error: toApiError(error) });
      },
    );
    return () => controller.abort();
  }, [fetcher, attempt]);

  const reload = useCallback(() => {
    setState({ status: "loading" });
    setAttempt((current) => current + 1);
  }, []);

  const retry = useCallback(() => {
    setAutoRetries(0);
    reload();
  }, [reload]);

  // A failure that looks like a cold start recovers on its own: re-fire as soon as the health
  // check confirms the API is awake (or, if it already is, a couple of times with backoff).
  useEffect(() => {
    if (state.status !== "error" || !isWakeError(state.error)) return;
    if (isApiAwake()) {
      if (autoRetries >= MAX_AWAKE_RETRIES) return;
      const timer = setTimeout(() => {
        setAutoRetries((count) => count + 1);
        reload();
      }, nextDelay(autoRetries));
      return () => clearTimeout(timer);
    }
    return subscribeApiAwake(() => {
      if (isApiAwake()) reload();
    });
  }, [state, autoRetries, reload]);

  /** True while a cold-start failure is on screen but another attempt will still fire on its own. */
  const autoRetrying =
    state.status === "error" &&
    isWakeError(state.error) &&
    (!isApiAwake() || autoRetries < MAX_AWAKE_RETRIES);

  return { state, retry, autoRetrying };
}
