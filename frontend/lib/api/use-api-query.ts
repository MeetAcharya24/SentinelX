"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { isApiAwake, isWakeError, subscribeApiAwake } from "@/lib/api/api-awake";
import { nextDelay } from "@/lib/api/use-api-health";

import { type ApiError, toApiError } from "@/lib/api/client";

export type QueryState<T> =
  | { status: "loading" }
  | { status: "success"; data: T }
  | { status: "error"; error: ApiError };

/** Re-fires allowed when the API already reports awake but a data request still failed. */
const MAX_AWAKE_RETRIES = 2;

type Fetcher<T> = (signal: AbortSignal) => Promise<T>;

/**
 * Runs a fetcher on mount and exposes loading / success / error state plus a
 * retry. `fetcher` must be referentially stable (module-level or memoised).
 */
export function useApiQuery<T>(fetcher: Fetcher<T>) {
  const [state, setState] = useState<QueryState<T>>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  const autoRetries = useRef(0);

  useEffect(() => {
    const controller = new AbortController();
    fetcher(controller.signal).then(
      (data) => {
        if (controller.signal.aborted) return;
        setState({ status: "success", data });
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        setState({ status: "error", error: toApiError(error) });
      },
    );
    return () => controller.abort();
  }, [fetcher, attempt]);

  const retry = useCallback(() => {
    setState({ status: "loading" });
    setAttempt((current) => current + 1);
  }, []);

  // A failure that looks like a cold start recovers on its own: re-fire as soon as the health
  // check confirms the API is awake (or, if it already is, a couple of times with backoff).
  useEffect(() => {
    if (state.status === "success") autoRetries.current = 0;
    if (state.status !== "error" || !isWakeError(state.error)) return;
    if (isApiAwake()) {
      if (autoRetries.current >= MAX_AWAKE_RETRIES) return;
      const timer = setTimeout(() => {
        autoRetries.current += 1;
        retry();
      }, nextDelay(autoRetries.current));
      return () => clearTimeout(timer);
    }
    return subscribeApiAwake(() => {
      if (isApiAwake()) retry();
    });
  }, [state, retry]);

  return { state, retry };
}
