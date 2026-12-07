"use client";

import { useEffect, useState } from "react";

import {
  hasRecentProofOfLife,
  isApiAwake,
  isWakeError,
  setApiAwake,
  subscribeApiAwake,
} from "@/lib/api/api-awake";
import { type ApiError, toApiError } from "@/lib/api/client";
import { getHealth, type HealthStatus } from "@/lib/api/health";

export type ApiHealthState =
  | { status: "checking" }
  | { status: "waking" }
  | { status: "online"; data: HealthStatus }
  | { status: "error"; error: ApiError };

const BASE_DELAY_MS = 2_000;
const MAX_DELAY_MS = 10_000;

/** Delay before retry number `attempt` (0-based): doubles from 2 s, capped at 10 s. */
export function nextDelay(attempt: number): number {
  return Math.min(BASE_DELAY_MS * 2 ** attempt, MAX_DELAY_MS);
}

export function useApiHealth(
  fetcher: (signal: AbortSignal) => Promise<HealthStatus> = getHealth,
): ApiHealthState {
  const [state, setState] = useState<ApiHealthState>({ status: "checking" });

  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;

    const check = (attempt: number) => {
      fetcher(controller.signal).then(
        (data) => {
          if (controller.signal.aborted) return;
          setApiAwake(true);
          setState({ status: "online", data });
        },
        (raw: unknown) => {
          if (controller.signal.aborted) return;
          const error = toApiError(raw);
          if (!isWakeError(error)) {
            setState({ status: "error", error });
            return;
          }
          // Real traffic succeeding is stronger evidence than this one endpoint answering, so a
          // /health failure never announces a wake-up while other requests are getting through.
          // It keeps asking (for the version details), but only the absence of any recent
          // success justifies "waking".
          const proven = hasRecentProofOfLife();
          if (!proven) setApiAwake(false);
          setState((current) =>
            proven && current.status === "online" ? current : { status: proven ? "checking" : "waking" },
          );
          timer = setTimeout(() => {
            timer = undefined;
            check(attempt + 1);
          }, nextDelay(attempt));
        },
      );
    };
    check(0);

    // Another request succeeding is proof enough: drop the waking message at once (it is
    // about to be rechecked, not known to be wrong) and re-check now instead of waiting out
    // the backoff.
    const unsubscribe = subscribeApiAwake(() => {
      if (!isApiAwake() || timer === undefined) return;
      clearTimeout(timer);
      timer = undefined;
      setState({ status: "checking" });
      check(0);
    });

    return () => {
      unsubscribe();
      controller.abort();
      clearTimeout(timer);
    };
  }, [fetcher]);

  return state;
}
