"use client";

import { useEffect, useState } from "react";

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

/**
 * A free-tier API that has been idle can take about a minute to wake. Network-level
 * failures and non-envelope responses (the host's own 502/503 page) mean "not up yet",
 * so they are retried with backoff and never reported as a failure.
 */
function isStillWaking(error: ApiError): boolean {
  return error.code === "network_error" || error.code === "invalid_response";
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
          if (!controller.signal.aborted) setState({ status: "online", data });
        },
        (raw: unknown) => {
          if (controller.signal.aborted) return;
          const error = toApiError(raw);
          if (!isStillWaking(error)) {
            setState({ status: "error", error });
            return;
          }
          setState({ status: "waking" });
          timer = setTimeout(() => check(attempt + 1), nextDelay(attempt));
        },
      );
    };
    check(0);

    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [fetcher]);

  return state;
}
