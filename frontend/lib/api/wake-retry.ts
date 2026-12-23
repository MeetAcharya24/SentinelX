import { isWakeError } from "@/lib/api/api-awake";
import { toApiError } from "@/lib/api/client";
import { nextDelay } from "@/lib/api/use-api-health";

/**
 * How long one attempt may take. Free-tier hosting holds a request open while the instance
 * boots, which was measured at about a minute, so this has to outlast a whole cold start.
 */
export const WAKE_REQUEST_TIMEOUT_MS = 75_000;

/** No new attempt starts once this long has passed since the first one. */
export const WAKE_RETRY_BUDGET_MS = 100_000;

type WakeRetryOptions = {
  /** Called before each retry, so the interface can say the API is waking up. */
  onRetry?: () => void;
  budgetMs?: number;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
};

const realSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/**
 * Runs `attempt`, and while it fails only because the API is not up yet (no reply, or the
 * host's own error page) runs it again with the same backoff as the health check. Any real
 * answer from the API, including an error such as a wrong password, ends the loop at once.
 */
export async function withWakeRetry<T>(
  attempt: () => Promise<T>,
  { onRetry, budgetMs = WAKE_RETRY_BUDGET_MS, sleep = realSleep, now = Date.now }: WakeRetryOptions = {},
): Promise<T> {
  const startedAt = now();
  for (let tries = 0; ; tries++) {
    try {
      return await attempt();
    } catch (raw) {
      const error = toApiError(raw);
      const delay = nextDelay(tries);
      if (!isWakeError(error) || now() - startedAt + delay >= budgetMs) throw error;
      onRetry?.();
      await sleep(delay);
    }
  }
}
