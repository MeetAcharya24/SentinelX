import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "@/lib/api/client";
import type { HealthStatus } from "@/lib/api/health";
import { setApiAwake } from "@/lib/api/api-awake";
import { nextDelay, useApiHealth } from "@/lib/api/use-api-health";

const HEALTH: HealthStatus = {
  status: "ok",
  version: "1.0.0",
  environment: "test",
  analyst: { mode: "deterministic", provider: null },
  threatfox_configured: false,
};
const NETWORK = new ApiError("network_error", "unreachable");

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  // The awake flag is module-level state: reset it here so a test that fails midway
  // cannot leak "awake" into the tests that follow.
  setApiAwake(false);
});

describe("nextDelay", () => {
  it("backs off and caps", () => {
    expect(nextDelay(0)).toBeLessThan(nextDelay(2));
    expect(nextDelay(50)).toBe(nextDelay(51));
  });
});

describe("useApiHealth", () => {
  it("reports waking after a network failure and keeps retrying until online", async () => {
    const fetcher = vi
      .fn<(signal: AbortSignal) => Promise<HealthStatus>>()
      .mockRejectedValueOnce(NETWORK)
      .mockRejectedValueOnce(NETWORK)
      .mockResolvedValue(HEALTH);

    const { result } = renderHook(() => useApiHealth(fetcher));
    expect(result.current.status).toBe("checking");

    await act(async () => {});
    expect(result.current.status).toBe("waking");

    await act(async () => vi.advanceTimersByTimeAsync(nextDelay(0)));
    expect(result.current.status).toBe("waking");

    await act(async () => vi.advanceTimersByTimeAsync(nextDelay(1)));
    expect(result.current).toEqual({ status: "online", data: HEALTH });
    expect(fetcher).toHaveBeenCalledTimes(3);
  });

  it("goes online at once when another request proves the API is up, without a duplicate check", async () => {
    const fetcher = vi
      .fn<(signal: AbortSignal) => Promise<HealthStatus>>()
      .mockRejectedValueOnce(NETWORK)
      .mockResolvedValue(HEALTH);

    const { result } = renderHook(() => useApiHealth(fetcher));
    await act(async () => {});
    expect(result.current.status).toBe("waking");

    await act(async () => setApiAwake(true));
    expect(result.current).toEqual({ status: "online", data: HEALTH });
    expect(fetcher).toHaveBeenCalledTimes(2);

    await act(async () => vi.advanceTimersByTimeAsync(nextDelay(5)));
    expect(fetcher).toHaveBeenCalledTimes(2);
  });

  it("reports a real API error instead of retrying forever", async () => {
    const failure = new ApiError("internal_error", "boom", 500);
    const fetcher = vi.fn<(signal: AbortSignal) => Promise<HealthStatus>>().mockRejectedValue(failure);

    const { result } = renderHook(() => useApiHealth(fetcher));
    await act(async () => {});

    expect(result.current).toEqual({ status: "error", error: failure });
    await act(async () => vi.advanceTimersByTimeAsync(60_000));
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("stops retrying on unmount", async () => {
    const fetcher = vi.fn<(signal: AbortSignal) => Promise<HealthStatus>>().mockRejectedValue(NETWORK);
    const { unmount } = renderHook(() => useApiHealth(fetcher));
    await act(async () => {});
    unmount();
    await act(async () => vi.advanceTimersByTimeAsync(120_000));
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
});
