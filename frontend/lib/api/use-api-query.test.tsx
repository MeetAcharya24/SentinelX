import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { setApiAwake } from "@/lib/api/api-awake";
import { ApiError } from "@/lib/api/client";
import { useApiQuery } from "@/lib/api/use-api-query";

type Fetcher = (signal: AbortSignal) => Promise<string>;

function deferred() {
  let resolve!: (value: string) => void;
  const promise = new Promise<string>((settle) => {
    resolve = settle;
  });
  return { promise, resolve };
}

afterEach(cleanup);

describe("useApiQuery", () => {
  it("ignores a response that arrives after a retry superseded it", async () => {
    const first = deferred();
    const second = deferred();
    const fetcher = vi
      .fn<Fetcher>()
      .mockReturnValueOnce(first.promise)
      .mockReturnValueOnce(second.promise);

    const { result } = renderHook(() => useApiQuery(fetcher));
    act(() => result.current.retry());
    await act(async () => first.resolve("stale"));

    expect(result.current.state).toEqual({ status: "loading" });

    await act(async () => second.resolve("fresh"));

    expect(result.current.state).toEqual({ status: "success", data: "fresh" });
  });

  it("aborts the in-flight request on unmount", () => {
    const fetcher = vi.fn<Fetcher>(() => new Promise<string>(() => {}));

    const { unmount } = renderHook(() => useApiQuery(fetcher));
    const signal = fetcher.mock.calls[0][0];
    expect(signal.aborted).toBe(false);

    unmount();

    expect(signal.aborted).toBe(true);
  });
});

describe("useApiQuery cold-start recovery", () => {
  afterEach(() => setApiAwake(false));

  it("re-fires a network failure once the API is confirmed awake", async () => {
    setApiAwake(false);
    const fetcher = vi
      .fn<Fetcher>()
      .mockRejectedValueOnce(new ApiError("network_error", "down"))
      .mockResolvedValue("data");

    const { result } = renderHook(() => useApiQuery(fetcher));
    await act(async () => {});
    expect(result.current.state.status).toBe("error");
    expect(fetcher).toHaveBeenCalledTimes(1);

    await act(async () => setApiAwake(true));
    await act(async () => {});

    expect(result.current.state).toEqual({ status: "success", data: "data" });
    expect(fetcher).toHaveBeenCalledTimes(2);
  });

  it("does not auto-retry a real API error", async () => {
    setApiAwake(false);
    const fetcher = vi.fn<Fetcher>().mockRejectedValue(new ApiError("not_found", "nope", 404));

    const { result } = renderHook(() => useApiQuery(fetcher));
    await act(async () => {});
    await act(async () => setApiAwake(true));
    await act(async () => {});

    expect(result.current.state.status).toBe("error");
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("stops after a bounded number of retries when the API reports awake but keeps failing", async () => {
    vi.useFakeTimers();
    setApiAwake(true);
    const fetcher = vi.fn<Fetcher>().mockRejectedValue(new ApiError("network_error", "down"));

    const { result } = renderHook(() => useApiQuery(fetcher));
    for (let step = 0; step < 10; step++) {
      await act(async () => vi.advanceTimersByTimeAsync(20_000));
    }
    vi.useRealTimers();

    expect(fetcher).toHaveBeenCalledTimes(10);
    expect(result.current.autoRetrying).toBe(false);
  });

  it("keeps retrying long enough to outlast a cold start that begins after the API was awake", async () => {
    vi.useFakeTimers();
    setApiAwake(true);
    const start = Date.now();
    const fetcher = vi.fn<Fetcher>(async () => {
      if (Date.now() - start < 60_000) throw new ApiError("network_error", "down");
      return "data";
    });

    const { result } = renderHook(() => useApiQuery(fetcher));
    for (let step = 0; step < 10; step++) {
      await act(async () => vi.advanceTimersByTimeAsync(10_000));
    }
    vi.useRealTimers();

    expect(result.current.state).toEqual({ status: "success", data: "data" });
  });

  it("reports that it is retrying on its own while a cold-start failure is pending", async () => {
    setApiAwake(false);
    const fetcher = vi.fn<Fetcher>().mockRejectedValue(new ApiError("network_error", "down"));

    const { result } = renderHook(() => useApiQuery(fetcher));
    await act(async () => {});

    expect(result.current.state.status).toBe("error");
    expect(result.current.autoRetrying).toBe(true);
  });

  it("does not report auto-retrying for a real API error", async () => {
    setApiAwake(true);
    const fetcher = vi.fn<Fetcher>().mockRejectedValue(new ApiError("not_found", "nope", 404));

    const { result } = renderHook(() => useApiQuery(fetcher));
    await act(async () => {});

    expect(result.current.autoRetrying).toBe(false);
  });
});
