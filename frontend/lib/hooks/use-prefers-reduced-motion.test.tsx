import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { usePrefersReducedMotion } from "@/lib/hooks/use-prefers-reduced-motion";
import { writeMotionOverride } from "@/lib/motion-override";

function stubSystem(matches: boolean) {
  vi.stubGlobal(
    "matchMedia",
    vi.fn().mockReturnValue({ matches, addEventListener: vi.fn(), removeEventListener: vi.fn() }),
  );
}

afterEach(() => {
  cleanup();
  writeMotionOverride(false);
});

describe("usePrefersReducedMotion", () => {
  it("follows the in-app override even when the system allows motion", () => {
    stubSystem(false);
    const { result } = renderHook(() => usePrefersReducedMotion());
    expect(result.current).toBe(false);

    act(() => writeMotionOverride(true));

    expect(result.current).toBe(true);
    expect(document.documentElement.dataset.motion).toBe("reduced");
  });

  it("stays reduced when the system asks for it and the override is off", () => {
    stubSystem(true);
    const { result } = renderHook(() => usePrefersReducedMotion());
    expect(result.current).toBe(true);
  });

  it("clears the html attribute when the override is switched off", () => {
    stubSystem(false);
    writeMotionOverride(true);
    writeMotionOverride(false);
    expect(document.documentElement.dataset.motion).toBeUndefined();
  });
});
