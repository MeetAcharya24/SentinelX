import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { REPO_URL, SettingsView } from "@/components/settings/settings-view";
import { writeMotionOverride } from "@/lib/motion-override";

beforeEach(() => {
  // A /health request that never answers: the worst case for an "API: checking…" row.
  vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>(() => {})));
});

afterEach(() => {
  cleanup();
  writeMotionOverride(false);
  vi.unstubAllGlobals();
});

describe("SettingsView", () => {
  it("shows version info and links to the repository", () => {
    render(<SettingsView />);
    expect(screen.getByText(/^v\d/)).toBeTruthy();
    expect(screen.getByRole("link", { name: /source code on github/i }).getAttribute("href")).toBe(REPO_URL);
  });

  it("has no API status row that could read 'checking' or 'waking' forever", () => {
    render(<SettingsView />);
    expect(screen.queryByText("API")).toBeNull();
    expect(screen.queryByText(/checking|waking/i)).toBeNull();
  });

  it("toggles the reduced-motion override", () => {
    render(<SettingsView />);
    const toggle = screen.getByRole("switch", { name: /reduce motion/i });
    expect(toggle.getAttribute("aria-checked")).toBe("false");

    fireEvent.click(toggle);

    expect(toggle.getAttribute("aria-checked")).toBe("true");
    expect(document.documentElement.dataset.motion).toBe("reduced");
  });
});
