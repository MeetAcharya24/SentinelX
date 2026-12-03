import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { REPO_URL, SettingsView } from "@/components/settings/settings-view";
import { writeMotionOverride } from "@/lib/motion-override";

vi.mock("@/lib/api/use-api-health", () => ({
  useApiHealth: () => ({ status: "online", data: { version: "9.9.9", environment: "test" } }),
}));

afterEach(() => {
  cleanup();
  writeMotionOverride(false);
});

describe("SettingsView", () => {
  it("shows version info and links to the repository", () => {
    render(<SettingsView />);
    expect(screen.getByText("v9.9.9 (test)")).toBeTruthy();
    expect(screen.getByRole("link", { name: /source code on github/i }).getAttribute("href")).toBe(REPO_URL);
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
