import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Sidebar } from "@/components/shell/sidebar";

vi.mock("next/navigation", () => ({ usePathname: () => "/" }));

afterEach(cleanup);

describe("Sidebar", () => {
  it("no longer lists Anomaly Detection and links Assets & Inventory", () => {
    render(<Sidebar />);
    expect(screen.queryByText("Anomaly Detection")).toBeNull();
    expect(screen.getByRole("link", { name: /assets & inventory/i }).getAttribute("href")).toBe("/assets");
  });

  it("links Reports to its page", () => {
    render(<Sidebar />);
    expect(screen.getByRole("link", { name: /reports/i }).getAttribute("href")).toBe("/reports");
    expect(screen.queryByText(/coming soon/i)).toBeNull();
  });

  it("links the AI Security Analyst to its page", () => {
    render(<Sidebar />);
    expect(screen.getByRole("link", { name: /ai security analyst/i }).getAttribute("href")).toBe("/analyst");
  });
});
