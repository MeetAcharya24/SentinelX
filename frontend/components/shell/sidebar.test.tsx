import { cleanup, fireEvent, render, screen } from "@testing-library/react";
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

  it("explains Reports on click, not only on hover, and toggles it away", () => {
    render(<Sidebar />);
    expect(screen.queryByText(/will let you export incident summaries/i)).toBeNull();

    const reports = screen.getByRole("button", { name: /reports/i });
    expect(reports.getAttribute("aria-expanded")).toBe("false");

    fireEvent.click(reports);
    expect(screen.getByRole("status").textContent).toBe("Coming soon — will let you export incident summaries");
    expect(reports.getAttribute("aria-expanded")).toBe("true");

    fireEvent.click(reports);
    expect(screen.queryByRole("status")).toBeNull();
  });
});
