import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { FirstVisitCard } from "@/components/about/first-visit-card";

beforeEach(() => window.localStorage.clear());
afterEach(cleanup);

describe("FirstVisitCard", () => {
  it("shows for a new visitor and stays hidden after dismissal", () => {
    const { unmount } = render(<FirstVisitCard />);
    expect(screen.getByRole("link", { name: /1-minute overview/i }).getAttribute("href")).toBe("/about");

    fireEvent.click(screen.getByRole("button", { name: /dismiss/i }));
    expect(screen.queryByText("New here?")).toBeNull();

    unmount();
    render(<FirstVisitCard />);
    expect(screen.queryByText("New here?")).toBeNull();
  });
});
