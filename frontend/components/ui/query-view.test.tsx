import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { ErrorNotice } from "@/components/ui/query-view";

describe("ErrorNotice", () => {
  afterEach(cleanup);

  it("says the request will retry on its own while a cold start is pending", () => {
    render(<ErrorNotice message="Could not reach the API." onRetry={() => {}} autoRetrying />);

    expect(screen.getByText(/retrying automatically/i)).toBeDefined();
    expect(screen.getByRole("button", { name: "Try again" })).toBeDefined();
  });

  it("shows only the error and the manual retry once automatic retries are done", () => {
    render(<ErrorNotice message="Could not reach the API." onRetry={() => {}} />);

    expect(screen.queryByText(/retrying automatically/i)).toBeNull();
    expect(screen.getByRole("button", { name: "Try again" })).toBeDefined();
  });
});
