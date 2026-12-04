import { describe, expect, it } from "vitest";

import { MAX_PASSWORD_BYTES, passwordProblem, safeNext } from "@/lib/auth/api";

describe("safeNext", () => {
  it("keeps a path on this site", () => {
    expect(safeNext("/alerts?status=open")).toBe("/alerts?status=open");
    expect(safeNext("/investigations/3")).toBe("/investigations/3");
  });

  it.each([null, undefined, "", "alerts", "https://evil.example", "//evil.example", "/\\evil.example"])(
    "falls back to the dashboard for %j",
    (value) => {
      expect(safeNext(value)).toBe("/");
    },
  );
});

describe("passwordProblem", () => {
  it("accepts a long enough password", () => {
    expect(passwordProblem("correct horse battery")).toBeNull();
  });

  it("asks for ten characters", () => {
    expect(passwordProblem("short")).toMatch(/at least 10/);
  });

  it("counts bytes, not characters, against the 72-byte limit", () => {
    expect(passwordProblem("é".repeat(MAX_PASSWORD_BYTES / 2))).toBeNull();
    expect(passwordProblem("é".repeat(MAX_PASSWORD_BYTES / 2 + 1))).toMatch(/at most 72/);
  });
});
