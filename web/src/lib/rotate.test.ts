import { describe, expect, it } from "vitest";
import { ApiError } from "./backend";
import { rotateOutcome } from "./rotate";

describe("rotateOutcome", () => {
  it("a stale sign-in means: sign in again", () => {
    expect(rotateOutcome(new ApiError(401, "reauth_required"))).toEqual({ kind: "reauth" });
  });
  it("non-admins get a clear message", () => {
    expect(rotateOutcome(new ApiError(403, "tenant admin required"))).toEqual({ kind: "error", message: "Only company administrators can rotate the API key." });
  });
  it("anything else is generic and leaks nothing", () => {
    const out = rotateOutcome(new ApiError(502, "backend_unavailable SECRET")) as { message: string };
    expect(out.message).toBe("The key could not be rotated. Please try again.");
    expect(rotateOutcome(new Error("boom"))).toEqual({ kind: "error", message: "The key could not be rotated. Please try again." });
    expect(rotateOutcome(new ApiError(401, "invalid_token")).kind).toBe("error"); // only reauth_required re-prompts
  });
});
