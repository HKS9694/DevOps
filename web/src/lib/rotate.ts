import { ApiError } from "./backend";

export type RotateOutcome = { kind: "reauth" } | { kind: "error"; message: string };

/** Maps a failed rotation to what the user should see. A stale sign-in means: sign in again. */
export function rotateOutcome(e: unknown): RotateOutcome {
  if (e instanceof ApiError) {
    if (e.status === 401 && e.code === "reauth_required") return { kind: "reauth" };
    if (e.status === 403) return { kind: "error", message: "Only company administrators can rotate the API key." };
  }
  return { kind: "error", message: "The key could not be rotated. Please try again." };
}
