/** Switches read on the server (and passed down to client components as plain props). */

/** EsyIT Manage can be switched off for a deployment: ESYIT_MANAGE_ENABLED=false hides it from the website, the login pages and the dashboard.
 *  Nothing is removed (the backend and the chat bots keep working); it is on unless set to exactly "false". */
export function esyitEnabled(): boolean {
  return process.env.ESYIT_MANAGE_ENABLED !== "false";
}

/** The dashboard pages that belong to EsyIT Manage only. Settings stays (the company's own settings) and so does Approvals: EsySecure Watch has its own approvals now. */
export const ESYIT_ONLY_PATH = /^\/(tickets|qa)(\/|$)/;
