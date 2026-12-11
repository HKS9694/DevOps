/** EsyIT Manage (the helpdesk) now lives in its own repository (Esy-IT). This site no longer offers it: the website says "coming later",
 *  the login offers only EsySecure Watch, and the old helpdesk addresses lead to the security overview. */
export function esyitEnabled(): boolean {
  return false;
}

/** Old helpdesk addresses (bookmarks): sent to the security overview. */
export const ESYIT_ONLY_PATH = /^\/(tickets|qa)(\/|$)/;
