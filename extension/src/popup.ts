const set = (id: string, text: string) => { const el = document.getElementById(id); if (el) el.textContent = text; };

chrome.runtime.sendMessage({ type: "status" }, (s: { enabled: boolean; notice_version: string | null; sites: string[] } | undefined) => {
  if (!s?.enabled) { set("state", "Inactive. Your company has not turned this on, so the extension does nothing."); return; }
  set("state", "Active on: " + s.sites.join(", "));
});
