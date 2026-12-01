import fs from "node:fs";
import path from "node:path";

const API = "http://127.0.0.1:8100";
const ADMIN = { "X-Admin-Token": "e2e-admin-token", "Content-Type": "application/json" };
const tmp = path.join(import.meta.dirname, ".tmp");

async function call(method: string, url: string, headers: Record<string, string>, body?: unknown) {
  const r = await fetch(API + url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  if (!r.ok) throw new Error(`${method} ${url} -> ${r.status} ${await r.text()}`);
  return r.json();
}

/** Two customers, their people, one staff member and a few tickets, created through the real API. */
export default async function globalSetup() {
  fs.mkdirSync(tmp, { recursive: true });
  const acme = await call("POST", "/admin/tenants", ADMIN, { name: "Acme Ltd", admin_email: "admin@acme.test", admin_name: "Ada Admin" });
  const globex = await call("POST", "/admin/tenants", ADMIN, { name: "Globex Inc", admin_email: "admin@globex.test", admin_name: "Gina Globex" });
  const rotato = await call("POST", "/admin/tenants", ADMIN, { name: "Rotato Ltd", admin_email: "admin@rotato.test", admin_name: "Rosa Rotato" });
  const ak = { "X-API-Key": acme.api_key, "Content-Type": "application/json" };
  const gk = { "X-API-Key": globex.api_key, "Content-Type": "application/json" };
  await call("POST", "/users", ak, { email: "boss@acme.test", name: "Bea Boss" });
  await call("POST", "/users", ak, { email: "emma@acme.test", name: "Emma Employee", manager_email: "boss@acme.test" });
  await call("POST", "/users", ak, { email: "eli@acme.test", name: "Eli Employee", manager_email: "boss@acme.test" });
  for (const [email, name] of [["paula@acme.test", "Paula Pager"], ["xena@acme.test", "Xena Xss"], ["ron@acme.test", "Ron Resolve"], ["rita@acme.test", "Rita Resolve"]]) {
    await call("POST", "/users", ak, { email, name, manager_email: "boss@acme.test" });
  }
  const jane = { email: "jane@leaky-e2e.com", name: "Jane Leaky", manager_email: "boss@acme.test" };
  await call("POST", "/users", ak, jane);
  await call("POST", "/users", ak, { email: "sam@overview-e2e.com", name: "Sam Seen", manager_email: "boss@acme.test" });
  await call("PUT", `/admin/tenants/${acme.id}/leaks`, ADMIN, { enabled: true });
  await call("PUT", `/admin/tenants/${acme.id}/watchdog`, ADMIN, { enabled: true });
  await call("PUT", `/admin/tenants/${acme.id}/compliance`, ADMIN, { enabled: true });
  await call("POST", "/users", gk, { email: "gus@globex.test", name: "Gus Globex" });
  await call("PUT", "/admin/staff/agent@it.example/tenants", ADMIN, { tenant_ids: [acme.id] });
  await call("PUT", "/admin/staff/agent2@it.example/tenants", ADMIN, { tenant_ids: [acme.id, globex.id] });

  const as = (key: string, user: string) => ({ "X-API-Key": key, "X-User-Email": user, "Content-Type": "application/json" });
  await call("POST", "/tickets", as(acme.api_key, "emma@acme.test"), { text: "Laptop screen flickers when docked" });
  await call("POST", "/tickets", as(acme.api_key, "emma@acme.test"), { text: "Please install Excel for me" });
  await call("POST", "/tickets", as(acme.api_key, "eli@acme.test"), { text: "Eli's keyboard has sticky keys" });
  await call("POST", "/tickets", as(globex.api_key, "gus@globex.test"), { text: "GLOBEX-ONLY ticket about a monitor" });

  fs.writeFileSync(path.join(tmp, "seed.json"), JSON.stringify({ acme, globex, rotato }));
}
