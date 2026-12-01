// Bundles the extension into dist/. The company API origin is fixed at build time and is the only non-AI host the
// extension may contact (least privilege): SHADOW_AI_API_ORIGIN=https://api.example.com npm run build
import { build } from "esbuild";
import { cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";

const origin = process.env.SHADOW_AI_API_ORIGIN ?? "https://api.example.invalid";
if (!/^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(origin)) throw new Error("SHADOW_AI_API_ORIGIN must be an https origin without a path");

// read the hosts from the TypeScript catalog by bundling it once
const cat = await build({ entryPoints: ["src/catalog.ts"], bundle: true, write: false, format: "esm" });
const { SITES } = await import("data:text/javascript;base64," + Buffer.from(cat.outputFiles[0].text).toString("base64"));
const hosts = Object.values(SITES).flatMap((s) => s.hosts);
const matches = [...new Set(hosts)].map((h) => `https://${h}/*`);

rmSync("dist", { recursive: true, force: true });
mkdirSync("dist");
const common = { bundle: true, format: "iife", target: "chrome120", minify: false, define: { __API_ORIGIN__: JSON.stringify(origin) } };
for (const [src, out] of [["src/background.ts", "background.js"], ["src/content.ts", "content.js"], ["src/popup.ts", "popup.js"]]) {
  await build({ ...common, entryPoints: [src], outfile: `dist/${out}` });
}
cpSync("src/popup.html", "dist/popup.html");
cpSync("managed_schema.json", "dist/managed_schema.json");
writeFileSync("dist/manifest.json", JSON.stringify({
  manifest_version: 3, name: "EsySecure Watch: Shadow AI Guard", version: "0.1.0",
  description: "Warns before sensitive company data is sent to AI websites. Turned on by your company.",
  minimum_chrome_version: "120",
  permissions: ["storage", "alarms"],
  host_permissions: [...matches, `${origin}/*`],
  background: { service_worker: "background.js" },
  content_scripts: [{ matches, js: ["content.js"], run_at: "document_idle", all_frames: false }],
  action: { default_popup: "popup.html", default_title: "Shadow AI Guard" },
  storage: { managed_schema: "managed_schema.json" },
  content_security_policy: { extension_pages: "script-src 'self'; object-src 'self'" },
}, null, 2));
console.log(`built dist/ (${matches.length} AI hosts, API ${origin})`);
