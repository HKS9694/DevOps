import type { MetadataRoute } from "next";

/** The company website may be indexed; the signed-in dashboard and the API routes may not. */
export default function robots(): MetadataRoute.Robots {
  const base = (process.env.APP_URL ?? "").replace(/\/$/, "");
  return {
    rules: [{ userAgent: "*", allow: "/", disallow: ["/tickets", "/approvals", "/qa", "/settings", "/overview", "/security", "/cloud", "/compliance", "/shadow-ai", "/keys", "/backups", "/agents", "/auth/", "/api/", "/login"] }],
    ...(base ? { sitemap: `${base}/sitemap.xml` } : {}),
  };
}
