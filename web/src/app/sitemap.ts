import type { MetadataRoute } from "next";

const PATHS = ["/", "/products/esyit-manage", "/products/esyit-manage/how-to-use", "/products/esysecure-watch", "/products/esysecure-watch/how-to-use", "/services", "/contact", "/privacy", "/terms"];

export default function sitemap(): MetadataRoute.Sitemap {
  const base = (process.env.APP_URL ?? "").replace(/\/$/, "");
  return PATHS.map((p) => ({ url: `${base}${p}` }));
}
