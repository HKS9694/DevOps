import type { MetadataRoute } from "next";

import { esyitEnabled } from "@/lib/features";

const PATHS = ["/", "/products/esyit-manage", "/products/esyit-manage/how-to-use", "/products/esysecure-watch", "/products/esysecure-watch/how-to-use", "/services", "/contact", "/privacy", "/terms"];

export default function sitemap(): MetadataRoute.Sitemap {
  const base = (process.env.APP_URL ?? "").replace(/\/$/, "");
  return PATHS.filter((p) => esyitEnabled() || !p.startsWith("/products/esyit-manage")).map((p) => ({ url: `${base}${p}` }));
}
