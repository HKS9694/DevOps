/** The two products and which pages belong to which. The dashboard shows one product's menu at a time. */
export type Product = "esyit" | "secure";

export const PRODUCTS: Record<Product, { name: string; slug: string; home: string; tagline: string }> = {
  esyit: { name: "EsyIT Manage", slug: "esyit-manage", home: "/tickets", tagline: "A helpdesk your staff can message" },
  secure: { name: "EsySecure Watch", slug: "esysecure-watch", home: "/overview", tagline: "Security checks that say what to fix" },
};

const SECURE = /^\/(overview|security|cloud|compliance|shadow-ai|keys|backups|agents|alerts)(\/|$)/;
const ESYIT = /^\/(tickets|approvals|qa|settings)(\/|$)/;

/** Which product a dashboard path belongs to (null for anything else, such as the public site). */
export function productOf(pathname: string): Product | null {
  const path = pathname.split("?")[0] ?? "";
  if (SECURE.test(path)) return "secure";
  if (ESYIT.test(path)) return "esyit";
  return null;
}

export function productBySlug(slug: string): Product | null {
  return (Object.keys(PRODUCTS) as Product[]).find((p) => PRODUCTS[p].slug === slug) ?? null;
}

/** Where to go after signing in to `product`: the page asked for if it belongs to that product, else the product's own home. */
export function landingFor(product: Product, returnTo: string | null | undefined): string {
  return returnTo && returnTo !== "/" && productOf(returnTo) === product ? returnTo : PRODUCTS[product].home;
}
