/** The Cost tab: types and wording for the expected monthly cost (an estimate from list prices, with the cloud's own figures beside it). */
export type CostLine = { service: string; region: string; count: number; monthly: number | null; basis: string; items: string[] };
export type CostReason = { kind: string; detail: string; text: string };
export type CostSnapshot = {
  provider: string; provider_label: string; account: string; taken_at: string; currency: string; estimate_total: number; unknown_lines: number;
  last_month: number | null; forecast: number | null; price_date: string; reasons: CostReason[]; lines: CostLine[];
  gap: { amount: number; against: "forecast" | "last_month"; text: string } | null;
};
export type CostView = { snapshots: CostSnapshot[]; not_included: string[] };

const SYMBOL: Record<string, string> = { USD: "$", GBP: "£", EUR: "€", INR: "₹" };

/** An amount with its currency symbol, two decimals, thousands separators. Null is "not available", never zero. */
export function amount(n: number | null | undefined, currency = "USD"): string {
  if (n === null || n === undefined) return "Not available";
  const sym = SYMBOL[currency] ?? `${currency} `;
  return `${sym}${n.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

/** The account in a heading: AWS account numbers as is, long Azure ids shortened. */
export function accountLabel(s: Pick<CostSnapshot, "provider_label" | "account">): string {
  const a = s.account.length > 14 ? `${s.account.slice(0, 8)}…` : s.account;
  return a ? `${s.provider_label} · ${a}` : s.provider_label;
}

/** A line's amount: the number, or why there is none. */
export const lineAmount = (l: CostLine, currency = "USD") => (l.monthly === null ? "Price unknown" : amount(l.monthly, currency));
