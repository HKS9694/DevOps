// The same lists as backend/app/shadow_ai/catalog.py. A backend test compares them; change both together.
export const SITES: Record<string, { name: string; hosts: string[] }> = {
  chatgpt: { name: "ChatGPT", hosts: ["chatgpt.com", "chat.openai.com"] },
  claude: { name: "Claude", hosts: ["claude.ai"] },
  gemini: { name: "Gemini", hosts: ["gemini.google.com"] },
  copilot: { name: "Microsoft Copilot", hosts: ["copilot.microsoft.com"] },
  perplexity: { name: "Perplexity", hosts: ["www.perplexity.ai", "perplexity.ai"] },
  deepseek: { name: "DeepSeek", hosts: ["chat.deepseek.com"] },
  mistral: { name: "Le Chat (Mistral)", hosts: ["chat.mistral.ai"] },
};

export const RULES: Record<string, { label: string; severity: "high" | "medium" }> = {
  pan: { label: "Indian PAN number", severity: "high" },
  aadhaar: { label: "Aadhaar number", severity: "high" },
  card: { label: "Payment card number", severity: "high" },
  api_key: { label: "API key or secret", severity: "high" },
  bulk_email: { label: "Many email addresses", severity: "medium" },
  keyword: { label: "Company keyword", severity: "medium" },
};

export const SITE_USE = "site_use";
export const ACTIONS_CONFIG = ["allow", "warn", "mask", "block"] as const;
export const ACTIONS_EVENT = ["allowed", "warned", "proceeded", "cancelled", "masked", "blocked"] as const;
export type ConfigAction = (typeof ACTIONS_CONFIG)[number];
export type EventAction = (typeof ACTIONS_EVENT)[number];
