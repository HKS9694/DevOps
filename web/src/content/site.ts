/**
 * Everything the public website says, in one place, so wording can be edited without touching page code.
 * Wording rules (CLAUDE.md rule 9): no "100% secure", no guarantees, no compliance or certification promises.
 * Use "readiness", "risk score", "advisory". A test (site.test.ts) checks this file for forbidden claims.
 * DRAFT: services, contact details and legal text are drafts for the owner to confirm before publishing.
 */
export const COMPANY = {
  name: "Esy Shapes",
  intro: "We build software that helps small and mid-sized companies run their IT and stay safer, without needing a big IT department.",
  about: [
    "Esy Shapes is a small software company. We make two separate products, and we help companies use them.",
    "Our products are built for companies of roughly 10 to 200 people that work in the cloud, on Microsoft 365 or Google Workspace.",
    "We keep things plain: clear screens, plain-language explanations, and a person always approves anything risky.",
  ],
  does: [
    { title: "We build products", text: "EsyIT Manage for everyday IT help, and EsySecure Watch for security checks. Each works on its own." },
    { title: "We support you", text: "Help getting started, and help when something is not clear or not working." },
    { title: "We take on projects", text: "Connecting the products to your tools, security reviews, and custom automation around them." },
  ],
};

export type Step = { title: string; text: string };
export type Module = { id: string; name: string; summary: string; how: Step[]; limits: string };

export const ESYIT = {
  slug: "esyit-manage",
  name: "EsyIT Manage",
  tagline: "An IT helpdesk for your team, in the chat tools you already use",
  summary:
    "Employees ask for IT help in Slack or Microsoft Teams. EsyIT Manage sorts each request, handles the safe ones, and sends the risky ones, such as a password reset or access to a group, to a named person for approval.",
  forWho: "Companies with about 10 to 200 people that use Microsoft 365 or Google Workspace and do not have a full IT team.",
  features: [
    { title: "Ask in chat", text: "Employees message the assistant in Slack or Teams. No new tool to learn, and no ticket form." },
    { title: "Sorted automatically", text: "Each request is classified. A built-in rule-based sorter always works; an AI model can help when your company allows it." },
    { title: "Approval for anything risky", text: "Password resets, access changes and removals always go to a named approver. Nobody can approve their own request, and requests expire." },
    { title: "No passwords in chat", text: "A reset sends the person to your provider's own reset page. We never see or send a password." },
    { title: "A dashboard for your team", text: "Tickets, approvals, and a full record of who did what." },
    { title: "A quality report", text: "Every handled ticket gets a quality score, with a summary your company can review each month." },
  ] as Step[],
  limits: [
    "It helps with everyday IT requests. It does not replace an IT professional for complex problems.",
    "Anything that changes an account or access is decided by a person, not by the AI.",
    "The AI model is optional, and your company decides whether text may be sent to it (with secrets removed first).",
  ],
  howToUse: [
    { title: "1. Your company is set up", text: "We create your company account and an administrator. You sign in with your company login (Microsoft or Google)." },
    { title: "2. Connect your chat tool", text: "Install the EsyIT Manage app in Slack or Microsoft Teams so employees can message the assistant." },
    { title: "3. Connect your identity provider", text: "Connect Microsoft 365 or Google Workspace with the smallest permissions needed, so approved actions (like a reset link) can be carried out." },
    { title: "4. Add your people and managers", text: "Employees and who their manager is. The manager is the person who approves risky requests for them." },
    { title: "5. Employees ask for help", text: "They write what they need in chat, in their own words. Simple requests are sorted and answered; risky ones wait for approval." },
    { title: "6. Managers approve in one tap", text: "The approver gets a message with what is being asked and approves or declines. Approvals expire if nobody answers." },
    { title: "7. Review in the dashboard", text: "Administrators see tickets, the audit trail and the quality report, and can resolve tickets with a note." },
  ] as Step[],
};

export const SECURE_MODULES: Module[] = [
  {
    id: "leaks", name: "Leaked Password Alert",
    summary: "Checks whether your staff email addresses appear in publicly reported data breaches and tells your administrators.",
    how: [
      { title: "Prove you own your domain", text: "Add your company domain and publish one small DNS record. Only verified domains are ever checked." },
      { title: "Get alerts", text: "A daily check uses a licensed breach-data source. When an address appears, administrators are told what was exposed." },
      { title: "Act safely", text: "If you choose, a password-reset request goes to the person's manager for approval. We never store the leaked data itself." },
    ],
    limits: "It tells you an address appeared in a known breach. It cannot tell you whether a password is still in use.",
  },
  {
    id: "cloud", name: "Cloud Watchdog",
    summary: "Looks at your AWS account's settings and costs through a read-only role and explains problems in plain language.",
    how: [
      { title: "Create a read-only role", text: "Deploy our template in your AWS account. It can look but cannot change anything." },
      { title: "Check and scan", text: "We verify the role is read-only before every scan. Then we scan on demand and daily." },
      { title: "Read the cards", text: "Each finding says what it is, why it matters, and the steps to fix it. Nothing is changed for you." },
    ],
    limits: "Advisory results from automated checks. They are not an audit or a certification.",
  },
  {
    id: "readiness", name: "Readiness checklist",
    summary: "A guided checklist of privacy and breach-response basics for several regions, with a readiness score, a gap list and a PDF.",
    how: [
      { title: "Pick your frameworks", text: "Choose which regions' rules matter to you, for example India (DPDP and CERT-In), the UK and EU, or the US." },
      { title: "Answer and attach evidence", text: "Answer plain-language questions. Some answers can be suggested from your other connected data, and you can attach evidence files." },
      { title: "See your gaps", text: "A readiness score, the most important gaps first, and a PDF report you can share." },
    ],
    limits: "This is readiness guidance, not legal advice and not a certification. Have a lawyer in your country check it.",
  },
  {
    id: "shadow-ai", name: "Shadow AI Guard",
    summary: "A browser extension that warns, masks or blocks sensitive data before it is sent to AI websites such as ChatGPT or Claude.",
    how: [
      { title: "Tell your staff", text: "Employees get a clear notice first. The extension stays off until your administrator confirms this." },
      { title: "Set your policy", text: "Choose the AI sites to watch, and what to do for each kind of data: card, PAN, Aadhaar, keys, many emails, your own keywords." },
      { title: "Install through your browser management", text: "Push the extension to company browsers with your usual tools. It checks messages on the employee's computer and reports only the site, the kind of data and what happened, never the text." },
    ],
    limits: "People can bypass it with another browser or device. It reduces risk; it does not guarantee that nothing is shared.",
  },
  {
    id: "keys", name: "API Key Watch",
    summary: "Lists the access keys and app credentials in your accounts and flags old, unused, over-powered or ownerless ones.",
    how: [
      { title: "Connect your sources", text: "AWS (through the same read-only role), Microsoft 365 apps, and Google Workspace apps. We read names, dates and permissions, never secrets." },
      { title: "Assign owners", text: "Give each key a responsible person. Owners get a reminder to rotate or remove what is old." },
      { title: "Ask to disable", text: "A disable request goes to the owner's manager for approval. Your administrator then makes the change; we do not change your accounts." },
    ],
    limits: "Usage dates are only known for AWS keys. We never change anything in your accounts.",
  },
  {
    id: "backups", name: "Backup Restore Verifier",
    summary: "Checks that your important AWS systems are really backed up, protected from deletion and copied to another region.",
    how: [
      { title: "Connect once", text: "It uses the same read-only role as Cloud Watchdog." },
      { title: "See your readiness", text: "A readiness percentage, the gaps to close, a rough recovery-time estimate and a PDF report." },
      { title: "Optionally prove a restore", text: "With a separate sandbox account and another administrator's approval, it can restore a database backup, measure the time, and clean up." },
    ],
    limits: "The recovery time is a rough estimate unless a test restore measured it. Test restores support databases (RDS) only for now.",
  },
  {
    id: "agents", name: "AI Agent Firewall",
    summary: "A rule-checker between an AI agent and its tools: allow, ask a person first, or block, with a full log.",
    how: [
      { title: "Register your agent", text: "It gets its own token and a named approver." },
      { title: "Set tool rules", text: "Each tool has a risk level and a rule. Unknown tools are blocked. High-risk tools never run without approval." },
      { title: "Watch the log", text: "Every request is recorded, and blocked attempts show up as findings." },
    ],
    limits: "The agent's own code has to follow the firewall's answer: the firewall decides and records, it does not run the tool.",
  },
];

export const SECURE = {
  slug: "esysecure-watch",
  name: "EsySecure Watch",
  tagline: "Security checks that explain themselves",
  summary:
    "A set of security modules for your company. Each looks at one area, explains what it found in plain language and says how to fix it. They feed one advisory risk score, and anything risky goes through a person's approval.",
  forWho: "The same companies, and the IT providers (MSPs) who look after them. Used by company administrators.",
  how: [
    { title: "Plain language", text: "Every finding says what it is, why it matters, and the steps to fix it." },
    { title: "Read-only by design", text: "We look at your accounts through read-only access and never change them ourselves." },
    { title: "One score, one list", text: "All modules report into one advisory risk score and one list of findings, with email or chat alerts." },
  ] as Step[],
  limits: [
    "Results are advisory, from automated checks. They are not a guarantee, an audit or a certification.",
    "The readiness checklist is guidance, not legal advice.",
    "Which modules you get depends on your plan.",
  ],
};

export type Service = { id: string; title: string; text: string; items: string[] };
export const SERVICES: Service[] = [
  {
    id: "support", title: "Support",
    text: "Help from people who know the products, whether you are just starting or something is not working.",
    items: ["Getting started: set-up of your company account, chat tool and connections", "Ongoing support for your administrators", "Help understanding a finding or a report", "Support for IT providers (MSPs) who manage several companies"],
  },
  {
    id: "projects", title: "Projects",
    text: "Work we take on for you around the products.",
    items: ["Connecting EsyIT Manage and EsySecure Watch to your tools and accounts", "Security and readiness reviews", "Custom automation and integrations", "Rolling out the Shadow AI Guard extension to your company"],
  },
];

export const CONTACT_KINDS = [
  { value: "demo", label: "Request a demo" },
  { value: "support", label: "Get support" },
  { value: "project", label: "Discuss a project" },
  { value: "general", label: "Something else" },
] as const;

/** Every sentence a visitor can read, flattened, so a test can check the wording rules. */
export function allCopy(): string[] {
  const out: string[] = [COMPANY.intro, ...COMPANY.about, ...COMPANY.does.flatMap((d) => [d.title, d.text])];
  const steps = (xs: Step[]) => xs.flatMap((s) => [s.title, s.text]);
  out.push(ESYIT.tagline, ESYIT.summary, ESYIT.forWho, ...steps(ESYIT.features), ...ESYIT.limits, ...steps(ESYIT.howToUse));
  for (const m of SECURE_MODULES) out.push(m.name, m.summary, m.limits, ...steps(m.how));
  out.push(SECURE.tagline, SECURE.summary, SECURE.forWho, ...steps(SECURE.how), ...SECURE.limits);
  for (const s of SERVICES) out.push(s.title, s.text, ...s.items);
  return out;
}
