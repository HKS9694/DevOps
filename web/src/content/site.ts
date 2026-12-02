/**
 * Everything the public website says, in one place, so wording can be edited without touching page code.
 * Wording rules (CLAUDE.md rule 9): no "100% secure", no guarantees, no compliance or certification promises.
 * Use "readiness", "risk score", "advisory". site.test.ts checks this file for forbidden claims and for stock marketing phrases.
 * DRAFT: services, contact details and legal text are drafts for the owner to confirm before publishing.
 */
export const COMPANY = {
  name: "EsyShapes",
  tagline: "IT · Cloud · Security",
  heroTitle: "IT help for your staff. Security checks for your accounts.",
  heroText:
    "Your people ask for help in Slack or Teams. The request is sorted and logged, and anything risky waits for the right approver. Or point our checks at your AWS or Azure account and get a list of what to fix, written in plain words.",
  intro: "EsyShapes makes IT help and security software for companies of any size, and for the IT providers who look after them.",
  about: [
    "We have two products, EsyIT Manage and EsySecure Watch. They are separate: each has its own pages, its own login and its own menu, and a company can use one or both.",
    "We also help companies set them up and use them, and we take on project work around them.",
  ],
  glance: [
    { k: "Built for", v: "Companies of any size, and the IT providers who look after them" },
    { k: "Works with", v: "Microsoft 365, Google Workspace, Slack, Microsoft Teams, AWS and Azure" },
    { k: "Risky actions", v: "A named person approves them, and unanswered requests expire" },
    { k: "Our access to your cloud", v: "Read-only. We look, we do not change" },
    { k: "Coming next", v: "Ticketing-tool integration, Google Cloud, Microsoft 365 and Google Workspace checks, Kubernetes and servers in your own network. Planned, not available yet" },
    { k: "Pricing", v: "On request" },
  ],
  does: [
    { title: "Two products", text: "EsyIT Manage is a helpdesk your staff can message. EsySecure Watch is a set of security checks. Each works on its own." },
    { title: "Help to use them", text: "Set-up help at the start, and support when something is unclear or broken." },
    { title: "Project work", text: "Connecting the products to your tools, security and readiness reviews, and automation around them." },
  ],
  example:
    "Emma writes: \"I forgot my password, please reset it.\" EsyIT Manage recognises a password reset and asks her manager to approve it. When he does, Emma gets a link to Microsoft's own reset page. No password is typed into chat, and the request is logged.",
};

export type Step = { title: string; text: string };

/** What sets the products apart. Each line is something that is built, not a promise about results. */
export const WHY: Step[] = [
  { title: "A person approves risky changes", text: "A password reset, or an access change made from the dashboard, goes to a named approver first. Nobody approves their own request, and a request nobody answers expires." },
  { title: "No passwords in chat", text: "A reset sends the person to Microsoft's or Google's own page. We never set, send or store a password." },
  { title: "Read-only on your cloud", text: "We look at your AWS account or Azure subscriptions and never change them. Before every scan we check again that the access is still read-only, and if we cannot check, the scan does not run." },
  { title: "Every finding says what to fix", text: "What it is, why it matters, and the steps to change it. No page of raw scanner output." },
  { title: "We say what it does not do", text: "Each product page lists its limits. Results are advisory, and a recovery time is called an estimate until a test restore measures it." },
  { title: "Staff are told first", text: "The browser extension does nothing until your administrator confirms employees have seen the notice. It reports the site, the kind of data and what happened, never what was typed." },
];
export type Module = { id: string; name: string; summary: string; how: Step[]; limits: string };

export const ESYIT = {
  slug: "esyit-manage",
  name: "EsyIT Manage",
  tagline: "A helpdesk your staff can message",
  summary:
    "People ask for IT help in Slack or Microsoft Teams, in their own words. EsyIT Manage sorts the request and keeps a record of it. A password reset is handled from start to finish once the manager approves. Other requests go to your IT team with the category already filled in. Anything that changes an account goes to a named person for approval before anything happens.",
  forWho: "Any company whose staff would rather ask for IT help in Slack or Microsoft Teams than fill in a form, whether IT is a full team, one person or an outside provider.",
  features: [
    { title: "Ask in chat", text: "No portal to learn. Staff write to the assistant in Slack or Teams, the way they would message a colleague." },
    { title: "Sorted automatically", text: "A rule-based sorter always runs. If your company allows it, an AI model reads the request too, after passwords and similar secrets are removed. If the model is unavailable, the rules carry on." },
    { title: "A person approves risky changes", text: "Resets, access changes and removals go to a named approver, usually the employee's manager. Nobody approves their own request, and a request nobody answers expires." },
    { title: "No passwords in chat", text: "A reset sends the person to Microsoft's or Google's own reset page. EsyIT Manage never sets, sends or stores a password." },
    { title: "A record of everything", text: "Each ticket, approval and action is logged with who did it and when. Nobody can edit the log." },
    { title: "A quality report", text: "Every handled ticket gets a quality score, and your team can review them in a report." },
  ] as Step[],
  flow: [
    { title: "Someone asks", text: "A message in Slack or Teams." },
    { title: "The request is sorted", text: "A password reset, access, hardware, software or something else." },
    { title: "A person decides", text: "Password resets go to the named approver. Other requests go to your IT team, already sorted." },
    { title: "It is recorded", text: "Who asked, who approved, and what happened." },
  ] as Step[],
  limits: [
    "It handles everyday IT requests. It does not replace an IT professional for a hard problem.",
    "Anything that changes an account or access is decided by a person, never by the AI.",
    "The AI model is optional. Your company decides whether request text may be sent to it.",
  ],
  howToUse: [
    { title: "We set up your company", text: "We create your company account and an administrator. You sign in with your company login, Microsoft or Google." },
    { title: "Connect your chat tool", text: "Add the EsyIT Manage app to Slack or Microsoft Teams so staff can message the assistant." },
    { title: "Connect your identity provider", text: "Connect Microsoft 365 or Google Workspace with the smallest permissions that work, so an approved reset can send the person to the right page." },
    { title: "Add your people and their managers", text: "The manager is the person who approves risky requests for each employee. Without one, the request goes to your IT team instead." },
    { title: "Staff ask for help", text: "They write what they need in their own words. Every request is sorted and logged. A password reset waits for the manager's approval, and the rest go to your IT team." },
    { title: "Managers approve from their phone", text: "The approver gets a message saying what is asked and approves or declines. If nobody answers, the request expires." },
    { title: "Review in the dashboard", text: "Administrators see tickets, the audit trail and the quality report, and can close a ticket with a note." },
  ] as Step[],
};

/** Decided but not built yet. Every item must say so in its own text, and moves out of here when it ships. */
export type RoadmapItem = Step & { product: "esyit" | "secure" };
const NOT_YET = "Planned, not available yet.";
export const ROADMAP: RoadmapItem[] = [
  { product: "esyit", title: "Inside your ticketing tool", text: `${NOT_YET} EsyIT Manage would work inside the ticketing tool you already use, starting with Jira Service Management, then Zendesk, Freshdesk and Zoho Desk, and later a connector you can customise. The first step only adds an internal note with a category and a suggested next step. It changes nothing in the ticket.` },
  { product: "esyit", title: "More everyday requests", text: `${NOT_YET} Answers drawn from your own guides, and fixes for a locked account, a lost second factor and group membership, each going to a named approver first.` },
  { product: "secure", title: "Google Cloud", text: `${NOT_YET} The same read-only security checks and cost findings that exist for AWS and Azure, for Google Cloud projects.` },
  { product: "secure", title: "Microsoft 365 and Google Workspace settings", text: `${NOT_YET} Read-only checks of your sign-in and sharing settings, such as multi-factor sign-in, old sign-in methods, administrator roles and outside guests.` },
  { product: "secure", title: "Kubernetes", text: `${NOT_YET} Read-only checks of the access rules and exposure of your Kubernetes clusters.` },
  { product: "secure", title: "Servers inside your own network", text: `${NOT_YET} A small agent you install that only connects outwards, to check servers that are not in a cloud account.` },
];

export const SECURE_MODULES: Module[] = [
  {
    id: "leaks", name: "Leaked Password Alert",
    summary: "Checks whether your staff email addresses appear in publicly reported data breaches, and tells your administrators.",
    how: [
      { title: "Prove you own your domain", text: "Add your company domain and publish one small DNS record. Only verified domains are ever checked." },
      { title: "Get alerts", text: "A daily check uses a licensed breach-data source. When an address shows up, administrators see what was exposed." },
      { title: "Choose what happens next", text: "If you want, a password-reset request goes to the person's manager for approval. We never store the leaked data itself." },
    ],
    limits: "It tells you an address appeared in a known breach. It cannot tell you whether the password is still in use.",
  },
  {
    id: "cloud", name: "Cloud Watchdog",
    summary: "Reads the settings and costs of your AWS account and your Azure subscriptions through read-only access and explains what it finds, for example a security group open to the whole internet.",
    how: [
      { title: "Give read-only access", text: "For AWS, deploy our template in your account. For Azure, create an app registration in your own directory with the Reader, Security Reader and Cost Management Reader roles. Either way it can look and cannot change anything." },
      { title: "Check and scan", text: "We verify the access is still read-only before every scan. Scans run on demand or on a schedule you choose: once or several times a day, weekly or monthly, at a time in your own company's time zone. Security checks and cost checks have separate schedules." },
      { title: "Read the cards", text: "Each finding says what it is, why it matters and the steps to fix it. We change nothing for you." },
    ],
    limits: "Results are advisory output from automated checks. They are not an audit or a certification. Azure support is new: so far it has only been tested with simulated Azure responses, not on a customer subscription.",
  },
  {
    id: "readiness", name: "Readiness checklist",
    summary: "A guided checklist of privacy and breach-response basics for several regions, with a readiness score, a list of gaps and a PDF.",
    how: [
      { title: "Pick your frameworks", text: "Choose the regions whose rules matter to you: India (DPDP and CERT-In), the UK and EU, or the US." },
      { title: "Answer and attach evidence", text: "Answer plain-language questions. Some answers can be suggested from data you have already connected, and you can attach evidence files." },
      { title: "See your gaps", text: "You get a readiness score, the most important gaps first, and a PDF you can share." },
    ],
    limits: "This is readiness guidance. It is not legal advice and not a certification. Have a lawyer in your country check it.",
  },
  {
    id: "shadow-ai", name: "Shadow AI Guard",
    summary: "A browser extension that warns, masks or blocks sensitive data before it is sent to AI websites such as ChatGPT or Claude.",
    how: [
      { title: "Tell your staff", text: "Employees get a clear notice first. The extension stays off until your administrator confirms they have seen it." },
      { title: "Set your policy", text: "Choose which AI sites to watch and what to do for each kind of data: card numbers, PAN, Aadhaar, API keys, long email lists, your own keywords." },
      { title: "Install through your browser management", text: "Push the extension to company browsers with your usual tools. It checks messages on the employee's computer and reports only the site, the kind of data and what happened, never the text." },
    ],
    limits: "People can get around it with another browser or device. It lowers the risk. It cannot promise that nothing is shared.",
  },
  {
    id: "keys", name: "API Key Watch",
    summary: "Lists the access keys and app credentials in your accounts and flags old, unused, over-powered or ownerless ones.",
    how: [
      { title: "Connect your sources", text: "AWS through the same read-only role, plus Microsoft 365 apps and Google Workspace apps. We read names, dates and permissions, never secrets." },
      { title: "Assign owners", text: "Give each key a responsible person. Owners get a reminder to rotate or remove what is old." },
      { title: "Ask to disable", text: "A disable request goes to the owner's manager. After approval your administrator makes the change. We do not change your accounts." },
    ],
    limits: "Last-use dates are only known for AWS keys. We never change anything in your accounts.",
  },
  {
    id: "backups", name: "Backup Restore Verifier",
    summary: "Checks that your important AWS systems have backups, that the backups are protected from deletion, and that a copy exists in another region.",
    how: [
      { title: "Connect once", text: "It uses the same read-only role as Cloud Watchdog." },
      { title: "Read the report", text: "You get a readiness percentage, the gaps to close, a rough recovery-time estimate and a PDF." },
      { title: "Optionally prove a restore", text: "With a separate sandbox account and a second administrator's approval, it can restore a database backup, time it, and clean up." },
    ],
    limits: "The recovery time is a rough estimate unless a test restore measured it. Test restores cover databases (RDS) only for now.",
  },
  {
    id: "agents", name: "AI Agent Firewall",
    summary: "A rule-checker between an AI agent and its tools. For each request it says allow, ask a person first, or block, and it keeps a log.",
    how: [
      { title: "Register your agent", text: "It gets its own token and a named approver." },
      { title: "Set tool rules", text: "Each tool has a risk level and a rule. Unknown tools are blocked, and high-risk tools never run without approval." },
      { title: "Watch the log", text: "Every request is recorded, and blocked attempts show up as findings." },
    ],
    limits: "The agent's own code has to follow the firewall's answer. The firewall decides and records. It does not run the tool.",
  },
];

export const SECURE = {
  slug: "esysecure-watch",
  name: "EsySecure Watch",
  tagline: "Security checks that say what to fix",
  summary:
    "Seven modules, each looking at one area: leaked passwords, your AWS and Azure accounts, privacy readiness, AI use at work, API keys, backups and AI agents. Every finding says what it is, why it matters and what to do. They all feed one risk score.",
  forWho: "Any company, and the IT providers who look after several. Company administrators use it day to day.",
  how: [
    { title: "Plain words", text: "Each finding says what it is, why it matters and the steps to fix it." },
    { title: "Read-only access", text: "We look at your accounts through read-only access. We do not change anything in them." },
    { title: "One list, one score", text: "All modules report into one list of findings and one advisory risk score, with alerts by email or chat." },
  ] as Step[],
  limits: [
    "Results are advisory output from automated checks. They are not a guarantee, an audit or a certification.",
    "The readiness checklist is guidance, not legal advice.",
    "Which modules you get depends on your plan.",
  ],
};

export type Service = { id: string; title: string; text: string; items: string[] };
export const SERVICES: Service[] = [
  {
    id: "support", title: "Support",
    text: "Help from people who know the products, whether you are setting up or something is not working.",
    items: ["Set-up of your company account, chat tool and connections", "Ongoing support for your administrators", "Help understanding a finding or a report", "Support for IT providers who manage several companies"],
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
  const out: string[] = [...WHY.flatMap((w) => [w.title, w.text]), COMPANY.heroTitle, COMPANY.heroText, COMPANY.intro, COMPANY.example, ...COMPANY.about, ...COMPANY.does.flatMap((d) => [d.title, d.text]), ...COMPANY.glance.flatMap((g) => [g.k, g.v])];
  const steps = (xs: Step[]) => xs.flatMap((s) => [s.title, s.text]);
  out.push(ESYIT.tagline, ESYIT.summary, ESYIT.forWho, ...steps(ESYIT.features), ...steps(ESYIT.flow), ...ESYIT.limits, ...steps(ESYIT.howToUse));
  for (const m of SECURE_MODULES) out.push(m.name, m.summary, m.limits, ...steps(m.how));
  out.push(SECURE.tagline, SECURE.summary, SECURE.forWho, ...steps(SECURE.how), ...SECURE.limits);
  for (const s of SERVICES) out.push(s.title, s.text, ...s.items);
  out.push(...steps(ROADMAP));
  return out;
}
