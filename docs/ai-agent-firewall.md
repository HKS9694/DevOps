# AI Agent Firewall (B8)

A policy layer between an AI agent and the tools it can use. Before running a tool, the agent asks the firewall. The firewall answers **allow**, **pending approval** or **deny**,
applies the company's rules, and logs every request. It is an advisory control, not a guarantee.

## How it works, and the limit to be honest about
**Enforcement is cooperative.** The firewall decides and records; it does **not** run the tool and it cannot stop an agent whose code ignores the answer. Customers must put the check
in the code path that executes tools. (A tool proxy that executes calls itself would be stronger and is a possible later step.)

An agent authenticates with its own token (`X-Agent-Token`, hashed at rest, shown once, rotatable). It never uses a user login, and a user login does not work on these routes.

```python
# a minimal client (Python, standard library only)
import json, urllib.request, time

BASE, TOKEN = "https://api.example.com", "agt_..."       # keep the token in your secret store

def call(path, body=None):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-Agent-Token": TOKEN, "Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=10))

def may_run(tool: str, summary: str = "", untrusted: bool = False, wait_seconds: int = 3600) -> bool:
    r = call("/agent/v1/authorize", {"tool": tool, "summary": summary[:200], "untrusted_input": untrusted})
    if r["decision"] == "allow":
        return True
    if r["decision"] == "deny":
        return False
    deadline = time.time() + wait_seconds
    while time.time() < deadline:                       # pending_approval: poll for the person's answer
        s = call(f"/agent/v1/decisions/{r['decision_id']}")["status"]
        if s == "approved":
            return True                                 # single use: run this one action now
        if s in ("denied", "expired", "consumed"):
            return False
        time.sleep(15)
    return False
```
Set `untrusted_input=True` whenever the request was influenced by content the agent read (an email, a web page, a ticket).
Never put secrets or raw arguments in `summary`; it is cut to 200 characters and run through secret redaction, but redaction is best effort.

## Rules
- **Default deny**: a tool without a rule is blocked and logged. Tool names are lowercase ASCII (`a-z0-9_.:-`, up to 64): look-alike letters, spaces, slashes and invisible characters are denied as invalid.
- Per tool: risk (low, medium, high, critical), rule (allow, needs approval, block), optional limits per hour and per day.
- **High and critical tools can never be plain allow** (refused when saved, and raised to approval by the engine even if stored that way). Suggested defaults: low allow, medium allow with a limit, high approval, critical block.
- **Untrusted input** for any tool above low risk needs approval even if the rule says allow.
- Rate limits count allowed and approval-requested calls per agent and tool; one agent may also ask at most 600 times an hour.
- The decision looks only at the registered rule, the counters and two flags. It never looks at the summary or any text, so prompt injection cannot change it (tested with a corpus, and exhaustively over the flag combinations).

## Approvals (hard rules 1 and 5)
`pending_approval` creates an approval request (`agent_action`) with a ticket for the agent's named approver: a person in the company other than the one who registered the agent (an owner cannot approve their own agent).
With no usable approver the request is **denied** (`no_approver`). 24-hour expiry, no self-approval. An approved decision is collected **once** (`approved`, then `consumed`) and cannot be reused; after expiry it reads `expired`.
Nothing is executed by us.

## Log and findings
Every request is an append-only row (agent, tool, risk, decision, reason, untrusted flag, redacted note). No raw arguments, no prompt text. The database refuses updates and truncation (PostgreSQL trigger); only rows older than 180 days can be deleted
(`python -m app.jobs purge`). Blocked, rate-limited or unknown-tool attempts become findings aggregated per agent, tool and reason (`agent_firewall`), plus one for approvals waiting over 12 hours, so the Overview and the risk score include them.

## Product A's own assistant (first customer)
Today it is **not** a tool-using agent: it classifies a ticket and scores a resolution note. Each use is a low-risk tool call (`classify_ticket`, `assess_resolution`) logged with an empty note: ticket text is never sent. For companies on a plan with the firewall,
a rule, a disabled agent or a firewall problem stops the model call and the ticket falls back to the rules (it is never blocked). Tests prove ticket text cannot trigger any action whatever the model answers: the only approval request is the requester's own reset to their manager.

## Running it
Company admins use the **AI agents** page. API: `/security/agents` (agents, token, tools, actions, summary) and `/agent/v1` (authorize, decisions). Plan: pro and msp.

## Verification done
Engine (exhaustive combinations and an injection corpus), gateway (allow, deny, approval, single use, expiry, rate limits, spoofed names, no-approver, owner-as-approver), admin API, findings, retention,
isolation across tenants and agents, append-only, internal assistant wiring, bot wording, browser tests. Mutation checks on the untrusted rule and the owner-cannot-approve rule.
**Not done here:** a real third-party agent, and the PostgreSQL run of the append-only trigger (written and reviewed, covered locally only by the ORM guard).
