"""Generates static HTML mockups of upcoming pages (B6-B8). They are pictures of a plan, not working screens."""
CSS = """
*{box-sizing:border-box}body{margin:0;background:#f8fafc;color:#0f172a;font:15px/1.5 Inter,system-ui,sans-serif}
header{background:#fff;border-bottom:1px solid #cbd5e1;padding:8px 80px;display:flex;gap:6px;align-items:center;flex-wrap:wrap}
header b{font-size:18px;margin-right:14px}header a{padding:8px 12px;border-radius:6px;font-size:14px;color:#0f172a}header a.on{background:#1e40af;color:#fff}
main{max-width:1120px;margin:0 auto;padding:24px 16px 60px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:28px 0 8px}
p.lead{max-width:760px;margin:0 0 12px;color:#1e293b}.ribbon{position:fixed;top:0;right:0;background:#b45309;color:#fff;padding:4px 14px;font-size:12px;letter-spacing:.04em}
.card{background:#fff;border:1px solid #cbd5e1;border-radius:6px;padding:14px;margin:10px 0}.row{display:flex;gap:12px;flex-wrap:wrap}
.stat{flex:1;min-width:150px;background:#fff;border:1px solid #cbd5e1;border-radius:6px;padding:12px}.stat b{font-size:26px;display:block}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #cbd5e1}th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #e2e8f0;font-size:14px}th{background:#f1f5f9}
.b{display:inline-block;border:1px solid;border-radius:4px;padding:1px 8px;font-size:12px;font-weight:600}
.crit{background:#fecaca;border-color:#f87171;color:#450a0a}.high{background:#fee2e2;border-color:#fca5a5;color:#450a0a}.med{background:#fef3c7;border-color:#fbbf24;color:#451a03}.low{background:#f1f5f9;border-color:#cbd5e1}.ok{background:#dcfce7;border-color:#4ade80;color:#052e16}
.btn{display:inline-block;padding:7px 14px;border-radius:6px;background:#1e40af;color:#fff;font-weight:600;font-size:14px}.btn.o{background:#fff;color:#7f1d1d;border:1px solid #b91c1c}.btn.g{background:#fff;color:#0f172a;border:1px solid #64748b}
.note{background:#eff6ff;border:1px solid #93c5fd;border-radius:6px;padding:10px 14px;margin:10px 0}.mono{font-family:ui-monospace,monospace;font-size:13px}
.bar{height:10px;border-radius:5px;background:#e2e8f0;overflow:hidden}.bar i{display:block;height:100%;background:#16a34a}
"""
def page(active, title, body):
    a_nav = ["Tickets","Approvals","Quality report","Settings"]
    b_nav = ["Overview","Leaked passwords","Cloud","Readiness","Shadow AI","API keys","Backups","AI agents"]
    link = lambda n: f'<a class="{"on" if n==active else ""}">{n}</a>'
    links = "".join(link(n) for n in a_nav) + '<b style="margin-left:14px;padding-left:14px;border-left:1px solid #cbd5e1">EsySecure Watch</b>' + "".join(link(n) for n in b_nav)
    return f'<!doctype html><meta charset=utf-8><title>{title}</title><style>{CSS}</style><div class=ribbon>MOCKUP - not built yet</div><header><b>EsyIT Manage</b>{links}</header><main>{body}</main>'

keys = page("API keys","API Key Watch", """
<h1>API Key Watch</h1><p class=lead>A list of access keys and app credentials in your connected accounts, with plain-language flags. We read only metadata (names, dates, permissions), never the secret itself. Advisory, from automated checks.</p>
<div class=row><div class=stat><b>42</b>Keys and apps found</div><div class=stat><b>9</b>Unused 90+ days</div><div class=stat><b>4</b>Too much access</div><div class=stat><b>6</b>No owner</div></div>
<div class=note>Sources: <b>AWS IAM</b> connected (read-only) · <b>Microsoft 365 apps</b> connected · <b>Google Workspace</b> not connected · <b>GitHub</b> optional, not connected &nbsp;<span class="btn g">Connect GitHub</span></div>
<h2>Keys that need attention</h2>
<table><tr><th>Key / app</th><th>Source</th><th>Flags</th><th>Last used</th><th>Age</th><th>Owner</th><th></th></tr>
<tr><td class=mono>AKIA…7Q2F (deploy-bot)</td><td>AWS IAM</td><td><span class="b crit">Admin access</span> <span class="b med">Old</span></td><td>2 days ago</td><td>412 days</td><td>-</td><td><span class="btn g">Assign owner</span></td></tr>
<tr><td class=mono>AKIA…K9LM (old-backup-script)</td><td>AWS IAM</td><td><span class="b high">Unused 214 days</span></td><td>214 days ago</td><td>601 days</td><td>Priya N.</td><td><span class="btn o">Request disable</span></td></tr>
<tr><td>Zapier connector</td><td>Microsoft 365 app</td><td><span class="b high">Wide permissions</span> <span class="b low">No owner</span></td><td>Today</td><td>180 days</td><td>-</td><td><span class="btn g">Assign owner</span></td></tr>
<tr><td>reporting-sync</td><td>Microsoft 365 app</td><td><span class="b med">Rotation due</span></td><td>Yesterday</td><td>97 days</td><td>Dev Team</td><td><span class="btn g">Send reminder</span></td></tr></table>
<p style="font-size:13px;color:#475569">Nothing is disabled automatically. "Request disable" asks the owner's manager to approve first.</p>""")

detail = page("API keys","Key detail", """
<h1>Key AKIA…K9LM <span class="b high">Unused 214 days</span></h1><p class=lead>old-backup-script · AWS IAM user <span class=mono>backup-svc</span> · account …4821</p>
<div class=card><h2 style="margin-top:0">Why it matters</h2>An access key nobody uses is still a way in. If it leaks, no one will notice it being misused.<h2>How to fix</h2>Confirm nobody needs it, then disable it. Disabling can be undone; deleting cannot, so we only ever disable.</div>
<div class=card><div class=row><div><b>Owner</b><br>Priya N. (priya@acme.com)</div><div><b>Created</b><br>12 Apr 2025</div><div><b>Last used</b><br>2 May 2026, S3</div><div><b>Rotation policy</b><br>90 days · overdue</div></div></div>
<h2>Disable this key</h2><div class=card>This creates an <b>approval request</b>. Nothing changes until the approver says yes.<br><br>
Approver: <b>Priya's manager - Marco R.</b> (you cannot approve your own request) · Expires in 24 hours<br><br><span class="btn o">Request approval to disable</span></div>
<h2>History</h2><table><tr><th>When</th><th>Who</th><th>What</th></tr><tr><td>1 Dec 2026</td><td>admin@acme.com</td><td>Assigned owner: Priya N.</td></tr><tr><td>28 Nov 2026</td><td>Scan</td><td>Flagged: unused 90+ days</td></tr></table>""")

appr = page("Approvals","Approvals", """
<h1>Approvals</h1><p class=lead>Requests waiting for you.</p>
<div class=card><span class="b med">Waiting</span> <b>Disable AWS access key AKIA…K9LM</b><br>Requested by admin@acme.com for owner Priya N. · expires in 23 h<br>
Reason: unused for 214 days, flagged by API Key Watch. Disabling can be undone.<br><br><span class="btn">Approve</span> &nbsp;<span class="btn g">Decline</span></div>
<div class=card><span class="b med">Waiting</span> <b>Password reset for emma@acme.com</b><br>Requested by Emma E. · expires in 2 h<br><br><span class="btn">Approve</span> &nbsp;<span class="btn g">Decline</span></div>""")

backups = page("Backups","Backup Restore Verifier", """
<h1>Backup Restore Verifier</h1><p class=lead>Checks, read-only, whether your important systems are really backed up, whether the backups are protected from deletion and whether a restore is likely to work. Advisory estimate, not a guarantee.</p>
<div class=row><div class=stat><b>71%</b>Ransomware readiness<div class=bar><i style="width:71%"></i></div></div><div class=stat><b>~6 h</b>Estimated recovery time</div><div class=stat><b>3</b>Gaps to close</div><div class=stat><b>14 / 17</b>Critical resources backed up</div></div>
<h2>Checks</h2><table><tr><th>Resource</th><th>Last good backup</th><th>Protected from deletion</th><th>Copy in another region</th><th>Result</th></tr>
<tr><td>RDS orders-db</td><td>3 h ago</td><td>Yes (Vault Lock)</td><td>Yes</td><td><span class="b ok">Good</span></td></tr>
<tr><td>S3 customer-files</td><td>1 day ago</td><td>No</td><td>No</td><td><span class="b high">2 gaps</span></td></tr>
<tr><td>EBS web-01 volume</td><td>No backup found</td><td>-</td><td>-</td><td><span class="b crit">Not backed up</span></td></tr></table>
<h2>Test restore</h2><div class=card><b>Off.</b> A test restore runs only in a separate sandbox account that you choose and connect with its own role, and everything it creates is deleted afterwards. It never runs unless you turn it on.<br><br><span class="btn g">Set up test restore (optional)</span></div>
<span class="btn">Download readiness report (PDF)</span>""")

agent = page("AI agents","AI Agent Firewall", """
<h1>AI Agent Firewall</h1><p class=lead>Sits between an AI agent and the tools it can use. Risky actions stop and ask a person first. Every attempt is logged.</p>
<div class=row><div class=stat><b>1</b>Agent connected<br><small>Helpdesk assistant</small></div><div class=stat><b>312</b>Actions this week</div><div class=stat><b>5</b>Waiting for approval</div><div class=stat><b>9</b>Blocked</div></div>
<h2>Tool rules</h2><table><tr><th>Tool</th><th>Risk</th><th>Rule</th><th>Limit</th></tr>
<tr><td>Search knowledge base</td><td><span class="b ok">Low</span></td><td>Allow</td><td>60 / min</td></tr>
<tr><td>Reset password</td><td><span class="b high">High</span></td><td>Needs approval</td><td>10 / hour</td></tr>
<tr><td>Send email to many people</td><td><span class="b high">High</span></td><td>Needs approval</td><td>2 / day</td></tr>
<tr><td>Delete a user or file</td><td><span class="b crit">Critical</span></td><td>Block</td><td>-</td></tr></table>
<h2>Action log</h2><table><tr><th>Time</th><th>Agent</th><th>Tool</th><th>Outcome</th></tr>
<tr><td>09:14</td><td>Helpdesk assistant</td><td>Reset password</td><td><span class="b med">Sent for approval</span></td></tr>
<tr><td>09:12</td><td>Helpdesk assistant</td><td>Delete a user</td><td><span class="b crit">Blocked</span> - text in the ticket tried to instruct the agent</td></tr>
<tr><td>09:10</td><td>Helpdesk assistant</td><td>Search knowledge base</td><td><span class="b ok">Allowed</span></td></tr></table>""")

for n,h in {"b6-key-inventory":keys,"b6-key-detail-disable":detail,"b6-approvals-disable-key":appr,"b7-backup-verifier":backups,"b8-agent-firewall":agent}.items():
    open(f"{n}.html","w").write(h)
