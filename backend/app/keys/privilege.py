"""Decides whether a credential has "too much access". Best effort and advisory: it recognises well-known broad grants,
it does not evaluate every possible policy."""

# ---- AWS: IAM policy documents
def _as_list(v) -> list:
    return v if isinstance(v, list) else [v] if v is not None else []


def aws_privilege(attached_names: list[str], docs: list[dict]) -> tuple[str, str]:
    """(privilege, short reason) from attached policy names and the policy documents attached or inline."""
    if "AdministratorAccess" in attached_names:
        return "admin", "AdministratorAccess"
    broad = ""
    for doc in docs:
        for st in _as_list(doc.get("Statement")):
            if not isinstance(st, dict) or st.get("Effect") != "Allow" or "NotAction" in st:
                continue
            resources = [str(r) for r in _as_list(st.get("Resource"))]
            on_all = "*" in resources
            for a in (str(x) for x in _as_list(st.get("Action"))):
                if a == "*" and on_all:
                    return "admin", "Allow * on *"
                if a.endswith(":*") and on_all and not broad:
                    broad = f"{a} on all resources"
    for n in attached_names:
        if n.endswith("FullAccess") and not broad:
            broad = n
    return ("broad", broad) if broad else ("normal", "")


# ---- Microsoft Graph: application permission (app role) ids, by (resource app = Graph 00000003-0000-0000-c000-000000000000)
GRAPH_APP = "00000003-0000-0000-c000-000000000000"
M365_ADMIN = {
    "19dbc75e-c2e2-444c-a770-ec69d8559fc7": "Directory.ReadWrite.All",
    "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8": "RoleManagement.ReadWrite.Directory",
    "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e8": "Application.ReadWrite.All",
}
M365_BROAD = {
    "e2a3a72e-5f79-4c64-b1b1-878b674786c9": "Mail.ReadWrite",
    "b633e1c5-b582-4048-a93e-9f11b44c7e96": "Mail.Send",
    "75359482-378d-4052-8f01-80520e7db3cd": "Files.ReadWrite.All",
    "741f803b-c850-494e-b5df-cde7c675a1ca": "User.ReadWrite.All",
    "a82116e5-55eb-4c41-a434-62fe8a61c773": "Sites.FullControl.All",
}


def m365_privilege(required: list[dict]) -> tuple[str, str]:
    """From an app's requiredResourceAccess: only application permissions (type Role) count, they act without a signed-in user."""
    admin: list[str] = []
    broad: list[str] = []
    for res in required:
        if not isinstance(res, dict) or str(res.get("resourceAppId", "")).lower() != GRAPH_APP:
            continue
        for acc in res.get("resourceAccess", []):
            if not isinstance(acc, dict) or acc.get("type") != "Role":
                continue
            rid = str(acc.get("id", "")).lower()
            if rid in M365_ADMIN:
                admin.append(M365_ADMIN[rid])
            elif rid in M365_BROAD:
                broad.append(M365_BROAD[rid])
    if admin:
        return "admin", ", ".join(admin[:3])
    if broad:
        return "broad", ", ".join(broad[:3])
    return "normal", ""


# ---- Google OAuth scopes
G_ADMIN_PREFIX = "https://www.googleapis.com/auth/admin."
G_BROAD = {
    "https://mail.google.com/": "full Gmail access",
    "https://www.googleapis.com/auth/drive": "full Drive access",
    "https://www.googleapis.com/auth/gmail.modify": "read and change Gmail",
    "https://www.googleapis.com/auth/cloud-platform": "Google Cloud",
}


def google_privilege(scopes: list[str]) -> tuple[str, str]:
    admin = [s.rsplit("/", 1)[-1] for s in scopes if s.startswith(G_ADMIN_PREFIX) and not s.endswith(".readonly")]
    if admin:
        return "admin", ", ".join(admin[:3])
    broad = [G_BROAD[s] for s in scopes if s in G_BROAD]
    return ("broad", ", ".join(broad[:3])) if broad else ("normal", "")
