"""checks/admin_roles.py - Lists who holds admin roles and flags risky Global Admin counts."""
from graph import GraphClient

# Global Administrator's template ID is the same in every tenant, so we match on it
# instead of the display name (which could differ by language).
GLOBAL_ADMIN_TEMPLATE_ID = "62e90394-69f5-4237-9190-012177145e10"
MAX_GLOBAL_ADMINS = 2


def run(graph):
    """Run the admin role check. Returns per-role membership and a list of findings."""
    findings = []
    roles = {}            # role name -> list of members holding it
    global_admins = []
    guest_admins = []

    # Every role that has at least one member assigned
    active_roles = graph.get_all("/directoryRoles", params={"$select": "id,displayName,roleTemplateId"})

    for role in active_roles:
        members = graph.get_all(f"/directoryRoles/{role['id']}/members", params={
            "$select": "displayName,userPrincipalName,userType"
        })
        if not members:
            continue

        roles[role["displayName"]] = members

        for m in members:
            # Members can be users, groups, or service principals (apps).
            # Apps have no userPrincipalName, so fall back to displayName.
            name = m.get("userPrincipalName") or m.get("displayName", "unknown")

            if role["roleTemplateId"] == GLOBAL_ADMIN_TEMPLATE_ID:
                global_admins.append(name)
            if m.get("userType") == "Guest":
                guest_admins.append(f"{name} ({role['displayName']})")

    # --- Findings ---
    if guest_admins:
        findings.append({
            "check": "Admin Roles",
            "severity": "Critical",
            "title": f"{len(guest_admins)} guest account(s) hold admin roles",
            "detail": "External accounts with administrative control over this tenant.",
            "affected": guest_admins,
            "remediation": "Remove admin roles from guest accounts. If the access is needed, "
                           "create a dedicated internal admin account instead.",
        })

    if len(global_admins) > MAX_GLOBAL_ADMINS:
        findings.append({
            "check": "Admin Roles",
            "severity": "High",
            "title": f"{len(global_admins)} Global Administrators (recommended: {MAX_GLOBAL_ADMINS} or fewer)",
            "detail": "Each Global Admin can take full control of the tenant. More admins = more targets.",
            "affected": global_admins,
            "remediation": "Reduce Global Admins to two, and move day-to-day admins to least-privilege "
                           "roles (User Administrator, Exchange Administrator, etc.).",
        })
    elif len(global_admins) == 1:
        findings.append({
            "check": "Admin Roles",
            "severity": "Medium",
            "title": "Only one Global Administrator",
            "detail": "If this account is locked out or compromised, no one can recover the tenant.",
            "affected": global_admins,
            "remediation": "Add a second Global Admin, ideally a cloud-only break-glass account "
                           "with a long random password stored securely.",
        })

    return {"roles": roles, "global_admins": global_admins, "findings": findings}


if __name__ == "__main__":
    result = run(GraphClient())

    print("Admin role assignments:")
    for role_name, members in result["roles"].items():
        print(f"\n  {role_name} ({len(members)})")
        for m in members:
            print(f"    - {m.get('userPrincipalName') or m.get('displayName')}  [{m.get('userType', 'app/group')}]")

    print(f"\nGlobal Admins: {len(result['global_admins'])}")
    print(f"\n{len(result['findings'])} finding(s):")
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['title']}")