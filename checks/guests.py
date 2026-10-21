"""checks/guests.py - Lists guest (external) accounts and flags stale, never-accepted invitations."""
from datetime import datetime, timezone
from graph import GraphClient

STALE_INVITE_DAYS = 30


def run(graph):
    """Run the guest account check. Returns guest rows and a list of findings."""
    findings = []

    # Ask Graph to filter server-side so we only download guests, not every user
    guests = graph.get_all("/users", params={
        "$filter": "userType eq 'Guest'",
        "$select": "displayName,mail,userPrincipalName,createdDateTime,externalUserState,accountEnabled",
    })

    now = datetime.now(timezone.utc)
    rows = []
    stale_invites = []

    for g in guests:
        # Graph timestamps look like '2026-09-01T14:22:05Z'; fromisoformat parses them into a datetime
        created = datetime.fromisoformat(g["createdDateTime"]) if g.get("createdDateTime") else None
        age_days = (now - created).days if created else None

        # externalUserState: 'Accepted' = they redeemed the invite; 'PendingAcceptance' = never did
        state = g.get("externalUserState") or "Unknown"
        email = g.get("mail") or g["userPrincipalName"]
        rows.append((g["displayName"], email, state, age_days))

        if state == "PendingAcceptance" and age_days is not None and age_days > STALE_INVITE_DAYS:
            stale_invites.append(f"{email} (invited {age_days} days ago)")

    if guests:
        findings.append({
            "check": "Guest Accounts",
            "severity": "Medium",
            "title": f"{len(guests)} guest account(s) in the tenant",
            "detail": "External users can access shared files, Teams, and sites. "
                      "Each one should have a current business reason.",
            "affected": [f"{name} <{email}>" for name, email, _, _ in rows],
            "remediation": "Review each guest with the client and remove any that are no longer needed. "
                           "Consider enabling Entra guest access reviews.",
        })

    if stale_invites:
        findings.append({
            "check": "Guest Accounts",
            "severity": "Medium",
            "title": f"{len(stale_invites)} guest invitation(s) never accepted after {STALE_INVITE_DAYS}+ days",
            "detail": "Unredeemed invitations are clutter at best, and at worst a link someone else could redeem.",
            "affected": stale_invites,
            "remediation": "Delete guest accounts whose invitations were never accepted.",
        })

    return {"rows": rows, "findings": findings}


if __name__ == "__main__":
    result = run(GraphClient())

    print(f"Guest accounts: {len(result['rows'])}")
    for name, email, state, age in result["rows"]:
        print(f"  - {name} <{email}>  state={state}  age={age} days")

    print(f"\n{len(result['findings'])} finding(s):")
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['title']}")