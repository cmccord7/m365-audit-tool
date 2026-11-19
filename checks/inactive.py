"""checks/inactive.py - Flags enabled accounts that haven't signed in for 30+ days (or never have).

Why it matters: an enabled account nobody uses is a perfect takeover target. No one notices
strange sign-ins or MFA prompts on it, and ex-employee accounts often keep their old access.

License note: the signInActivity property requires Microsoft Entra ID P1 or P2. Without it, Graph
returns 'Neither tenant is B2C or tenant doesn't have premium license', and this check is skipped."""
from datetime import datetime, timezone
from graph import GraphClient, GraphError

INACTIVE_DAYS = 30


def parse_time(value):
    """Graph timestamp string -> datetime, or None when the field is empty.
    Graph uses '0001-01-01T00:00:00Z' as a placeholder for 'never', so treat that as None too."""
    if not value or value.startswith("0001-"):
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))  # 'Z' = UTC; older Pythons need +00:00


def last_sign_in(activity):
    """Most recent sign-in of any kind. Non-interactive sign-ins (apps refreshing tokens in the
    background, like Outlook on a phone) count too, because they mean the account is in use."""
    times = [parse_time((activity or {}).get(field)) for field in (
        "lastSignInDateTime", "lastNonInteractiveSignInDateTime", "lastSuccessfulSignInDateTime")]
    times = [t for t in times if t]
    return max(times) if times else None


def run(graph):
    """Run the inactive account check. Returns per-user rows and a list of findings."""
    findings = []

    try:
        users = graph.get_all("/users", params={
            "$select": "displayName,userPrincipalName,userType,accountEnabled,createdDateTime,signInActivity",
        })
    except GraphError as e:
        # 403 (no Entra ID P1/P2) is expected on unlicensed tenants: skip, don't crash
        if e.status in (400, 403):
            return {"available": False, "reason": str(e), "rows": [], "findings": []}
        raise

    now = datetime.now(timezone.utc)
    rows, inactive, never = [], [], []

    for u in users:
        # Guests are covered by the guest check; disabled accounts can't sign in anyway
        if u.get("userType") == "Guest" or not u.get("accountEnabled", True):
            continue

        upn = u["userPrincipalName"]
        last = last_sign_in(u.get("signInActivity"))
        created = parse_time(u.get("createdDateTime"))
        account_age = (now - created).days if created else None

        if last:
            days = (now - last).days
            rows.append((upn, last.date().isoformat(), days))
            if days >= INACTIVE_DAYS:
                inactive.append(f"{upn} (last sign-in {days} days ago)")
        else:
            rows.append((upn, "never", None))
            # Give brand-new accounts time to be used (a new hire who hasn't started yet is normal)
            if account_age is not None and account_age >= INACTIVE_DAYS:
                never.append(f"{upn} (created {account_age} days ago, never signed in)")

    if inactive or never:
        findings.append({
            "check": "Inactive Accounts",
            "severity": "Medium",
            "title": f"{len(inactive) + len(never)} enabled account(s) unused for {INACTIVE_DAYS}+ days",
            "detail": "Unused accounts are easy targets for password spraying because no one notices "
                      "suspicious activity on them. They are often former employees or old service accounts.",
            "affected": inactive + never,
            "remediation": "Confirm with the client whether each account is still needed. Block sign-in "
                           "for any that aren't, then delete them after the retention period.",
        })

    return {"available": True, "rows": rows, "findings": findings}


if __name__ == "__main__":
    result = run(GraphClient())

    if not result["available"]:
        print(f"Inactive account check skipped: {result['reason']}")
    else:
        for upn, last, days in result["rows"]:
            print(f"  {upn:45} last sign-in: {last}" + (f" ({days} days ago)" if days is not None else ""))

    print(f"\n{len(result['findings'])} finding(s):")
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['title']}")
