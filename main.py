"""main.py - Microsoft 365 security audit.
Run with no options for interactive mode: pick a client, and the report opens automatically.
Command-line options are available for scripted runs: python main.py --help"""
import argparse
import json
import re
import sys
import webbrowser
from datetime import datetime, timezone
from pathlib import Path

from dotenv import dotenv_values

import config
from graph import GraphClient
from checks import mfa, admin_roles, guests, inactive, email_auth, secure_score
from report import build_report

PROJECT_DIR = Path(__file__).parent
CLIENTS_DIR = PROJECT_DIR / "clients"
REPORTS_DIR = PROJECT_DIR / "reports"

# Used to sort findings so the worst problems come first
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2}


# ---------- Command line and client selection ----------

def parse_args():
    parser = argparse.ArgumentParser(description="Automated Microsoft 365 security audit. "
                                                 "Run with no options for interactive mode.")
    parser.add_argument("--profile", help="Client profile: a name in clients/ (e.g. 'jcw') or a path to an .env file")
    parser.add_argument("--domain", action="append",
                        help="Domain to check SPF/DKIM/DMARC for (repeatable). Default: auto-detect.")
    parser.add_argument("--client", help="Client name shown on the report (default: from the profile)")
    parser.add_argument("--report", action="store_true", help="Also generate the HTML report")
    parser.add_argument("--open", action="store_true", help="Generate the report and open it in the browser")
    parser.add_argument("--output", help="JSON results path (default: reports/<client>_<date>.json)")
    parser.add_argument("--html", help="HTML report path (default: reports/<client>_<date>.html)")
    return parser.parse_args()


def choose_profile():
    """Interactive menu: list the dev tenant plus every client profile, and return the chosen file."""
    options = []
    if config.DEFAULT_ENV.exists():
        options.append((config.CLIENT_NAME or "Test Tenant (.env)", config.DEFAULT_ENV))
    for path in sorted(CLIENTS_DIR.glob("*.env")):
        name = dotenv_values(path).get("CLIENT_NAME") or path.stem
        options.append((name, path))

    if not options:
        raise SystemExit("No client profiles found. Copy clients/clients "
                         "to clients/<client>.env and fill it in.")

    print("Select client:")
    for number, (name, _) in enumerate(options, start=1):
        print(f"  {number}. {name}")

    while True:
        choice = input("\nNumber: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(options):
            return options[int(choice) - 1][1]
        print(f"Please enter a number from 1 to {len(options)}.")


def resolve_profile(name):
    """Accept either a file path or a short name like 'jcw' (meaning clients/jcw.env)."""
    path = Path(name)
    if path.exists():
        return path
    path = CLIENTS_DIR / f"{name}.env"
    if path.exists():
        return path
    raise SystemExit(f"Client profile not found: {name}")


def safe_name(text):
    """'JCW Roofing, Inc.' -> 'JCW_Roofing_Inc' (safe to use in a file name)."""
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_")


# ---------- Cross-check and summary logic ----------

def admins_without_mfa(details):
    """Cross-check: admin role holders with no MFA method registered.
    Reuses data the MFA and Admin Roles checks already collected, so no extra Graph calls."""
    mfa_result = details.get("MFA")
    roles_result = details.get("Admin Roles")
    if not mfa_result or not roles_result:
        return []  # one of the two checks didn't run, so there's nothing to compare

    no_mfa = {upn.lower() for upn, status, _ in mfa_result["rows"] if status == "NO MFA"}
    global_admins = {ga.lower() for ga in roles_result["global_admins"]}
    # Only genuinely administrative roles count. Read-only roles (e.g. Attribute Definition Reader)
    # are skipped so they don't trigger a false 'admin without MFA' alarm.
    admin_roles = set(roles_result.get("admin_roles", roles_result["roles"].keys()))

    # Collect every admin role each unprotected user holds: {upn: [role, role, ...]}
    user_roles = {}
    for role_name, members in roles_result["roles"].items():
        if role_name not in admin_roles:
            continue
        for m in members:
            upn = m.get("userPrincipalName")
            if upn and upn.lower() in no_mfa:
                user_roles.setdefault(upn, []).append(role_name)

    ga_no_mfa = [f"{u} ({', '.join(r)})" for u, r in user_roles.items() if u.lower() in global_admins]
    other_no_mfa = [f"{u} ({', '.join(r)})" for u, r in user_roles.items() if u.lower() not in global_admins]

    findings = []
    if ga_no_mfa:
        findings.append({
            "check": "MFA + Admin Roles",
            "severity": "Critical",
            "title": f"{len(ga_no_mfa)} Global Administrator account(s) have no MFA",
            "detail": "A single phished or guessed password on these accounts gives an attacker "
                      "full control of the entire tenant.",
            "affected": ga_no_mfa,
            "remediation": "Register MFA on these accounts immediately, preferably phishing-resistant "
                           "(FIDO2 security key or Authenticator passkey).",
        })
    if other_no_mfa:
        findings.append({
            "check": "MFA + Admin Roles",
            "severity": "High",
            "title": f"{len(other_no_mfa)} privileged account(s) have no MFA",
            "detail": "These accounts hold roles Microsoft classifies as privileged (they can change or read "
                      "sensitive tenant settings) and can be signed into with a password alone.",
            "affected": other_no_mfa,
            "remediation": "Register MFA on these accounts, and confirm each role is still needed.",
        })
    return findings


def passing_checks(details):
    """Build a list of things the tenant is doing RIGHT, grouped by check."""
    passes = {}

    def add(check, text):
        passes.setdefault(check, []).append(text)

    m = details.get("MFA")
    if m:
        checked = [row for row in m["rows"] if row[1] != "UNKNOWN"]
        all_registered = bool(checked) and all(row[1] == "OK" for row in checked)
        if m["security_defaults"]:
            # Only claim MFA is enforced when it's actually in place for everyone. Security Defaults alone
            # just requires users to register MFA the next time they sign in.
            if all_registered:
                add("MFA", "Security Defaults are enabled and every user has MFA registered, so MFA is enforced tenant-wide")
            else:
                add("MFA", "Security Defaults are enabled, so users must set up MFA at their next sign-in")
        elif all_registered:
            add("MFA", f"All {len(checked)} users have an MFA method registered")

    a = details.get("Admin Roles")
    if a:
        count = len(a["global_admins"])
        if 2 <= count <= admin_roles.MAX_GLOBAL_ADMINS:
            add("Admin Roles", f"Global Administrator count ({count}) is within the recommended range")
        admin_role_names = set(a.get("admin_roles", a["roles"].keys()))
        guest_admin = any(mem.get("userType") == "Guest"
                          for role_name, members in a["roles"].items() if role_name in admin_role_names
                          for mem in members)
        if not guest_admin:
            add("Admin Roles", "No guest accounts hold admin roles")

    g = details.get("Guest Accounts")
    if g:
        if not g["rows"]:
            add("Guest Accounts", "No guest accounts in the tenant")
        elif not any(state == "PendingAcceptance" and age is not None and age > guests.STALE_INVITE_DAYS
                     for _, _, state, age in g["rows"]):
            add("Guest Accounts", "No stale guest invitations")

    i = details.get("Inactive Accounts")
    if i and i.get("available") and not i["findings"]:
        add("Inactive Accounts", f"Every enabled account has signed in within the last {inactive.INACTIVE_DAYS} days")

    e = details.get("Email Authentication")
    if e:
        for s in e["domains"]:
            if s.get("error"):
                continue
            d = s["domain"]
            # Titles of findings for this domain, so a 'pass' never contradicts a finding
            problems = [f["title"] for f in e["findings"] if f["title"].startswith(f"{d}:")]
            if s["spf"] and not any("SPF" in t for t in problems):
                add("Email Authentication", f"{d}: SPF record is correctly configured")
            if s["dkim"] is True:
                add("Email Authentication", f"{d}: DKIM signing records are published")
            if s["dmarc_policy"] in ("quarantine", "reject"):
                add("Email Authentication", f"{d}: DMARC is enforced (p={s['dmarc_policy']})")

    s = details.get("Secure Score")
    if s and s.get("available") and s["percent"] >= 70:
        add("Secure Score", f"Microsoft Secure Score is {s['percent']}%, above the 70% target")

    return passes


# ---------- Running the audit ----------

def run_audit(domains, client):
    """Run every check against the currently loaded tenant. Returns the full results dict."""
    graph = GraphClient()  # one login, shared by every check
    print(f"Connected to tenant {config.TENANT_ID}\n")

    # Domains: typed in > listed in the client profile > auto-detected from the tenant
    domains = domains or config.DOMAINS or email_auth.tenant_domains(graph)

    # (name, function to run). lambda = "run this later", so the loop controls when each runs
    checks = [
        ("MFA", lambda: mfa.run(graph)),
        ("Admin Roles", lambda: admin_roles.run(graph)),
        ("Guest Accounts", lambda: guests.run(graph)),
        ("Inactive Accounts", lambda: inactive.run(graph)),
        ("Email Authentication", lambda: email_auth.run(domains)),
        ("Secure Score", lambda: secure_score.run(graph)),
    ]

    details, findings, status = {}, [], {}

    for name, run_check in checks:
        print(f"Running {name}...", end=" ", flush=True)
        try:
            result = run_check()
        except Exception as e:
            # Any unexpected failure is recorded, and the audit moves on to the next check
            status[name] = f"error: {e}"
            print("ERROR")
            continue

        details[name] = result
        findings.extend(result["findings"])

        if result.get("available") is False:
            reason = result.get("reason", "not available")
            status[name] = f"skipped: {reason.split('. ')[0]}"  # first sentence only; drop trace IDs
            print("skipped")
        elif name == "Email Authentication" and not domains:
            status[name] = "skipped: no custom domains in tenant"
            print("skipped")
        else:
            status[name] = "ok"
            print(f"{len(result['findings'])} finding(s)")

    # Cross-check findings go first, so they lead within their severity (Python's sort is stable)
    findings = admins_without_mfa(details) + findings
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))

    return {
        "generated": datetime.now(timezone.utc).isoformat(),
        "client": client,
        "tenant_id": config.TENANT_ID,
        "check_status": status,
        "summary": {sev: sum(1 for f in findings if f["severity"] == sev) for sev in SEVERITY_ORDER},
        "findings": findings,
        "passes": passing_checks(details),
        "details": details,
    }


def print_summary(output):
    counts = output["summary"]
    print("\n" + "=" * 60)
    print(f"AUDIT SUMMARY: {counts['Critical']} Critical, {counts['High']} High, {counts['Medium']} Medium")
    print("=" * 60)

    for f in output["findings"]:
        print(f"\n[{f['severity']}] {f['title']}")
        for item in f.get("affected", []):
            print(f"    - {item}")
        print(f"  Fix: {f['remediation']}")

    if output["passes"]:
        print("\nPassed:")
        for items in output["passes"].values():
            for item in items:
                print(f"  [OK] {item}")

    not_ok = {name: s for name, s in output["check_status"].items() if s != "ok"}
    if not_ok:
        print("\nChecks that did not fully run:")
        for name, s in not_ok.items():
            print(f"  {name}: {s}")


def main():
    args = parse_args()
    interactive = len(sys.argv) == 1  # no options typed = interactive mode

    if interactive:
        print("=== Microsoft 365 Security Audit ===\n")
        profile = choose_profile()
        config.load(profile)
        typed = input("Domains to check for SPF/DKIM/DMARC (comma-separated, blank = auto-detect): ")
        domains = [d.strip() for d in typed.split(",") if d.strip()]
        client = config.CLIENT_NAME or ("Test Tenant" if profile == config.DEFAULT_ENV else profile.stem)
        make_report = open_report = True
    else:
        if args.profile:
            config.load(resolve_profile(args.profile))
        domains = args.domain or []
        client = args.client or config.CLIENT_NAME or "Test Tenant"
        make_report = args.report or args.open
        open_report = args.open

    print(f"\nAuditing: {client}")
    output = run_audit(domains, client)
    print_summary(output)

    # Name files after the client and date, e.g. reports/JCW_Roofing_2026-10-21.html
    REPORTS_DIR.mkdir(exist_ok=True)
    base = f"{safe_name(client)}_{datetime.now():%Y-%m-%d}"
    json_path = Path(args.output) if args.output else REPORTS_DIR / f"{base}.json"

    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(output, fh, indent=2, default=str)  # default=str handles anything JSON can't
    print(f"\nResults saved to {json_path}")

    if make_report:
        html_path = Path(args.html) if args.html else REPORTS_DIR / f"{base}.html"
        build_report(json_path, html_path, client)
        if open_report:
            webbrowser.open(html_path.resolve().as_uri())  # opens in the default browser


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nCancelled.")