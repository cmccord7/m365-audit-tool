"""checks/email_auth.py - Checks SPF, DKIM, and DMARC DNS records for each domain."""
import sys
from urllib.parse import urlparse

import dns.resolver
from graph import GraphClient

# DNS errors that mean "no record here" rather than a real crash
DNS_MISSING = (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
               dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout)


# ---------- DNS helpers ----------

def get_txt(name):
    """Return all TXT strings at a DNS name, or [] if the name/record doesn't exist."""
    try:
        answers = dns.resolver.resolve(name, "TXT")
    except DNS_MISSING:
        return []
    # Long TXT records are split into 255-byte chunks; join them back into one string
    return [b"".join(r.strings).decode() for r in answers]


def has_cname(name):
    """True if a CNAME record exists at this name."""
    try:
        dns.resolver.resolve(name, "CNAME")
        return True
    except DNS_MISSING:
        return False


def uses_m365(domain, spf_record=""):
    """True if this domain's mail runs through Microsoft 365.
    Checks SPF first (catches tenants behind Proofpoint/Mimecast filters), then MX."""
    if "spf.protection.outlook.com" in spf_record.lower():
        return True
    try:
        answers = dns.resolver.resolve(domain, "MX")
    except DNS_MISSING:
        return False
    # r.exchange is the mail server name, e.g. 'contoso-com.mail.protection.outlook.com.'
    return any(str(r.exchange).lower().rstrip(".").endswith("mail.protection.outlook.com")
               for r in answers)


def normalize_domain(text):
    """Turn whatever was typed ('https://www.Contoso.com/about') into a bare domain ('contoso.com')."""
    text = text.strip().lower()
    if "://" in text:
        text = urlparse(text).hostname or ""   # pulls 'www.contoso.com' out of a full URL
    text = text.split("/")[0].rstrip(".")      # drop any leftover path or trailing dot
    if text.startswith("www."):
        text = text[4:]                        # mail records live on the root domain, not www
    return text


def domain_exists(domain):
    """False only if DNS says the domain doesn't exist at all (NXDOMAIN)."""
    try:
        dns.resolver.resolve(domain, "NS")
        return True
    except dns.resolver.NXDOMAIN:
        return False
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout):
        return True  # the name exists, it just has no NS record of its own


# ---------- The check ----------

def finding(severity, domain, title, detail, remediation):
    """Build a finding in the same format every check uses."""
    return {"check": "Email Authentication", "severity": severity, "title": f"{domain}: {title}",
            "detail": detail, "affected": [domain], "remediation": remediation}


def check_domain(domain):
    """Check one domain. Returns (summary dict, list of findings)."""
    findings = []

    # --- SPF ---
    spf = [r for r in get_txt(domain) if r.lower().startswith("v=spf1")]
    if not spf:
        findings.append(finding("High", domain, "No SPF record",
            "Anyone can send mail claiming to be from this domain.",
            "Add a TXT record: v=spf1 include:spf.protection.outlook.com -all"))
    elif len(spf) > 1:
        findings.append(finding("High", domain, "Multiple SPF records",
            "More than one SPF record makes SPF fail for every message (RFC 7208).",
            "Merge them into a single v=spf1 record."))
    else:
        record = spf[0].lower()
        if "+all" in record:
            findings.append(finding("Critical", domain, "SPF allows any sender (+all)",
                "The SPF record authorizes every server on the internet to send as this domain.",
                "Change +all to -all (or ~all)."))
        elif "?all" in record:
            findings.append(finding("Medium", domain, "SPF is neutral (?all)",
                "Neutral SPF gives receivers no instruction, so spoofed mail isn't penalized.",
                "Change ?all to -all (or ~all)."))

    # --- DKIM (M365's selectors only apply if M365 actually handles this domain's mail) ---
    if uses_m365(domain, spf[0] if spf else ""):
        dkim_found = any(
            has_cname(f"{sel}._domainkey.{domain}") or get_txt(f"{sel}._domainkey.{domain}")
            for sel in ("selector1", "selector2")
        )
        if not dkim_found:
            findings.append(finding("Medium", domain, "No Microsoft 365 DKIM records",
                "Outgoing mail isn't signed with the domain's own DKIM key.",
                "In Microsoft Defender > Email authentication > DKIM, publish the two CNAME records and enable signing."))
    else:
        dkim_found = None  # None = "not checked", which is different from False = "checked and missing"

    # --- DMARC ---
    dmarc = [r for r in get_txt(f"_dmarc.{domain}") if r.lower().startswith("v=dmarc1")]
    policy = None
    if not dmarc:
        findings.append(finding("High", domain, "No DMARC record",
            "Receivers have no policy for mail that fails SPF/DKIM, and the owner gets no spoofing reports.",
            "Add TXT at _dmarc: v=DMARC1; p=quarantine; rua=mailto:dmarc@" + domain))
    else:
        # Turn 'v=DMARC1; p=none; rua=...' into {'v': 'DMARC1', 'p': 'none', ...}
        tags = dict(part.strip().split("=", 1) for part in dmarc[0].split(";") if "=" in part)
        policy = tags.get("p", "").lower()
        if policy == "none":
            findings.append(finding("Medium", domain, "DMARC policy is p=none (monitor only)",
                "Spoofed mail is reported but still delivered.",
                "After reviewing reports, move to p=quarantine, then p=reject."))

    summary = {"domain": domain, "spf": spf[0] if spf else None,
               "dkim": dkim_found, "dmarc_policy": policy}
    return summary, findings


def run(domains):
    """Run the check across a list of domains (URLs and typos are handled safely)."""
    summaries, findings = [], []
    for raw in domains:
        domain = normalize_domain(raw)
        if not domain_exists(domain):
            summaries.append({"domain": domain, "error": "domain does not exist in DNS (typo?)"})
            continue
        summary, domain_findings = check_domain(domain)
        summaries.append(summary)
        findings.extend(domain_findings)
    return {"domains": summaries, "findings": findings}


def tenant_domains(graph):
    """Verified domains in the tenant, skipping Microsoft-managed *.onmicrosoft.com ones."""
    domains = graph.get_all("/domains", params={"$select": "id,isVerified"})
    return [d["id"] for d in domains
            if d.get("isVerified") and not d["id"].endswith(".onmicrosoft.com")]


if __name__ == "__main__":
    # Domains typed after the command win; otherwise pull them from the tenant
    domains = sys.argv[1:] or tenant_domains(GraphClient())
    if not domains:
        raise SystemExit("No custom domains in this tenant. Pass some: python -m checks.email_auth example.com")

    result = run(domains)
    dkim_text = {True: "found", False: "MISSING", None: "not checked (mail not hosted in M365)"}

    for s in result["domains"]:
        if s.get("error"):
            print(f"\n{s['domain']}\n  SKIPPED: {s['error']}")
            continue
        print(f"\n{s['domain']}")
        print(f"  SPF:   {s['spf'] or 'MISSING'}")
        print(f"  DKIM:  {dkim_text[s['dkim']]}")
        print(f"  DMARC: {'p=' + s['dmarc_policy'] if s['dmarc_policy'] else 'MISSING'}")

    print(f"\n{len(result['findings'])} finding(s):")
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['title']}")