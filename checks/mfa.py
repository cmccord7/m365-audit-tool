"""checks/mfa.py - Flags users with no MFA method registered and checks whether MFA is enforced."""
from graph import GraphClient, GraphError

# Authentication method types that count as a real second factor.
# Password and email are deliberately excluded: email is only used for password reset, not sign-in MFA.
MFA_METHOD_TYPES = {
    "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
    "#microsoft.graph.phoneAuthenticationMethod",
    "#microsoft.graph.fido2AuthenticationMethod",
    "#microsoft.graph.softwareOathAuthenticationMethod",
    "#microsoft.graph.windowsHelloForBusinessAuthenticationMethod",
    "#microsoft.graph.platformCredentialAuthenticationMethod",
}


def friendly_name(odata_type):
    """'#microsoft.graph.phoneAuthenticationMethod' -> 'phone'"""
    return odata_type.replace("#microsoft.graph.", "").replace("AuthenticationMethod", "")


def run(graph):
    """Run the MFA check. Returns a dict with per-user rows and a list of findings."""
    findings = []

    # --- Part 1: is MFA enforced tenant-wide via Security Defaults? ---
    policy = graph.get("/policies/identitySecurityDefaultsEnforcementPolicy")
    security_defaults_on = policy.get("isEnabled", False)

    if not security_defaults_on:
        findings.append({
            "check": "MFA",
            "severity": "High",
            "title": "Security Defaults are disabled",
            "detail": "Nothing at the tenant level forces users to complete MFA, "
                      "unless Conditional Access policies do (requires Entra ID P1).",
            "remediation": "Enable Security Defaults (Entra admin center > Overview > Properties > "
                           "Manage security defaults), or create a Conditional Access policy requiring MFA for all users.",
        })

    # --- Part 2: which users have no MFA method registered? ---
    users = graph.get_all("/users", params={
        "$select": "id,displayName,userPrincipalName,userType,accountEnabled"
    })

    rows = []
    no_mfa = []
    for user in users:
        # Guests register MFA in their home tenant, and disabled accounts can't sign in. Skip both.
        if user.get("userType") == "Guest" or not user.get("accountEnabled", True):
            continue

        try:
            methods = graph.get_all(f"/users/{user['id']}/authentication/methods")
        except GraphError as e:
            # Don't let one problem user crash the whole audit. Record it and move on.
            rows.append((user["userPrincipalName"], "UNKNOWN", f"error: {e}"))
            continue

        types = {m["@odata.type"] for m in methods}
        mfa_types = types & MFA_METHOD_TYPES  # set intersection: only the real second factors

        if mfa_types:
            rows.append((user["userPrincipalName"], "OK", ", ".join(friendly_name(t) for t in mfa_types)))
        else:
            rows.append((user["userPrincipalName"], "NO MFA", ", ".join(friendly_name(t) for t in types) or "none"))
            no_mfa.append(user["userPrincipalName"])

    if no_mfa:
        if security_defaults_on:
            # Security Defaults only forces MFA *registration* at the next sign-in. Until then, whoever
            # signs in first with the password (possibly an attacker) gets to register their own MFA method.
            detail = ("Security Defaults will prompt these users to set up MFA at their next sign-in, but "
                      "until they do, anyone who signs in first with the password can register their own "
                      "MFA method and take over the account.")
        else:
            detail = "These accounts can be signed into with a password alone."
        findings.append({
            "check": "MFA",
            "severity": "Critical",
            "title": f"{len(no_mfa)} user(s) have no MFA method registered",
            "detail": detail,
            "affected": no_mfa,
            "remediation": "Require these users to register Microsoft Authenticator, then enforce MFA "
                           "via Security Defaults or Conditional Access.",
        })

    return {"security_defaults": security_defaults_on, "rows": rows, "findings": findings}


# Lets you run this one check by itself while developing
if __name__ == "__main__":
    result = run(GraphClient())

    print(f"Security Defaults enabled: {result['security_defaults']}\n")
    for upn, status, methods in result["rows"]:
        print(f"  [{status:7}] {upn}  ({methods})")

    print(f"\n{len(result['findings'])} finding(s):")
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['title']}")