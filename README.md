# M365 Security Audit Tool

An automated, read-only Microsoft 365 security audit tool written in Python. It connects to a tenant through the Microsoft Graph API, runs six security checks, and produces a prioritized HTML report with Critical / High / Medium findings and remediation steps.

Built as an individual security project at the University of North Florida, based on manual M365 audits performed during an internship at an MSP in Jacksonville, FL.

## What it checks

| Check | What gets flagged |
| --- | --- |
| MFA status | Users with no MFA method registered; whether Security Defaults is on |
| Admin roles | More than 2 Global Administrators; guests holding admin roles; privileged accounts without MFA |
| Guest accounts | All guests, plus invitations not accepted after 30+ days |
| Inactive accounts | Enabled accounts with no sign-in in 30+ days (requires Entra ID P1/P2; reported as skipped otherwise) |
| Email authentication | Missing or weak SPF, missing DKIM, DMARC missing or `p=none` |
| Secure Score | Current Microsoft Secure Score and top improvement actions |

A cross-check rates any Global Administrator without MFA as **Critical** and any other privileged role without MFA as **High**. Privileged roles are identified with Microsoft's own `isPrivileged` label (Graph beta), with a name-based fallback.

## Requirements

- Python 3.14 (the version used in development)
- A Microsoft 365 tenant you own or have written permission to audit
- An Entra ID app registration with these Microsoft Graph **application** permissions, with admin consent granted:
  `User.Read.All`, `Directory.Read.All`, `Policy.Read.All`, `AuditLog.Read.All`, `Reports.Read.All`, `SecurityEvents.Read.All`, `Mail.ReadBasic.All` (reserved for the planned mail forwarding check)

All permissions are read-only. The tool never changes tenant settings.

## Setup

```bash
git clone https://github.com/YOUR-USERNAME/m365-security-audit-tool.git
cd m365-security-audit-tool
python -m venv .venv
.venv\Scripts\activate          # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

### Create the app registration

1. Microsoft Entra admin center → **App registrations** → **New registration**.
2. **API permissions** → add the application permissions above → **Grant admin consent**.
3. **Certificates & secrets** → create a client secret and copy its value.
4. Copy the **Application (client) ID** and **Directory (tenant) ID** from the Overview page.

### Add a client profile

Copy `clients/example.env.template` to `clients/<client-name>.env` and fill it in:

```
CLIENT_NAME=Example Client Inc
M365_CLIENT_ID=00000000-0000-0000-0000-000000000000
M365_TENANT_ID=00000000-0000-0000-0000-000000000000
M365_CLIENT_SECRET=your-client-secret
DOMAINS=example.com
```

`DOMAINS` is optional; when blank, the tool auto-detects the tenant's verified domains. Real `.env` files are ignored by Git. Never commit them.

## Running an audit

Interactive (pick a client, confirm the domain, report opens in your browser):

```bash
python main.py
```

On Windows you can also double-click `Run audit.bat`.

Scripted:

```bash
python main.py --profile <client-name> --domain example.com --open
```

| Flag | Meaning |
| --- | --- |
| `--profile` | Client profile name in `clients/`, or a path to an `.env` file |
| `--domain` | Domain for the SPF/DKIM/DMARC check (repeatable) |
| `--client` | Client name shown on the report |
| `--report` | Also generate the HTML report |
| `--open` | Generate the report and open it in the browser |
| `--output`, `--html` | Custom paths for the JSON results and HTML report |

Rebuild an HTML report from saved results without contacting the tenant:

```bash
python report.py --input reports/<file>.json --output report.html --client "Client Name"
```

Results go to `reports/` (ignored by Git, because they contain tenant data).

## Project structure

```
main.py                     Entry point, cross-checks, severity rating
config.py                   Loads a client profile with python-dotenv
auth.py                     MSAL client credentials authentication
graph.py                    GraphClient: paging, 429 retry, GraphError
checks/                     mfa, admin_roles, guests, inactive, email_auth, secure_score
report.py                   Renders the HTML report with Jinja2
templates/report.html       Report template
test_connection.py          Quick check that authentication and Graph access work
Run audit.bat               Windows launcher
clients/example.env.template  Profile template
docs/                       Sample report screenshot and demo notes
```

## Sample results

`docs/` contains a screenshot of a report from the developer test tenant, seeded with misconfigurations modeled on a real small-business client: 4 Global Admins (3 without MFA), a guest holding User Administrator, and a stale guest invite. That run produced 3 Critical, 2 High and 2 Medium findings; the inactive-accounts check was skipped because the tenant has no Entra ID P1/P2 license.

## Known limitations

- Mail forwarding / inbox rule detection is not implemented yet (needs Exchange Online mailboxes to test).
- The inactive-accounts check needs Entra ID P1/P2.
- MFA status reflects methods registered in the tenant, not Conditional Access enforcement.
- Privileged-role classification uses a Microsoft Graph beta endpoint, with a name-based fallback.

## Authorized use only

Only run this tool against tenants you own or have written permission to audit.
