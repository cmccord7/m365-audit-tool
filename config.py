"""config.py - Loads tenant credentials and Graph settings.
Reads .env (the development tenant) by default; load() switches to a client profile."""
from pathlib import Path
from dotenv import dotenv_values

SCOPES = ["https://graph.microsoft.com/.default"]  # ".default" = all permissions granted to the app
GRAPH_URL = "https://graph.microsoft.com/v1.0"
DEFAULT_ENV = Path(__file__).parent / ".env"

# Filled in by load()
CLIENT_ID = TENANT_ID = CLIENT_SECRET = AUTHORITY = CLIENT_NAME = None
DOMAINS = []


def load(env_path=DEFAULT_ENV):
    """Load credentials and settings from one .env-style file."""
    global CLIENT_ID, TENANT_ID, CLIENT_SECRET, AUTHORITY, CLIENT_NAME, DOMAINS

    # dotenv_values reads the file into a dict WITHOUT copying it into environment variables.
    # That matters for an MSP: one client's credentials can never leak into another client's run.
    values = dotenv_values(env_path)

    CLIENT_ID = values.get("M365_CLIENT_ID")
    TENANT_ID = values.get("M365_TENANT_ID")
    CLIENT_SECRET = values.get("M365_CLIENT_SECRET")
    CLIENT_NAME = values.get("CLIENT_NAME")
    DOMAINS = [d.strip() for d in (values.get("DOMAINS") or "").split(",") if d.strip()]
    AUTHORITY = f"https://login.microsoftonline.com/{TENANT_ID}"


def validate():
    """Stop early with a clear message if any credential is missing."""
    missing = [name for name, value in {
        "M365_CLIENT_ID": CLIENT_ID,
        "M365_TENANT_ID": TENANT_ID,
        "M365_CLIENT_SECRET": CLIENT_SECRET,
    }.items() if not value]
    if missing:
        raise SystemExit(f"Missing settings: {', '.join(missing)}")


load()  # default: the development tenant in .env