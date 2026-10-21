"""auth.py - Gets an access token using the OAuth 2.0 client credentials flow."""
import msal
import config


def get_access_token():
    config.validate()

    # A "confidential client" is an app that can keep a secret (runs on a server/your PC, not in a browser)
    app = msal.ConfidentialClientApplication(
        client_id=config.CLIENT_ID,
        client_credential=config.CLIENT_SECRET,
        authority=config.AUTHORITY,
    )

    # Client credentials flow: the app logs in as itself, no user sign-in prompt
    result = app.acquire_token_for_client(scopes=config.SCOPES)

    if "access_token" in result:
        return result["access_token"]

    # If login failed, MSAL returns an error code + description instead of a token
    raise SystemExit(f"Authentication failed: {result.get('error')}\n{result.get('error_description')}")