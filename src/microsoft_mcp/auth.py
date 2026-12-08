import os
import msal
import pathlib as pl
from typing import NamedTuple
from dotenv import load_dotenv

load_dotenv()

CACHE_FILE = pl.Path.home() / ".microsoft_mcp_token_cache.json"
SCOPES = ["https://graph.microsoft.com/.default"]


class Account(NamedTuple):
    username: str
    account_id: str


# --------------------------------------------------------------------------
# App-only (certificate / client-credentials) auth — additive, opt-in.
#
# Activated ONLY when MICROSOFT_MCP_AUTH_MODE=app. When unset (default) every
# function below short-circuits and the original device-code public-client
# flow runs unchanged. Used to bind a single persona (e.g. Avery) to a single
# mailbox via an Entra app registration + Exchange RBAC scoping.
#
# Required env in app mode:
#   MICROSOFT_MCP_AUTH_MODE=app
#   MICROSOFT_MCP_CLIENT_ID         Avery's app registration (client) id
#   MICROSOFT_MCP_TENANT_ID         specific tenant GUID (NOT "common")
#   MICROSOFT_MCP_MAILBOX           the one mailbox UPN this app may touch
#   MICROSOFT_MCP_CERT_KEY_VAULT_URL   https://<vault>.vault.azure.net
#   MICROSOFT_MCP_CERT_NAME         certificate name in Key Vault
# Key Vault is read with azure-identity DefaultAzureCredential (locally: az
# login; in Azure: managed identity). The private key never lands on disk.
# --------------------------------------------------------------------------

_APP_ONLY: dict[str, object] = {}


def _auth_mode() -> str:
    return os.getenv("MICROSOFT_MCP_AUTH_MODE", "device").strip().lower()


def app_mailbox() -> str | None:
    """Configured mailbox UPN in app mode, else None.

    graph.py uses this to rewrite '/me' -> '/users/{mailbox}', since
    application-permission tokens have no signed-in-user context.
    """
    if _auth_mode() != "app":
        return None
    mb = os.getenv("MICROSOFT_MCP_MAILBOX")
    if not mb:
        raise ValueError("MICROSOFT_MCP_MAILBOX is required when MICROSOFT_MCP_AUTH_MODE=app")
    return mb


def _load_cert_from_key_vault() -> dict[str, str]:
    if "cert" in _APP_ONLY:
        return _APP_ONLY["cert"]  # type: ignore[return-value]

    vault_url = os.getenv("MICROSOFT_MCP_CERT_KEY_VAULT_URL")
    cert_name = os.getenv("MICROSOFT_MCP_CERT_NAME")
    if not vault_url or not cert_name:
        raise ValueError(
            "MICROSOFT_MCP_CERT_KEY_VAULT_URL and MICROSOFT_MCP_CERT_NAME are "
            "required when MICROSOFT_MCP_AUTH_MODE=app"
        )

    # Imported lazily so device-mode users need none of these dependencies.
    import base64
    from azure.identity import DefaultAzureCredential
    from azure.keyvault.secrets import SecretClient
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.serialization import pkcs12

    cred = DefaultAzureCredential()
    secret = SecretClient(vault_url=vault_url, credential=cred).get_secret(cert_name)
    raw = secret.value or ""

    # A KV certificate with an exportable key is retrievable via the secret
    # of the same name: PKCS#12 (base64) when the cert policy content type is
    # application/x-pkcs12, otherwise PEM.
    key = cert = None
    try:
        key, cert, _ = pkcs12.load_key_and_certificates(
            base64.b64decode(raw), None
        )
    except Exception:
        pem = raw.encode()
        key = serialization.load_pem_private_key(pem, password=None)
        from cryptography import x509

        cert = x509.load_pem_x509_certificate(pem)

    if key is None or cert is None:
        raise ValueError(f"Could not load private key + cert from Key Vault secret '{cert_name}'")

    bundle = {
        "private_key": key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
        "thumbprint": cert.fingerprint(hashes.SHA1()).hex(),
        "public_certificate": cert.public_bytes(serialization.Encoding.PEM).decode(),
    }
    _APP_ONLY["cert"] = bundle
    return bundle


def _get_confidential_app() -> "msal.ConfidentialClientApplication":
    app = _APP_ONLY.get("app")
    if app is not None:
        return app  # type: ignore[return-value]

    client_id = os.getenv("MICROSOFT_MCP_CLIENT_ID")
    tenant_id = os.getenv("MICROSOFT_MCP_TENANT_ID")
    if not client_id:
        raise ValueError("MICROSOFT_MCP_CLIENT_ID environment variable is required")
    if not tenant_id or tenant_id == "common":
        raise ValueError(
            "MICROSOFT_MCP_TENANT_ID must be a specific tenant GUID in app mode "
            "(client-credentials cannot use 'common')"
        )

    app = msal.ConfidentialClientApplication(
        client_id,
        authority=f"https://login.microsoftonline.com/{tenant_id}",
        client_credential=_load_cert_from_key_vault(),
    )
    _APP_ONLY["app"] = app
    return app


def _get_app_only_token() -> str:
    app = _get_confidential_app()
    result = app.acquire_token_for_client(scopes=SCOPES)
    if "access_token" not in result:
        raise Exception(
            f"App-only auth failed: {result.get('error_description', result.get('error', 'unknown'))}"
        )
    return result["access_token"]


def _read_cache() -> str | None:
    try:
        return CACHE_FILE.read_text()
    except FileNotFoundError:
        return None


def _write_cache(content: str) -> None:
    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    CACHE_FILE.write_text(content)


def get_app() -> msal.PublicClientApplication:
    client_id = os.getenv("MICROSOFT_MCP_CLIENT_ID")
    if not client_id:
        raise ValueError("MICROSOFT_MCP_CLIENT_ID environment variable is required")

    tenant_id = os.getenv("MICROSOFT_MCP_TENANT_ID", "common")
    authority = f"https://login.microsoftonline.com/{tenant_id}"

    cache = msal.SerializableTokenCache()
    cache_content = _read_cache()
    if cache_content:
        cache.deserialize(cache_content)

    app = msal.PublicClientApplication(
        client_id, authority=authority, token_cache=cache
    )

    return app


def get_token(account_id: str | None = None) -> str:
    if _auth_mode() == "app":
        return _get_app_only_token()

    app = get_app()

    accounts = app.get_accounts()
    account = None

    if account_id:
        # Accept either the MSAL home_account_id or the mailbox address
        # (callers kept passing the address; a miss used to fall into a
        # blocking device-code flow whose code nobody could see -> 120s+ hang).
        wanted = account_id.strip().lower()
        account = next(
            (
                a
                for a in accounts
                if a["home_account_id"].lower() == wanted
                or (a.get("username") or "").lower() == wanted
            ),
            None,
        )
        if account is None:
            known = ", ".join(a.get("username", "?") for a in accounts) or "none"
            raise Exception(
                f"Unknown account '{account_id}'. Signed-in accounts: {known}. "
                "Use list_accounts, or authenticate_account to add one."
            )
    elif accounts:
        account = accounts[0]

    result = app.acquire_token_silent(SCOPES, account=account) if account else None

    if not result:
        # Never start a device-code flow from inside a tool call: on the MCP
        # stdio transport the code is invisible and the call blocks for ~15 min.
        raise Exception(
            "Sign-in needed for this account (token missing or revoked). "
            "Run authenticate_account, enter the code, then complete_authentication."
        )

    if "error" in result:
        raise Exception(
            f"Auth failed: {result.get('error_description', result['error'])}"
        )

    cache = app.token_cache
    if isinstance(cache, msal.SerializableTokenCache) and cache.has_state_changed:
        _write_cache(cache.serialize())

    return result["access_token"]


def list_accounts() -> list[Account]:
    if _auth_mode() == "app":
        mb = app_mailbox()
        return [Account(username=mb, account_id=mb)] if mb else []

    app = get_app()
    return [
        Account(username=a["username"], account_id=a["home_account_id"])
        for a in app.get_accounts()
    ]


def authenticate_new_account() -> Account | None:
    """Authenticate a new account interactively"""
    if _auth_mode() == "app":
        raise RuntimeError(
            "Interactive authentication is not applicable in app-only mode "
            "(MICROSOFT_MCP_AUTH_MODE=app); access is via certificate + "
            "Exchange RBAC, not device-code sign-in."
        )

    app = get_app()

    flow = app.initiate_device_flow(scopes=SCOPES)
    if "user_code" not in flow:
        raise Exception(
            f"Failed to get device code: {flow.get('error_description', 'Unknown error')}"
        )

    print("\nTo authenticate:")
    print(
        f"1. Visit: {flow.get('verification_uri', flow.get('verification_url', 'https://microsoft.com/devicelogin'))}"
    )
    print(f"2. Enter code: {flow['user_code']}")
    print("3. Sign in with your Microsoft account")
    print("\nWaiting for authentication...")

    result = app.acquire_token_by_device_flow(flow)

    if "error" in result:
        raise Exception(
            f"Auth failed: {result.get('error_description', result['error'])}"
        )

    cache = app.token_cache
    if isinstance(cache, msal.SerializableTokenCache) and cache.has_state_changed:
        _write_cache(cache.serialize())

    # Get the newly added account
    accounts = app.get_accounts()
    if accounts:
        # Find the account that matches the token we just got
        for account in accounts:
            if (
                account.get("username", "").lower()
                == result.get("id_token_claims", {})
                .get("preferred_username", "")
                .lower()
            ):
                return Account(
                    username=account["username"], account_id=account["home_account_id"]
                )
        # If exact match not found, return the last account
        account = accounts[-1]
        return Account(
            username=account["username"], account_id=account["home_account_id"]
        )

    return None
