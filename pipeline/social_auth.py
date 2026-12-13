from dataclasses import dataclass
from time import time
from typing import Mapping


SOCIAL_PROVIDERS = {"google": "Google", "github": "GitHub"}
DISCOVERY_SUFFIX = "/.well-known/openid-configuration"


@dataclass(frozen=True)
class SocialIdentity:
    issuer: str
    subject: str
    display_name: str


def configured_providers(auth: Mapping) -> dict[str, str]:
    if not auth.get("redirect_uri") or not auth.get("cookie_secret"):
        return {}
    providers = {}
    for name in SOCIAL_PROVIDERS:
        settings = auth.get(name, {})
        metadata = settings.get("server_metadata_url", "")
        if (
            settings.get("client_id") and settings.get("client_secret")
            and isinstance(metadata, str) and metadata.endswith(DISCOVERY_SUFFIX)
        ):
            providers[name] = metadata.removesuffix(DISCOVERY_SUFFIX)
    return providers


def social_identity(claims: Mapping, providers: Mapping[str, str]) -> SocialIdentity | None:
    """Resolve identity claims already verified by Streamlit's OIDC callback."""
    issuer = claims.get("iss")
    subject = claims.get("sub")
    expiration = claims.get("exp")
    if claims.get("is_logged_in") is not True or not isinstance(issuer, str) or not isinstance(subject, str):
        return None
    if not subject.strip() or not isinstance(expiration, (int, float)) or not expiration > time():
        return None
    if issuer == "accounts.google.com":
        issuer = "https://accounts.google.com"
    issuer = issuer.rstrip("/")
    if issuer == providers.get("google"):
        provider = "google"
    elif issuer == providers.get("github") and subject.startswith("github|") and subject.removeprefix("github|"):
        provider = "github"
    else:
        return None
    display_name = next(
        (value.strip()[:80] for field in ("name", "nickname", "preferred_username")
         if isinstance(value := claims.get(field), str) and value.strip()),
        f"{SOCIAL_PROVIDERS[provider]} account",
    )
    return SocialIdentity(issuer, subject, display_name)
