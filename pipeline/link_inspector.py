from ipaddress import ip_address
import re
from urllib.parse import urlsplit


SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "is.gd", "ow.ly", "buff.ly"}
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.IGNORECASE)


def inspect_link(url: str) -> tuple[str, list[str]]:
    """Return the parsed hostname and visible warning signs without opening the URL."""
    url = url.strip()
    if not url or "\\" in url or any(char.isspace() or ord(char) < 32 for char in url):
        raise ValueError("Enter one HTTP or HTTPS link without spaces or backslashes.")

    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ValueError("Enter a valid HTTP or HTTPS link.") from exc

    if parts.scheme not in {"http", "https"} or not host:
        raise ValueError("Include a hostname and start the link with http:// or https://.")

    authority = parts.netloc.rsplit("@", 1)[-1]
    if "[" in authority and not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", authority):
        raise ValueError("The link has an invalid hostname or port.")

    signals = []
    if parts.scheme == "http":
        signals.append("Uses HTTP without encryption.")
    if parts.username is not None:
        signals.append("Contains user information before the hostname.")
    if port is not None and port != (443 if parts.scheme == "https" else 80):
        signals.append("Uses a non-default port.")

    try:
        ip_address(host)
    except ValueError:
        try:
            ascii_host = host.encode("idna").decode("ascii").lower().removesuffix(".")
        except UnicodeError as exc:
            raise ValueError("The link has an invalid hostname.") from exc

        labels = ascii_host.split(".")
        if len(ascii_host) > 253 or not all(DOMAIN_LABEL.fullmatch(label) for label in labels):
            raise ValueError("The link has an invalid hostname.")
        if ascii_host in SHORTENERS:
            signals.append("Uses a known URL shortener that hides the destination.")
        if not host.isascii() or any(label.startswith("xn--") for label in labels):
            signals.append("Uses an internationalized hostname. Check its spelling carefully.")
    else:
        signals.append("Uses a numerical IP address as the hostname.")

    return host, signals
