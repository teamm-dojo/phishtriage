"""Safe URL and host defanging utilities (prevents clickable or live links)."""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

_SCHEME_DEFANG_MAP: dict[str, str] = {
    "http": "hxxp",
    "https": "hxxps",
    "hxxp": "hxxp",
    "hxxps": "hxxps",
    "ftp": "fxp",
    "ftps": "fxps",
    "ws": "wxxs",
    "wss": "wxxss",
}

_INLINE_URL_RE = re.compile(
    r"(?i)\b(?:https?|hxxps?|ftp)://[^\s<>'\"\)\]]+"
)


def refang_scheme(url: str) -> str:
    """Normalize already-defanged schemes/dots locally for static parsing only."""
    cleaned = url.strip()
    cleaned = re.sub(r"(?i)^hxxps://", "https://", cleaned)
    cleaned = re.sub(r"(?i)^hxxp://", "http://", cleaned)
    cleaned = re.sub(r"(?i)^fxps?://", "ftp://", cleaned)
    cleaned = cleaned.replace("[.]", ".")
    return cleaned


def defang_host(host: str | None) -> str:
    """Defang dots (and IPv6 colons) in a hostname or IP literal."""
    if not host:
        return ""
    cleaned = host.strip()
    if ":" in cleaned and not cleaned.startswith("["):
        return cleaned.replace(":", "[:]").replace(".", "[.]")
    return cleaned.replace(".", "[.]")


def defang_url(raw_url: str) -> str:
    """Defang a URL string so it cannot be auto-linked or clicked in UIs/reports."""
    if not raw_url:
        return ""
    text = raw_url.strip()
    lower = text.lower()

    if lower.startswith(("javascript:", "vbscript:", "data:")):
        scheme, _, rest = text.partition(":")
        return f"{scheme}[:]{rest}"

    normalized_for_parse = refang_scheme(text)
    if normalized_for_parse.startswith("//"):
        normalized_for_parse = "http:" + normalized_for_parse

    try:
        parts = urlsplit(normalized_for_parse)
    except ValueError:
        return text.replace("://", "[://]").replace(".", "[.]")

    scheme_lower = parts.scheme.lower()
    if not scheme_lower:
        return defang_host(text)

    defanged_scheme = _SCHEME_DEFANG_MAP.get(scheme_lower, f"{scheme_lower}[:]")
    if not parts.netloc:
        return f"{defanged_scheme}:{defang_host(parts.path)}"

    hostname = parts.hostname or ""
    defanged_h = defang_host(hostname)
    if hostname and ":" in hostname and not defanged_h.startswith("["):
        defanged_h = f"[{defanged_h}]"

    userinfo = ""
    if parts.username is not None:
        userinfo = parts.username
        if parts.password is not None:
            userinfo += f":{parts.password}"
        userinfo += "@"

    port_suffix = ""
    try:
        if parts.port is not None:
            port_suffix = f":{parts.port}"
    except ValueError:
        pass

    netloc = f"{userinfo}{defanged_h}{port_suffix}"
    if parts.scheme.lower() in _SCHEME_DEFANG_MAP or text.lower().startswith(
        ("http://", "https://", "hxxp://", "hxxps://", "ftp://")
    ):
        return urlunsplit((defanged_scheme, netloc, parts.path, parts.query, parts.fragment))

    return f"{defanged_scheme}//{netloc}{parts.path}"


def defang_text(text: str) -> str:
    """Defang any URLs embedded inside free-form text (such as anchor labels)."""
    if not text:
        return ""
    return _INLINE_URL_RE.sub(lambda m: defang_url(m.group(0)), text)
