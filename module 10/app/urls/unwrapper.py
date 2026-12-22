"""Offline redirect, SafeLinks, Proofpoint, and Mimecast URL unwrapper."""

from __future__ import annotations

import re
from urllib.parse import parse_qs, unquote, urlsplit

from app.urls.defanger import refang_scheme

_MAX_UNWRAP_DEPTH = 5
_PROOFPOINT_V3_RE = re.compile(r"__([^_]+)__", re.IGNORECASE)
_PROOFPOINT_V3_ESCAPE_RE = re.compile(r"\*-([0-9a-fA-F]{2})")
_REDIRECT_PARAM_NAMES: tuple[str, ...] = (
    "url",
    "u",
    "q",
    "target",
    "dest",
    "destination",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "next",
    "continue",
    "link",
    "out",
    "goto",
    "r",
)
_HTTP_URL_PREFIX_RE = re.compile(r"(?i)^(?:https?|hxxps?)://")


def _decode_proofpoint_v3(url_path: str) -> str | None:
    match = _PROOFPOINT_V3_RE.search(url_path)
    if not match:
        return None
    inner = match.group(1)
    # Proofpoint v3 encodes special chars as *-XX hex or replaces * with %
    decoded = _PROOFPOINT_V3_ESCAPE_RE.sub(
        lambda m: chr(int(m.group(1), 16)), inner
    )
    decoded = unquote(decoded)
    if _HTTP_URL_PREFIX_RE.match(decoded):
        return decoded
    return None


def _decode_proofpoint_v2(encoded_u: str) -> str | None:
    # Proofpoint v2 substitutes '-' for '%' and '_' for '/'
    restored = unquote(encoded_u.replace("-", "%").replace("_", "/"))
    if _HTTP_URL_PREFIX_RE.match(restored):
        return restored
    return None


def _looks_like_url(candidate: str) -> bool:
    if _HTTP_URL_PREFIX_RE.match(candidate):
        return True
    unquoted = unquote(candidate)
    return bool(_HTTP_URL_PREFIX_RE.match(unquoted))


def _unwrap_once(url: str) -> tuple[str | None, str | None]:
    """Attempt a single static unwrap step, returning (next_url, reason)."""
    normalized = refang_scheme(url)
    try:
        parts = urlsplit(normalized)
    except ValueError:
        return None, None

    host = (parts.hostname or "").lower()
    path = parts.path or ""
    qs = parse_qs(parts.query, keep_blank_values=False)

    # 1. Microsoft Defender SafeLinks
    if host == "safelinks.protection.outlook.com" or host.endswith(
        ".safelinks.protection.outlook.com"
    ):
        for param in ("url", "target"):
            vals = qs.get(param)
            if vals:
                candidate = refang_scheme(unquote(vals[0]).strip())
                if _looks_like_url(candidate):
                    return candidate, "microsoft_safelinks"

    # 2. Proofpoint URL Defense (v1 / v2 / v3)
    if host == "urldefense.com" or host.endswith(".urldefense.com") or host.endswith(
        "urldefense.proofpoint.com"
    ):
        if "/v3/" in path:
            decoded_v3 = _decode_proofpoint_v3(path)
            if decoded_v3:
                return refang_scheme(decoded_v3), "proofpoint_urldefense_v3"
        if "/v2/" in path and "u" in qs:
            decoded_v2 = _decode_proofpoint_v2(qs["u"][0])
            if decoded_v2:
                return refang_scheme(decoded_v2), "proofpoint_urldefense_v2"
        if "u" in qs:
            candidate = refang_scheme(unquote(qs["u"][0]).strip())
            if _looks_like_url(candidate):
                return candidate, "proofpoint_urldefense"

    # 3. Google Redirects
    if host in {"google.com", "www.google.com"} and path == "/url":
        for param in ("q", "url"):
            vals = qs.get(param)
            if vals:
                candidate = refang_scheme(unquote(vals[0]).strip())
                if _looks_like_url(candidate):
                    return candidate, "google_redirect"

    # 4. Mimecast URL Protect
    if host.startswith("protect-") and host.endswith(".mimecast.com"):
        for param in ("url", "domain"):
            vals = qs.get(param)
            if vals:
                raw_val = unquote(vals[0]).strip()
                if param == "domain" and not _looks_like_url(raw_val):
                    raw_val = f"https://{raw_val}"
                candidate = refang_scheme(raw_val)
                if _looks_like_url(candidate):
                    return candidate, "mimecast_protect"

    # 5. Generic redirect query parameters
    for param in _REDIRECT_PARAM_NAMES:
        vals = qs.get(param)
        if not vals:
            continue
        raw_val = unquote(vals[0]).strip()
        if _looks_like_url(raw_val):
            candidate = refang_scheme(raw_val)
            if candidate != normalized:
                return candidate, f"redirect_param:{param}"

    return None, None


def unwrap_url_chain(
    url: str, *, max_depth: int = _MAX_UNWRAP_DEPTH
) -> tuple[str, list[str], list[str]]:
    """Iteratively unwrap SafeLinks and redirect wrappers without network calls.

    Returns ``(final_url, raw_chain, unwrap_reasons)``.
    """
    current = refang_scheme(url.strip())
    chain: list[str] = [current]
    reasons: list[str] = []
    seen = {current}

    for _ in range(max_depth):
        next_url, reason = _unwrap_once(current)
        if not next_url or next_url in seen:
            break
        seen.add(next_url)
        chain.append(next_url)
        if reason:
            reasons.append(reason)
        current = next_url

    return current, chain, reasons
