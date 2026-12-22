"""Strict validation, redaction, and security helpers for Module 10 (IOC Engine)."""

from __future__ import annotations

import ipaddress
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.ioc.exceptions import FeedSecurityError, IOCValidationError
from app.ioc.models import (
    CLASSIFICATION_SET,
    DEFAULT_MAX_INDICATOR_LENGTH,
    DEFAULT_MAX_TAGS_PER_INDICATOR,
    DEFAULT_MAX_TAG_LENGTH,
    IOC_TYPE_SET,
)

# Conservative domain label regex (RFC 1035/1123 with punycode prefix support)
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$")
_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_TAG_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,64}$")

ALLOWED_URL_SCHEMES: frozenset[str] = frozenset({"http", "https"})
DANGEROUS_URL_SCHEMES: frozenset[str] = frozenset(
    {"javascript", "vbscript", "data", "file", "gopher", "dict", "ldap", "ftp", "ftps"}
)

ALLOWED_FEED_EXTENSIONS: frozenset[str] = frozenset({".json", ".csv"})

SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth",
        "authorization",
        "password",
        "passwd",
        "pwd",
        "secret",
        "api_key",
        "apikey",
        "key",
        "session",
        "sessionid",
        "sid",
        "cookie",
        "jwt",
        "bearer",
        "otp",
        "signature",
        "sig",
    }
)

# Documentation address blocks (RFC 5737 & RFC 3849)
_DOC_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def has_control_chars(value: str) -> bool:
    """Return True if value contains ASCII control characters."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def validate_ioc_type(indicator_type: Any) -> str:
    """Validate and canonicalize an indicator type identifier."""
    if not isinstance(indicator_type, str):
        raise IOCValidationError("Indicator type must be a string.")
    lowered = indicator_type.strip().lower()
    # Map legacy Module 03 uppercase aliases safely
    alias_map = {
        "ip": "ipv4",
        "ip_v4": "ipv4",
        "ip_v6": "ipv6",
    }
    if lowered in alias_map:
        lowered = alias_map[lowered]
    if lowered not in IOC_TYPE_SET:
        raise IOCValidationError(
            f"Unsupported indicator type '{indicator_type}'. "
            f"Allowed: {', '.join(sorted(IOC_TYPE_SET))}."
        )
    return lowered


def validate_classification(value: Any, *, default: str = "observed") -> str:
    """Validate a feed or indicator classification label."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    if not isinstance(value, str):
        raise IOCValidationError("Classification must be a string.")
    normalized = value.strip().lower().replace(" ", "_").replace("-", "_")
    if normalized not in CLASSIFICATION_SET:
        raise IOCValidationError(
            f"Unsupported classification '{value}'. "
            f"Allowed: {', '.join(sorted(CLASSIFICATION_SET))}."
        )
    return normalized


def validate_confidence(value: Any) -> int | None:
    """Validate optional confidence score in range 0..100."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, bool):
        raise IOCValidationError("Confidence must be an integer between 0 and 100.")
    try:
        parsed = int(str(value).strip()) if isinstance(value, str) else int(value)
    except (TypeError, ValueError) as exc:
        raise IOCValidationError("Confidence must be an integer between 0 and 100.") from exc
    if isinstance(value, float) and value != parsed:
        raise IOCValidationError("Confidence must be an integer between 0 and 100.")
    if parsed < 0 or parsed > 100:
        raise IOCValidationError("Confidence must be between 0 and 100.")
    return parsed


def validate_tags(raw_tags: Any) -> list[str]:
    """Validate and deduplicate bounded indicator tags."""
    if raw_tags is None:
        return []
    if isinstance(raw_tags, str):
        candidates = [part.strip() for part in re.split(r"[,;|]", raw_tags) if part.strip()]
    elif isinstance(raw_tags, (list, tuple, set)):
        candidates = []
        for item in raw_tags:
            if not isinstance(item, str):
                raise IOCValidationError("Each tag must be a string.")
            stripped = item.strip()
            if stripped:
                candidates.append(stripped)
    else:
        raise IOCValidationError("Tags must be a list of strings or delimited string.")

    result: list[str] = []
    seen: set[str] = set()
    for tag in candidates:
        if len(tag) > DEFAULT_MAX_TAG_LENGTH or not _TAG_RE.match(tag):
            raise IOCValidationError(f"Invalid tag value '{tag[:32]}'.")
        lowered = tag.lower()
        if lowered not in seen:
            seen.add(lowered)
            result.append(lowered)
        if len(result) > DEFAULT_MAX_TAGS_PER_INDICATOR:
            raise IOCValidationError(
                f"Tag count exceeds maximum of {DEFAULT_MAX_TAGS_PER_INDICATOR}."
            )
    return result


def validate_iso_timestamp(value: Any, *, field_name: str = "expires_at") -> str | None:
    """Validate an optional ISO-8601 timestamp and normalize to UTC ISO format."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise IOCValidationError(f"{field_name} must be an ISO-8601 string.")
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) > 64 or has_control_chars(cleaned):
        raise IOCValidationError(f"Invalid {field_name} timestamp.")
    try:
        parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IOCValidationError(f"{field_name} must be a valid ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = parsed.astimezone(timezone.utc)
    return parsed.isoformat()


def validate_raw_indicator_value(value: Any) -> str:
    """Perform baseline safety checks on a raw indicator string."""
    if not isinstance(value, str):
        raise IOCValidationError("Indicator value must be a string.")
    if "\x00" in value or has_control_chars(value):
        raise IOCValidationError("Indicator value contains invalid control characters.")
    cleaned = value.strip()
    if not cleaned:
        raise IOCValidationError("Indicator value cannot be empty.")
    if len(cleaned) > DEFAULT_MAX_INDICATOR_LENGTH:
        raise IOCValidationError(
            f"Indicator value exceeds maximum length of {DEFAULT_MAX_INDICATOR_LENGTH}."
        )
    return cleaned


def classify_ip_address(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[str, bool]:
    """Classify an IP address and indicate whether it is internal/special-use."""
    for net in _DOC_NETWORKS:
        if addr in net:
            return "documentation", True
    if addr.is_unspecified:
        return "unspecified", True
    if addr.is_loopback:
        return "loopback", True
    if addr.is_link_local:
        return "link_local", True
    if addr.is_multicast:
        return "multicast", True
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK:
        return "private", True
    if addr.is_private:
        return "private", True
    if addr.is_reserved:
        return "reserved", True
    if addr.is_global:
        return "public", False
    return "reserved", True


def validate_domain_name(raw_domain: str) -> tuple[str, str | None]:
    """Validate and convert domain name to ASCII punycode canonical form.

    Returns (ascii_canonical, unicode_form_or_none).
    """
    cleaned = raw_domain.strip().rstrip(".")
    if not cleaned:
        raise IOCValidationError("Domain cannot be empty.")
    if any(ch.isspace() for ch in cleaned) or "/" in cleaned or ":" in cleaned or "@" in cleaned:
        raise IOCValidationError("Malformed domain name.")
    if cleaned.startswith(".") or ".." in cleaned:
        raise IOCValidationError("Malformed domain name.")

    # Reject pure IP literals passed as domains
    try:
        ipaddress.ip_address(cleaned)
        raise IOCValidationError("IP address cannot be classified as a domain.")
    except ValueError:
        pass

    unicode_candidate: str | None = None
    has_non_ascii = any(ord(ch) > 127 for ch in cleaned)
    try:
        ascii_form = cleaned.lower().encode("idna").decode("ascii").rstrip(".")
    except (UnicodeError, UnicodeDecodeError) as exc:
        raise IOCValidationError("Invalid internationalized domain name.") from exc

    if len(ascii_form) > 253 or "." not in ascii_form:
        raise IOCValidationError("Domain must contain a valid TLD and be <= 253 characters.")

    labels = ascii_form.split(".")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise IOCValidationError(f"Invalid domain label '{label[:32]}'.")
    # Reject all-numeric TLD (e.g. malformed IPv4 like 999.999.999.999)
    if labels[-1].isdigit():
        raise IOCValidationError("Domain TLD cannot be purely numeric.")

    if has_non_ascii:
        unicode_candidate = cleaned.lower()
    elif any(lbl.startswith("xn--") for lbl in labels):
        try:
            decoded = ascii_form.encode("ascii").decode("idna")
            if decoded != ascii_form:
                unicode_candidate = decoded
        except (UnicodeError, UnicodeDecodeError):
            unicode_candidate = None

    return ascii_form, unicode_candidate


def validate_email_syntax(raw_email: str) -> tuple[str, str]:
    """Validate email syntax preserving local-part case and normalizing domain.

    Returns (local_part, ascii_domain).
    """
    cleaned = raw_email.strip()
    if cleaned.startswith("<") and cleaned.endswith(">"):
        cleaned = cleaned[1:-1].strip()
    if cleaned.count("@") != 1 or any(ch.isspace() for ch in cleaned):
        raise IOCValidationError("Malformed email address.")
    local_part, domain_part = cleaned.split("@", 1)
    if not local_part or not _EMAIL_LOCAL_RE.match(local_part):
        raise IOCValidationError("Invalid email local-part.")
    if local_part.startswith(".") or local_part.endswith(".") or ".." in local_part:
        raise IOCValidationError("Invalid email local-part dot placement.")
    ascii_domain, _ = validate_domain_name(domain_part)
    return local_part, ascii_domain


def validate_hash(raw_hash: str, algorithm: str) -> str:
    """Validate exact hex length for md5, sha1, or sha256 and return lowercase digest."""
    cleaned = raw_hash.strip()
    if algorithm == "md5" and _MD5_RE.match(cleaned):
        return cleaned.lower()
    if algorithm == "sha1" and _SHA1_RE.match(cleaned):
        return cleaned.lower()
    if algorithm == "sha256" and _SHA256_RE.match(cleaned):
        return cleaned.lower()
    raise IOCValidationError(f"Invalid {algorithm.upper()} digest.")


def redact_url_sensitive_parts(url: str) -> tuple[str, bool]:
    """Strip userinfo credentials and redact sensitive query parameter values for safe display.

    Returns (redacted_url, was_redacted).
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return url, False

    was_redacted = False
    netloc = parts.netloc
    if parts.username is not None or parts.password is not None:
        was_redacted = True
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = None
        try:
            port = parts.port
        except ValueError:
            port = None
        netloc = f"[REDACTED]@{host}" + (f":{port}" if port is not None else "")

    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        new_pairs: list[tuple[str, str]] = []
        changed_query = False
        for k, v in pairs:
            if k.lower() in SENSITIVE_QUERY_KEYS and v:
                new_pairs.append((k, "[REDACTED]"))
                changed_query = True
            else:
                new_pairs.append((k, v))
        if changed_query:
            was_redacted = True
            query = urlencode(new_pairs, doseq=True)

    if not was_redacted:
        return url, False
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment)), True


def validate_feed_path(
    raw_path: str | Path,
    *,
    allowed_dir: Path,
    max_bytes: int,
) -> Path:
    """Safely validate a local threat feed path against traversal, symlinks, and remote URLs."""
    text = str(raw_path).strip() if raw_path is not None else ""
    if not text:
        raise FeedSecurityError("Feed path cannot be empty.")
    if "\x00" in text:
        raise FeedSecurityError("Feed path contains invalid null byte.")
    lowered = text.lower()
    if lowered.startswith(("http://", "https://", "ftp://", "file://", "data:")):
        raise FeedSecurityError("Remote URL feed imports are prohibited (offline mode only).")

    base = allowed_dir.resolve(strict=False)
    candidate = Path(text)
    if not candidate.is_absolute():
        candidate = base / candidate

    # Explicitly reject symlinks before resolving
    check_path = candidate
    for part_parent in (check_path, *check_path.parents):
        if part_parent == base:
            break
        if part_parent.is_symlink():
            raise FeedSecurityError("Symlink feed paths are rejected for security.")

    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise FeedSecurityError(
            "Feed path escapes the authorized feeds directory."
        ) from exc

    if resolved.suffix.lower() not in ALLOWED_FEED_EXTENSIONS:
        raise FeedSecurityError("Only .json and .csv feed files are supported.")

    if not resolved.exists() or not resolved.is_file():
        raise FeedSecurityError("Feed file does not exist or is not a regular file.")

    try:
        st = os.lstat(resolved)
    except OSError as exc:
        raise FeedSecurityError("Unable to inspect feed file metadata.") from exc
    if os.path.islink(resolved):
        raise FeedSecurityError("Symlink feed files are rejected.")
    if st.st_size > max_bytes:
        raise FeedSecurityError(
            f"Feed file exceeds maximum allowed size of {max_bytes} bytes."
        )
    return resolved


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection characters in CSV exports."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        return "'" + text
    return text


def check_json_depth(obj: Any, max_depth: int, _current: int = 0) -> None:
    """Guard against excessively nested JSON payloads during feed parsing."""
    if _current > max_depth:
        raise FeedSecurityError(
            f"Feed JSON nesting depth exceeds maximum limit of {max_depth}."
        )
    if isinstance(obj, dict):
        for v in obj.values():
            check_json_depth(v, max_depth, _current + 1)
    elif isinstance(obj, list):
        for item in obj:
            check_json_depth(item, max_depth, _current + 1)
