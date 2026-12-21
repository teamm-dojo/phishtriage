"""Header unfolding, decoding, and metadata extraction for raw emails."""

from __future__ import annotations

import codecs
import email.header
import email.utils
import re
from datetime import datetime, timezone
from email.message import Message

from app.parser.models import EmailAddress, EmailHeaders

_HEADER_SPLIT_RE = re.compile(rb"\r?\n\r?\n", re.MULTILINE)
_FOLD_RE = re.compile(r"\r?\n[ \t]+")


def _safe_lookup_encoding(charset: str | None) -> str:
    """Resolve an encoding name safely, defaulting to utf-8 if unknown."""
    if not charset:
        return "utf-8"
    try:
        codecs.lookup(charset)
        return charset
    except LookupError:
        return "utf-8"


def decode_mime_header(value: str | None) -> str | None:
    """Decode RFC 2047 encoded-words and collapse surrounding whitespace."""
    if value is None:
        return None
    unfolded = _FOLD_RE.sub(" ", value).strip()
    if not unfolded:
        return ""

    parts: list[str] = []
    try:
        decoded_chunks = email.header.decode_header(unfolded)
    except Exception:
        return unfolded

    for chunk, charset in decoded_chunks:
        if isinstance(chunk, bytes):
            encoding = _safe_lookup_encoding(charset)
            try:
                parts.append(chunk.decode(encoding, errors="replace"))
            except Exception:
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(chunk)
    return "".join(parts).strip()


def unfold_raw_headers(raw_bytes: bytes) -> dict[str, list[str]]:
    """Extract and unfold the RFC 5322 header section from raw email bytes.

    Multi-line folded headers (CRLF/LF followed by linear whitespace) are
    collapsed to a single space while preserving header ordering and
    duplicate header occurrences (such as ``Received``).
    """
    match = _HEADER_SPLIT_RE.search(raw_bytes)
    header_bytes = raw_bytes[: match.start()] if match else raw_bytes
    header_text = header_bytes.decode("utf-8", errors="replace")

    unfolded_text = _FOLD_RE.sub(" ", header_text)
    headers: dict[str, list[str]] = {}
    canonical_names: dict[str, str] = {}

    for line in unfolded_text.splitlines():
        if not line or ":" not in line:
            continue
        name, raw_val = line.split(":", 1)
        name = name.strip()
        if not name:
            continue
        lower_name = name.lower()
        key = canonical_names.setdefault(lower_name, name)
        decoded_val = decode_mime_header(raw_val)
        headers.setdefault(key, []).append(decoded_val if decoded_val is not None else "")

    return headers


def parse_timestamp_utc(raw_date: str | None) -> str | None:
    """Parse an RFC 2822/5322 date string into an ISO-8601 UTC timestamp."""
    if not raw_date:
        return None
    cleaned = raw_date.strip()
    if not cleaned:
        return None
    try:
        dt: datetime = email.utils.parsedate_to_datetime(cleaned)
    except (TypeError, ValueError, IndexError):
        return None

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat()


def _parse_address_list(raw_values: list[str]) -> list[EmailAddress]:
    """Parse one or more header values containing RFC 5322 addresses."""
    if not raw_values:
        return []
    addresses: list[EmailAddress] = []
    for display_name, addr in email.utils.getaddresses(raw_values):
        cleaned_addr = addr.strip()
        if not cleaned_addr and not display_name.strip():
            continue
        decoded_name = decode_mime_header(display_name) or None
        domain: str | None = None
        if "@" in cleaned_addr:
            domain = cleaned_addr.rsplit("@", 1)[1].strip(" >").lower() or None
        addresses.append(
            EmailAddress(
                display_name=decoded_name if decoded_name else None,
                address=cleaned_addr.strip("<> "),
                domain=domain,
            )
        )
    return addresses


def _get_header_values(msg: Message, name: str) -> list[str]:
    """Read all values for a header from an email.message.Message safely."""
    raw_vals = msg.get_all(name, [])
    result: list[str] = []
    for val in raw_vals:
        decoded = decode_mime_header(str(val))
        if decoded is not None:
            result.append(decoded)
    return result


def _first_header(msg: Message, name: str) -> str | None:
    """Return the first decoded value of a header, or None."""
    vals = _get_header_values(msg, name)
    return vals[0] if vals else None


def _detect_sender_anomalies(
    from_addrs: list[EmailAddress],
    return_path: EmailAddress | None,
    reply_to: list[EmailAddress],
) -> tuple[bool, list[str]]:
    """Identify domain mismatches across From, Return-Path, and Reply-To."""
    reasons: list[str] = []
    if len(from_addrs) > 1:
        reasons.append("multiple_from_addresses")

    from_domain = from_addrs[0].domain if from_addrs else None
    if from_domain and return_path and return_path.domain:
        if return_path.domain != from_domain:
            reasons.append(
                f"return_path_domain_mismatch:{return_path.domain}!={from_domain}"
            )

    if from_domain and reply_to:
        for rt in reply_to:
            if rt.domain and rt.domain != from_domain:
                reasons.append(f"reply_to_domain_mismatch:{rt.domain}!={from_domain}")

    return bool(reasons), reasons


def extract_headers(raw_bytes: bytes, msg: Message) -> EmailHeaders:
    """Unfold raw headers and extract sender, timestamp, and message metadata."""
    unfolded = unfold_raw_headers(raw_bytes)

    from_addrs = _parse_address_list(_get_header_values(msg, "From"))
    sender_addrs = _parse_address_list(_get_header_values(msg, "Sender"))
    reply_to_addrs = _parse_address_list(_get_header_values(msg, "Reply-To"))
    return_path_addrs = _parse_address_list(_get_header_values(msg, "Return-Path"))

    primary_from = from_addrs[0] if from_addrs else None
    envelope_sender = sender_addrs[0] if sender_addrs else None
    return_path = return_path_addrs[0] if return_path_addrs else None

    date_raw = _first_header(msg, "Date")
    date_utc = parse_timestamp_utc(date_raw)

    raw_refs = _first_header(msg, "References")
    references = raw_refs.split() if raw_refs else []

    mismatch, mismatch_reasons = _detect_sender_anomalies(
        from_addrs, return_path, reply_to_addrs
    )

    return EmailHeaders(
        subject=_first_header(msg, "Subject"),
        sender=primary_from,
        envelope_sender=envelope_sender,
        reply_to=reply_to_addrs,
        return_path=return_path,
        to=_parse_address_list(_get_header_values(msg, "To")),
        cc=_parse_address_list(_get_header_values(msg, "Cc")),
        bcc=_parse_address_list(_get_header_values(msg, "Bcc")),
        date_raw=date_raw,
        date_utc=date_utc,
        message_id=_first_header(msg, "Message-ID"),
        in_reply_to=_first_header(msg, "In-Reply-To"),
        references=references,
        mime_version=_first_header(msg, "MIME-Version"),
        x_mailer=_first_header(msg, "X-Mailer"),
        user_agent=_first_header(msg, "User-Agent"),
        authentication_results=_get_header_values(msg, "Authentication-Results"),
        sender_mismatch=mismatch,
        mismatch_reasons=mismatch_reasons,
        unfolded_headers=unfolded,
    )
