"""Parsers for RFC 8601 Authentication-Results, RFC 7208 Received-SPF, and RFC 6376 DKIM-Signature."""

from __future__ import annotations

import re
from typing import Iterable

from app.auth.models import AuthMethodEntry, DkimSignatureInfo, ReceivedSpfEntry

_KNOWN_RESULTS = {
    "pass",
    "fail",
    "softfail",
    "neutral",
    "none",
    "temperror",
    "permerror",
    "policy",
}

_REQUIRED_DKIM_TAGS = ("v", "a", "d", "s", "h", "bh", "b")
_VALID_DKIM_ALGOS = {"rsa-sha256", "ed25519-sha256", "rsa-sha1"}
_TOKEN_RE = re.compile(r'([^\s=]+)\s*=\s*("[^"]*"|[^\s]+)')
_RECEIVED_SPF_KV_RE = re.compile(r'([a-zA-Z][a-zA-Z0-9_-]*)\s*=\s*("[^"]*"|[^;\s]+)')


def extract_domain(value: str | None) -> str | None:
    """Normalize a domain or email address to a lowercase domain name."""
    if not value:
        return None
    cleaned = value.strip().strip('"').strip("<>").strip()
    if not cleaned:
        return None
    if "@" in cleaned:
        cleaned = cleaned.rsplit("@", 1)[1]
    cleaned = cleaned.rstrip(".").lower()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return None
    return cleaned


def normalize_auth_result(raw_result: str | None) -> str:
    """Normalize reported SPF/DKIM/DMARC result tokens."""
    if not raw_result:
        return "missing"
    lowered = raw_result.strip().lower()
    if lowered in _KNOWN_RESULTS:
        return lowered
    if lowered in {"hardfail", "reject"}:
        return "fail"
    if lowered in {"bestguesspass", "good"}:
        return "pass"
    return "unknown"


def _split_top_level_semicolons(text: str) -> list[str]:
    """Split a header string on semicolons outside quotes and RFC 5322 comments."""
    parts: list[str] = []
    current: list[str] = []
    in_quotes = False
    escaped = False
    comment_depth = 0

    for ch in text:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\" and (in_quotes or comment_depth > 0):
            current.append(ch)
            escaped = True
            continue
        if ch == '"' and comment_depth == 0:
            in_quotes = not in_quotes
            current.append(ch)
            continue
        if not in_quotes:
            if ch == "(":
                comment_depth += 1
            elif ch == ")" and comment_depth > 0:
                comment_depth -= 1
            elif ch == ";" and comment_depth == 0:
                part = "".join(current).strip()
                if part:
                    parts.append(part)
                current = []
                continue
        current.append(ch)

    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _strip_comments_preserve_quotes(text: str) -> str:
    """Remove parenthesized RFC 5322 comments while keeping quoted strings intact."""
    out: list[str] = []
    in_quotes = False
    escaped = False
    comment_depth = 0

    for ch in text:
        if escaped:
            if comment_depth == 0:
                out.append(ch)
            escaped = False
            continue
        if ch == "\\" and (in_quotes or comment_depth > 0):
            if comment_depth == 0:
                out.append(ch)
            escaped = True
            continue
        if ch == '"' and comment_depth == 0:
            in_quotes = not in_quotes
            out.append(ch)
            continue
        if not in_quotes:
            if ch == "(":
                comment_depth += 1
                out.append(" ")
                continue
            if ch == ")" and comment_depth > 0:
                comment_depth -= 1
                out.append(" ")
                continue
        if comment_depth == 0:
            out.append(ch)

    return " ".join("".join(out).split())


def parse_authentication_results_header(
    raw_header: str, *, header_index: int = 0
) -> tuple[str | None, list[AuthMethodEntry]]:
    """Parse a single RFC 8601 Authentication-Results header value."""
    if not raw_header or not raw_header.strip():
        return None, []

    clauses = _split_top_level_semicolons(raw_header.strip())
    if not clauses:
        return None, []

    authserv_clause = _strip_comments_preserve_quotes(clauses[0])
    authserv_tokens = authserv_clause.split()
    authserv_id = authserv_tokens[0].lower() if authserv_tokens and "=" not in authserv_tokens[0] else None

    method_clauses = clauses[1:] if authserv_id is not None else clauses
    entries: list[AuthMethodEntry] = []

    for clause in method_clauses:
        cleaned = _strip_comments_preserve_quotes(clause)
        if not cleaned or cleaned.lower() == "none":
            continue

        pairs = _TOKEN_RE.findall(cleaned)
        if not pairs:
            continue

        first_key, first_val = pairs[0]
        if "." in first_key:
            continue
        method = first_key.strip().lower()
        result = normalize_auth_result(first_val.strip('"'))

        properties: dict[str, str] = {}
        reason: str | None = None
        for key, val in pairs[1:]:
            k_lower = key.strip().lower()
            v_clean = val.strip().strip('"')
            if k_lower == "reason":
                reason = v_clean
            else:
                properties[k_lower] = v_clean

        entries.append(
            AuthMethodEntry(
                method=method,
                result=result,
                authserv_id=authserv_id,
                reason=reason,
                properties=properties,
                raw_clause=clause.strip(),
                header_index=header_index,
            )
        )

    return authserv_id, entries


def parse_all_authentication_results(
    headers: Iterable[str],
) -> tuple[list[str], list[AuthMethodEntry]]:
    """Parse all Authentication-Results headers in order."""
    authserv_ids: list[str] = []
    entries: list[AuthMethodEntry] = []
    for idx, raw_val in enumerate(headers):
        authserv_id, parsed = parse_authentication_results_header(
            raw_val, header_index=idx
        )
        if authserv_id and authserv_id not in authserv_ids:
            authserv_ids.append(authserv_id)
        entries.extend(parsed)
    return authserv_ids, entries


def parse_received_spf_header(raw_header: str) -> ReceivedSpfEntry | None:
    """Parse an RFC 7208 Received-SPF header into structured fields."""
    if not raw_header or not raw_header.strip():
        return None

    text = raw_header.strip()
    comment: str | None = None
    first_paren = text.find("(")
    if first_paren != -1:
        depth = 0
        end_paren = -1
        for i in range(first_paren, len(text)):
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
                if depth == 0:
                    end_paren = i
                    break
        if end_paren != -1:
            comment = text[first_paren + 1 : end_paren].strip() or None

    stripped = _strip_comments_preserve_quotes(text)
    if not stripped:
        return None

    tokens = stripped.split(None, 1)
    result = normalize_auth_result(tokens[0])
    remainder = tokens[1] if len(tokens) > 1 else ""

    kv: dict[str, str] = {}
    for key, val in _RECEIVED_SPF_KV_RE.findall(remainder):
        kv[key.lower()] = val.strip().strip('"')

    envelope_from = kv.get("envelope-from")
    return ReceivedSpfEntry(
        result=result,
        comment=comment,
        client_ip=kv.get("client-ip"),
        envelope_from=envelope_from,
        envelope_domain=extract_domain(envelope_from),
        helo=extract_domain(kv.get("helo")) or kv.get("helo"),
        receiver=kv.get("receiver"),
        mechanism=kv.get("mechanism"),
        identity=kv.get("identity"),
        raw=text,
    )


def parse_dkim_signature_header(raw_header: str) -> DkimSignatureInfo:
    """Structurally parse and inspect an RFC 6376 DKIM-Signature header.

    Structural inspection verifies header tag completeness only; it does NOT
    perform cryptographic verification of the message body or headers.
    """
    tags: dict[str, str] = {}
    for part in raw_header.split(";"):
        item = part.strip()
        if not item or "=" not in item:
            continue
        tag, val = item.split("=", 1)
        tag_name = tag.strip().lower()
        if tag_name and tag_name not in tags:
            tags[tag_name] = val.strip()

    issues: list[str] = []
    for req in _REQUIRED_DKIM_TAGS:
        if req not in tags or not tags[req].strip():
            issues.append(f"missing_required_tag:{req}")

    version = tags.get("v")
    if version is not None and version != "1":
        issues.append(f"unsupported_version:{version}")

    algorithm = tags.get("a", "").lower() or None
    if algorithm:
        if algorithm not in _VALID_DKIM_ALGOS:
            issues.append(f"unrecognized_algorithm:{algorithm}")
        elif algorithm == "rsa-sha1":
            issues.append("weak_algorithm:rsa-sha1")

    signing_domain = extract_domain(tags.get("d"))
    selector = tags.get("s") or None
    canonicalization = tags.get("c") or None

    raw_h = tags.get("h", "")
    signed_headers = [
        h.strip().lower() for h in raw_h.split(":") if h.strip()
    ]
    if signed_headers and "from" not in signed_headers:
        issues.append("from_header_not_signed")

    body_hash = re.sub(r"\s+", "", tags.get("bh", "")) or None
    sig_val = re.sub(r"\s+", "", tags.get("b", ""))
    signature_present = bool(sig_val)
    if "b" in tags and not signature_present:
        issues.append("empty_signature_tag")

    identity = tags.get("i") or None
    if identity and signing_domain:
        i_domain = extract_domain(identity)
        if i_domain and i_domain != signing_domain and not i_domain.endswith(f".{signing_domain}"):
            issues.append("identity_domain_mismatch")

    ts_val: int | None = None
    exp_val: int | None = None
    if "t" in tags:
        try:
            ts_val = int(tags["t"])
        except ValueError:
            issues.append("invalid_timestamp_tag")
    if "x" in tags:
        try:
            exp_val = int(tags["x"])
            if ts_val is not None and exp_val <= ts_val:
                issues.append("expired_before_signing_timestamp")
        except ValueError:
            issues.append("invalid_expiration_tag")

    return DkimSignatureInfo(
        version=version,
        algorithm=algorithm,
        signing_domain=signing_domain,
        selector=selector,
        canonicalization=canonicalization,
        signed_headers=signed_headers,
        body_hash=body_hash,
        signature_present=signature_present,
        identity=identity,
        timestamp=ts_val,
        expiration=exp_val,
        structural_valid=len(issues) == 0,
        structural_issues=issues,
        cryptographic_verified=False,
        raw=raw_header.strip(),
    )
