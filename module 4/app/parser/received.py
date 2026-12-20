"""Received-hop parsing and delivery-path analysis."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime

from app.parser.headers import parse_timestamp_utc
from app.parser.models import DeliveryPath, ReceivedHop

# Clause boundaries commonly found in RFC 5321/5322 Received headers.
_CLAUSE_BOUNDARY = r"(?=\s+(?:from|by|via|with|id|for)\b|;|$)"
_FROM_CLAUSE_RE = re.compile(rf"\bfrom\s+(.+?){_CLAUSE_BOUNDARY}", re.IGNORECASE)
_BY_CLAUSE_RE = re.compile(rf"\bby\s+(.+?){_CLAUSE_BOUNDARY}", re.IGNORECASE)
_WITH_CLAUSE_RE = re.compile(rf"\bwith\s+(.+?){_CLAUSE_BOUNDARY}", re.IGNORECASE)
_ID_CLAUSE_RE = re.compile(rf"\bid\s+(.+?){_CLAUSE_BOUNDARY}", re.IGNORECASE)
_FOR_CLAUSE_RE = re.compile(rf"\bfor\s+(.+?)(?=;|$)", re.IGNORECASE)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_TAGGED_RE = re.compile(r"IPv6:([0-9a-fA-F:]+)", re.IGNORECASE)
_BRACKET_RE = re.compile(r"\[([^\]]+)\]")
_PAREN_RE = re.compile(r"\(([^()]*)\)")


def _validate_ip(candidate: str | None) -> str | None:
    """Return normalized IP string if candidate is a valid IPv4/IPv6 address."""
    if not candidate:
        return None
    cleaned = candidate.strip()
    if cleaned.lower().startswith("ipv6:"):
        cleaned = cleaned[5:].strip()
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _extract_ip(text: str) -> str | None:
    """Extract the first valid IPv4 or IPv6 address from a Received clause."""
    for bracketed in _BRACKET_RE.findall(text):
        valid = _validate_ip(bracketed)
        if valid:
            return valid

    for ipv6_match in _IPV6_TAGGED_RE.findall(text):
        valid = _validate_ip(ipv6_match)
        if valid:
            return valid

    for ipv4_match in _IPV4_RE.findall(text):
        valid = _validate_ip(ipv4_match)
        if valid:
            return valid

    return None


def _is_private_ip(ip_str: str | None) -> bool | None:
    """Determine if an IP address is private, loopback, link-local, or reserved."""
    if not ip_str:
        return None
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    )


def _extract_host_and_helo(clause: str) -> tuple[str | None, str | None, str | None]:
    """Parse ``<presented-domain> (<helo> [<ip>])`` from a ``from`` clause."""
    ip_addr = _extract_ip(clause)
    before_paren = clause.split("(", 1)[0].strip()
    host = before_paren.strip("[] ") if before_paren else None
    if host and _validate_ip(host):
        # Bracket-only source like `from [198.51.100.2]`
        host = None

    helo: str | None = None
    paren_match = _PAREN_RE.search(clause)
    if paren_match:
        inner = paren_match.group(1)
        inner_clean = _BRACKET_RE.sub("", inner).strip()
        tokens = [tok.strip() for tok in inner_clean.split() if tok.strip()]
        for token in tokens:
            if not _validate_ip(token):
                helo = token
                break

    return host or None, helo, ip_addr


def _extract_by_host_and_ip(clause: str) -> tuple[str | None, str | None]:
    """Parse receiving MTA hostname and optional IP from a ``by`` clause."""
    ip_addr = _extract_ip(clause)
    before_paren = clause.split("(", 1)[0].strip()
    tokens = before_paren.split()
    host = tokens[0].strip("[] ") if tokens else None
    if host and _validate_ip(host):
        host = None
    return host or None, ip_addr


def _split_received_timestamp(raw_header: str) -> tuple[str, str | None]:
    """Split a Received header into relay body and trailing timestamp string."""
    if ";" not in raw_header:
        return raw_header, None
    body_part, ts_part = raw_header.rsplit(";", 1)
    # Strip trailing parenthetical timezone comments only when parsing; preserve ts_raw.
    ts_raw = ts_part.strip()
    return body_part.strip(), ts_raw or None


def parse_received_header(raw_header: str, hop_index: int) -> ReceivedHop:
    """Parse a single unfolded Received header into structured hop metadata."""
    body_part, ts_raw = _split_received_timestamp(raw_header)
    ts_utc = parse_timestamp_utc(ts_raw)

    from_host: str | None = None
    from_ip: str | None = None
    helo: str | None = None
    from_match = _FROM_CLAUSE_RE.search(body_part)
    if from_match:
        from_host, helo, from_ip = _extract_host_and_helo(from_match.group(1))

    by_host: str | None = None
    by_ip: str | None = None
    by_match = _BY_CLAUSE_RE.search(body_part)
    if by_match:
        by_host, by_ip = _extract_by_host_and_ip(by_match.group(1))

    with_match = _WITH_CLAUSE_RE.search(body_part)
    protocol = with_match.group(1).strip() if with_match else None

    id_match = _ID_CLAUSE_RE.search(body_part)
    id_value = id_match.group(1).strip() if id_match else None

    for_match = _FOR_CLAUSE_RE.search(body_part)
    for_address = for_match.group(1).strip("<> ") if for_match else None

    return ReceivedHop(
        hop_index=hop_index,
        raw=raw_header,
        from_host=from_host,
        from_ip=from_ip,
        helo=helo,
        by_host=by_host,
        by_ip=by_ip,
        protocol=protocol,
        id_value=id_value,
        for_address=for_address,
        timestamp_raw=ts_raw,
        timestamp_utc=ts_utc,
        delay_seconds=None,
        is_private_source=_is_private_ip(from_ip),
    )


def analyze_received_hops(received_headers: list[str]) -> DeliveryPath:
    """Reconstruct chronological delivery path and inspect relay anomalies.

    Raw ``Received`` headers are prepended by each receiving MTA (top-to-bottom
    is newest-to-oldest). This function reverses them so ``hop_index=1``
    represents the earliest observed relay hop.
    """
    if not received_headers:
        return DeliveryPath(
            hops=[],
            hop_count=0,
            origin_ip=None,
            origin_host=None,
            total_transit_seconds=None,
            anomalies=["no_received_headers"],
        )

    chronological_raw = list(reversed(received_headers))
    hops = [
        parse_received_header(raw_hdr, idx)
        for idx, raw_hdr in enumerate(chronological_raw, start=1)
    ]

    anomalies: list[str] = []
    parsed_times: list[datetime | None] = [
        datetime.fromisoformat(h.timestamp_utc) if h.timestamp_utc else None
        for h in hops
    ]

    for idx, hop in enumerate(hops):
        if hop.timestamp_raw and not hop.timestamp_utc:
            anomalies.append(f"hop_{hop.hop_index}_unparseable_timestamp")
        elif not hop.timestamp_raw:
            anomalies.append(f"hop_{hop.hop_index}_missing_timestamp")

        if idx > 0 and parsed_times[idx] is not None and parsed_times[idx - 1] is not None:
            delta = (parsed_times[idx] - parsed_times[idx - 1]).total_seconds()  # type: ignore[operator]
            hop.delay_seconds = round(delta, 3)
            if delta < -1.0:
                anomalies.append(f"hop_{hop.hop_index}_negative_delay:{hop.delay_seconds}s")
            elif delta > 3600.0:
                anomalies.append(f"hop_{hop.hop_index}_high_delay:{hop.delay_seconds}s")

    valid_times = [dt for dt in parsed_times if dt is not None]
    total_transit: float | None = None
    if len(valid_times) >= 2:
        total_transit = round((valid_times[-1] - valid_times[0]).total_seconds(), 3)

    origin_ip: str | None = None
    origin_host: str | None = None
    for hop in hops:
        if hop.from_ip and hop.is_private_source is False:
            origin_ip = hop.from_ip
            origin_host = hop.from_host
            break

    if origin_ip is None:
        for hop in hops:
            if hop.from_ip:
                origin_ip = hop.from_ip
                origin_host = hop.from_host
                anomalies.append("only_private_or_internal_origin_ip")
                break
        if origin_host is None and hops:
            origin_host = hops[0].from_host or hops[0].by_host

    return DeliveryPath(
        hops=hops,
        hop_count=len(hops),
        origin_ip=origin_ip,
        origin_host=origin_host,
        total_transit_seconds=total_transit,
        anomalies=anomalies,
    )
