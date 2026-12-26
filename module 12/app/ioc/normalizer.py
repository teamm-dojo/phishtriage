"""Centralized IOC canonicalization and safe defanging engine (Module 10)."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from app.ioc.exceptions import IOCValidationError
from app.ioc.models import (
    COMMON_INFRASTRUCTURE_DOMAINS,
    NormalizedIndicator,
    stable_ioc_id,
)
from app.ioc.validator import (
    ALLOWED_URL_SCHEMES,
    DANGEROUS_URL_SCHEMES,
    classify_ip_address,
    redact_url_sensitive_parts,
    validate_domain_name,
    validate_email_syntax,
    validate_hash,
    validate_ioc_type,
    validate_raw_indicator_value,
)
from app.urls.defanger import defang_host, defang_url, refang_scheme

_DEFANGED_AT_RE = re.compile(r"\[\s*(?:@|at)\s*\]", re.IGNORECASE)


def defang_email(email_address: str) -> str:
    """Defang an email address for safe non-clickable display."""
    if "@" not in email_address:
        return defang_host(email_address)
    local, domain = email_address.split("@", 1)
    return f"{local}[@]{defang_host(domain)}"


def defang_indicator(indicator_type: str, canonical_value: str) -> str:
    """Return a safely defanged representation appropriate for indicator type."""
    ioc_type = indicator_type.lower()
    if ioc_type in {"ipv4", "ipv6", "domain"}:
        return defang_host(canonical_value)
    if ioc_type == "url":
        return defang_url(canonical_value)
    if ioc_type == "email":
        return defang_email(canonical_value)
    # Cryptographic hashes are non-actionable hex strings
    return canonical_value


def _refang_for_parse(raw_value: str) -> str:
    """Locally reverse common defanging tokens solely for offline parsing."""
    text = raw_value.strip()
    text = text.replace("[.]", ".").replace("(.)", ".")
    text = text.replace("[:]", ":")
    text = _DEFANGED_AT_RE.sub("@", text)
    text = refang_scheme(text)
    return text


def detect_ip_type(raw_value: str) -> str:
    """Return 'ipv4' or 'ipv6' for a valid IP literal, or raise IOCValidationError."""
    cleaned = _refang_for_parse(validate_raw_indicator_value(raw_value))
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise IOCValidationError(f"Invalid IP address '{raw_value[:64]}'.") from exc
    return "ipv4" if isinstance(addr, ipaddress.IPv4Address) else "ipv6"


class IOCNormalizer:
    """Deterministic, type-specific canonicalizer and defanger for PhishTriage IOCs."""

    def normalize(self, indicator_type: str, raw_value: str) -> NormalizedIndicator:
        """Validate, canonicalize, classify, and safely defang a single indicator."""
        raw_cleaned = validate_raw_indicator_value(raw_value)
        raw_type = indicator_type.strip().lower() if isinstance(indicator_type, str) else ""

        # Support Module 03 generic "IP" alias by detecting IPv4 vs IPv6 accurately
        if raw_type == "ip":
            ioc_type = detect_ip_type(raw_cleaned)
        else:
            ioc_type = validate_ioc_type(indicator_type)

        if ioc_type in {"ipv4", "ipv6"}:
            return self._normalize_ip(ioc_type, raw_cleaned)
        if ioc_type == "domain":
            return self._normalize_domain(raw_cleaned)
        if ioc_type == "url":
            return self._normalize_url(raw_cleaned)
        if ioc_type == "email":
            return self._normalize_email(raw_cleaned)
        if ioc_type in {"md5", "sha1", "sha256"}:
            return self._normalize_hash(ioc_type, raw_cleaned)

        raise IOCValidationError(f"Unsupported indicator type '{ioc_type}'.")

    def _normalize_ip(self, expected_type: str, raw_value: str) -> NormalizedIndicator:
        candidate = _refang_for_parse(raw_value)
        if candidate.startswith("[") and candidate.endswith("]"):
            candidate = candidate[1:-1]
        # Strip IPv6 zone IDs carefully only if invalid? Actually reject zone IDs to stay strict
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError as exc:
            raise IOCValidationError("Invalid IP address indicator.") from exc

        actual_type = "ipv4" if isinstance(addr, ipaddress.IPv4Address) else "ipv6"
        if actual_type != expected_type:
            raise IOCValidationError(
                f"Expected {expected_type} address but received {actual_type}."
            )

        canonical = str(addr)  # Canonical compressed form for IPv6
        ip_class, is_special = classify_ip_address(addr)
        display = defang_host(canonical)

        tags: list[str] = [f"ip_{ip_class}"]
        warnings: list[str] = []
        if is_special:
            tags.append("internal_or_special")
        if ip_class == "documentation":
            tags.append("synthetic_documentation_ip")
            warnings.append(
                "Documentation IP range (RFC 5737/RFC 3849); excluded from real threat correlation."
            )
        elif ip_class in {"private", "loopback", "link_local", "unspecified"}:
            warnings.append(
                f"Special-use IP classification ({ip_class}); excluded from default public threat correlation."
            )

        return NormalizedIndicator(
            ioc_id=stable_ioc_id(actual_type, canonical),
            indicator_type=actual_type,
            canonical_value=canonical,
            display_value=display,
            original_value=raw_value,
            ip_classification=ip_class,
            is_internal_or_special=is_special,
            tags=tags,
            warnings=warnings,
        )

    def _normalize_domain(self, raw_value: str) -> NormalizedIndicator:
        candidate = _refang_for_parse(raw_value)
        ascii_form, unicode_form = validate_domain_name(candidate)
        tags: list[str] = []
        warnings: list[str] = []

        is_common = ascii_form in COMMON_INFRASTRUCTURE_DOMAINS
        if is_common:
            tags.append("common_infrastructure")
            warnings.append(
                "Domain matches common public email/infrastructure provider; low correlation significance."
            )
        if unicode_form is not None:
            tags.append("internationalized_domain")
            if ascii_form.startswith("xn--") or ".xn--" in ascii_form:
                tags.append("punycode")
        if ascii_form.endswith((".example", ".invalid", ".test")):
            tags.append("reserved_synthetic_domain")

        return NormalizedIndicator(
            ioc_id=stable_ioc_id("domain", ascii_form),
            indicator_type="domain",
            canonical_value=ascii_form,
            display_value=defang_host(ascii_form),
            original_value=raw_value,
            is_common_infrastructure=is_common,
            unicode_form=unicode_form,
            ascii_form=ascii_form,
            tags=tags,
            warnings=warnings,
        )

    def _normalize_url(self, raw_value: str) -> NormalizedIndicator:
        candidate = _refang_for_parse(raw_value)
        if any(ch.isspace() for ch in candidate):
            raise IOCValidationError("URL cannot contain whitespace.")

        lower_prefix = candidate.lower()
        for dangerous in DANGEROUS_URL_SCHEMES:
            if lower_prefix.startswith(f"{dangerous}:"):
                raise IOCValidationError(
                    f"Unsupported or dangerous URL scheme '{dangerous}:' rejected."
                )

        try:
            parts = urlsplit(candidate)
        except ValueError as exc:
            raise IOCValidationError("Malformed URL indicator.") from exc

        scheme = parts.scheme.lower()
        if scheme not in ALLOWED_URL_SCHEMES:
            raise IOCValidationError(
                f"Unsupported URL scheme '{scheme or 'none'}'. Only http and https are allowed."
            )
        if not parts.netloc or not parts.hostname:
            raise IOCValidationError("URL must include a valid hostname or IP address.")

        raw_host = parts.hostname.strip().rstrip(".")
        tags: list[str] = []
        warnings: list[str] = []
        is_special = False
        is_common = False
        ip_class: str | None = None
        unicode_form: str | None = None
        ascii_host: str

        try:
            addr = ipaddress.ip_address(raw_host)
            ascii_host = str(addr)
            ip_class, is_special = classify_ip_address(addr)
            tags.append("ip_url_host")
            tags.append(f"ip_{ip_class}")
            if is_special:
                tags.append("internal_or_special")
            host_netloc = f"[{ascii_host}]" if isinstance(addr, ipaddress.IPv6Address) else ascii_host
        except ValueError:
            ascii_host, unicode_form = validate_domain_name(raw_host)
            host_netloc = ascii_host
            is_common = ascii_host in COMMON_INFRASTRUCTURE_DOMAINS
            if is_common:
                tags.append("common_infrastructure")
            if unicode_form is not None:
                tags.append("internationalized_domain")
            if ascii_host.endswith((".example", ".invalid", ".test")):
                tags.append("reserved_synthetic_domain")

        try:
            port = parts.port
        except ValueError as exc:
            raise IOCValidationError("URL contains an invalid port.") from exc

        default_port = 80 if scheme == "http" else 443
        port_suffix = f":{port}" if (port is not None and port != default_port) else ""

        # Preserve meaningful path and query parameters verbatim (never discard query args)
        path = parts.path or "/"
        query = parts.query
        # Exclude fragment from canonical matching only if empty; actually strip fragment?
        # Wait: fragments are client-side and not sent to servers, keep empty fragment dropped.
        canonical_netloc = f"{host_netloc}{port_suffix}"
        if parts.username is not None or parts.password is not None:
            tags.append("contains_userinfo")
            warnings.append("URL contains userinfo/credentials; redacted in display representation.")

        canonical_url = urlunsplit((scheme, canonical_netloc, path, query, ""))

        # Build safe display value (redact credentials & sensitive query keys before defanging)
        safe_url_input = urlunsplit(
            (
                scheme,
                (
                    f"{parts.username}:{parts.password}@{canonical_netloc}"
                    if parts.password is not None
                    else (
                        f"{parts.username}@{canonical_netloc}"
                        if parts.username is not None
                        else canonical_netloc
                    )
                ),
                path,
                query,
                "",
            )
        )
        redacted_url, was_redacted = redact_url_sensitive_parts(safe_url_input)
        if was_redacted:
            tags.append("sensitive_query_redacted")
            if "URL contains userinfo/credentials; redacted in display representation." not in warnings:
                warnings.append("Sensitive URL parameters redacted in display value.")

        display_value = defang_url(redacted_url)
        original_safe = defang_url(redacted_url) if was_redacted else defang_url(candidate)

        if scheme == "http":
            tags.append("non_tls_http")

        return NormalizedIndicator(
            ioc_id=stable_ioc_id("url", canonical_url),
            indicator_type="url",
            canonical_value=canonical_url,
            display_value=display_value,
            original_value=original_safe,
            ip_classification=ip_class,
            is_internal_or_special=is_special,
            is_common_infrastructure=is_common,
            unicode_form=unicode_form,
            ascii_form=ascii_host,
            redacted=was_redacted,
            tags=tags,
            warnings=warnings,
        )

    def _normalize_email(self, raw_value: str) -> NormalizedIndicator:
        candidate = _refang_for_parse(raw_value)
        local_part, ascii_domain = validate_email_syntax(candidate)
        # Preserve local-part case as required by RFC 5321, normalize domain lowercase
        canonical = f"{local_part}@{ascii_domain}"
        display = defang_email(canonical)
        tags: list[str] = []
        warnings: list[str] = []
        is_common = ascii_domain in COMMON_INFRASTRUCTURE_DOMAINS
        if is_common:
            tags.append("common_infrastructure")
        if ascii_domain.endswith((".example", ".invalid", ".test")):
            tags.append("reserved_synthetic_domain")

        return NormalizedIndicator(
            ioc_id=stable_ioc_id("email", canonical),
            indicator_type="email",
            canonical_value=canonical,
            display_value=display,
            original_value=defang_email(raw_value.strip().strip("<>")),
            is_common_infrastructure=is_common,
            ascii_form=ascii_domain,
            tags=tags,
            warnings=warnings,
        )

    def _normalize_hash(self, algorithm: str, raw_value: str) -> NormalizedIndicator:
        canonical = validate_hash(raw_value, algorithm)
        tags = ["file_hash", f"hash_{algorithm}"]
        warnings: list[str] = []
        if algorithm in {"md5", "sha1"}:
            warnings.append(
                f"{algorithm.upper()} is weaker than SHA-256; prefer SHA-256 for strong file correlation."
            )
        return NormalizedIndicator(
            ioc_id=stable_ioc_id(algorithm, canonical),
            indicator_type=algorithm,
            canonical_value=canonical,
            display_value=canonical,
            original_value=canonical,
            tags=tags,
            warnings=warnings,
        )
