"""Module 06 URL Analyzer — offline extraction, defanging, unwrapping, and deception checks."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable
from urllib.parse import urlsplit

from app.auth.analyzer import domains_align, organizational_domain
from app.parser.models import ParsedEmail
from app.urls.defanger import defang_host, defang_text, defang_url, refang_scheme
from app.urls.extractor import extract_urls_from_parts
from app.urls.models import (
    KNOWN_SHORTENER_DOMAINS,
    LURE_KEYWORDS,
    SUSPICIOUS_SCHEMES,
    AnalyzedUrl,
    ExtractedUrlCandidate,
    UrlAnalysisResult,
    UrlFindingSignal,
)
from app.urls.unwrapper import unwrap_url_chain

_ANCHOR_URL_RE = re.compile(
    r"(?i)(?:https?|hxxps?)://[^\s<>'\"]+|(?<![/@\w])(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>'\"]*)?"
)
_DECIMAL_IP_RE = re.compile(r"^(?:0x[0-9a-f]+|\d{7,10})$", re.IGNORECASE)


def _classify_host(
    host: str | None,
) -> tuple[str, bool, bool | None, bool, str | None, bool]:
    """Return (host_type, is_ip, is_private_ip, is_punycode, decoded_host, non_ascii)."""
    if not host:
        return "none", False, None, False, None, False

    cleaned = host.strip("[]").strip().rstrip(".").lower()
    if not cleaned:
        return "none", False, None, False, None, False

    # Check standard IPv4 / IPv6
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        host_type = "ip_v4" if ip_obj.version == 4 else "ip_v6"
        return host_type, True, bool(ip_obj.is_private or ip_obj.is_loopback), False, None, False
    except ValueError:
        pass

    # Check obfuscated integer/hex IPv4 host (e.g., 2130706433 or 0x7f000001)
    if _DECIMAL_IP_RE.match(cleaned):
        try:
            int_val = int(cleaned, 16) if cleaned.lower().startswith("0x") else int(cleaned, 10)
            if 0 <= int_val <= 0xFFFFFFFF:
                ip_obj = ipaddress.IPv4Address(int_val)
                return "ip_v4", True, bool(ip_obj.is_private or ip_obj.is_loopback), False, None, False
        except ValueError:
            pass

    non_ascii = any(ord(ch) > 127 for ch in cleaned)
    labels = [lbl for lbl in cleaned.split(".") if lbl]
    is_punycode = any(lbl.startswith("xn--") for lbl in labels)
    decoded_host: str | None = None
    if is_punycode:
        try:
            decoded_host = cleaned.encode("ascii").decode("idna")
        except UnicodeError:
            decoded_host = None

    return "domain", False, None, is_punycode, decoded_host, non_ascii


def _extract_anchor_domains(anchor_text: str) -> list[str]:
    """Find explicit URLs or domain-like strings inside an HTML anchor's visible text."""
    domains: list[str] = []
    for match in _ANCHOR_URL_RE.finditer(anchor_text):
        token = match.group(0).strip()
        parsed_token = refang_scheme(token)
        if "://" not in parsed_token:
            parsed_token = f"http://{parsed_token}"
        try:
            parts = urlsplit(parsed_token)
            host = (parts.hostname or "").lower().rstrip(".")
            if host and "." in host and host not in domains:
                domains.append(host)
        except ValueError:
            continue
    return domains


def _visible_sender_domain(parsed_email: ParsedEmail | dict[str, Any] | None) -> str | None:
    if parsed_email is None:
        return None
    if isinstance(parsed_email, ParsedEmail):
        sender = parsed_email.headers.sender
        return sender.domain.lower() if sender and sender.domain else None
    if isinstance(parsed_email, dict):
        headers = parsed_email.get("headers") or {}
        sender = headers.get("sender")
        if isinstance(sender, dict) and sender.get("domain"):
            return str(sender["domain"]).lower()
    return None


def _collect_body_parts(
    parsed_email: ParsedEmail | dict[str, Any],
) -> tuple[list[str | None], list[str | None]]:
    plain_texts: list[str | None] = []
    html_parts: list[str | None] = []

    if isinstance(parsed_email, ParsedEmail):
        if parsed_email.body.plain_text:
            plain_texts.append(parsed_email.body.plain_text)
        if parsed_email.body.html:
            html_parts.append(parsed_email.body.html)
        for part in parsed_email.body.parts:
            ctype = part.content_type.lower()
            if ctype == "text/plain" and part.content not in plain_texts:
                plain_texts.append(part.content)
            elif ctype == "text/html" and part.content not in html_parts:
                html_parts.append(part.content)
        return plain_texts, html_parts

    body = parsed_email.get("body") or {}
    if body.get("plain_text"):
        plain_texts.append(str(body["plain_text"]))
    if body.get("html"):
        html_parts.append(str(body["html"]))
    for part in body.get("parts") or []:
        if not isinstance(part, dict):
            continue
        content = part.get("content")
        ctype = str(part.get("content_type") or "").lower()
        if not content:
            continue
        if ctype == "text/plain" and content not in plain_texts:
            plain_texts.append(str(content))
        elif ctype == "text/html" and content not in html_parts:
            html_parts.append(str(content))
    return plain_texts, html_parts


class UrlAnalyzer:
    """Static, offline URL analyzer for PhishTriage (Module 06)."""

    def analyze_parsed_email(
        self, parsed_email: ParsedEmail | dict[str, Any]
    ) -> UrlAnalysisResult:
        """Extract, unwrap, defang, and score URLs from a parsed email."""
        if not isinstance(parsed_email, (ParsedEmail, dict)):
            raise TypeError("parsed_email must be a ParsedEmail or dict.")

        plain_texts, html_parts = _collect_body_parts(parsed_email)
        sender_domain = _visible_sender_domain(parsed_email)
        candidates = extract_urls_from_parts(
            plain_texts=plain_texts,
            html_parts=html_parts,
        )
        return self._analyze_candidates(candidates, sender_domain=sender_domain)

    def analyze_inputs(
        self,
        *,
        plain_text: str | None = None,
        html_content: str | None = None,
        urls: Iterable[str] = (),
        sender_domain: str | None = None,
    ) -> UrlAnalysisResult:
        """Analyze URLs from direct text, HTML, or URL list inputs offline."""
        candidates = extract_urls_from_parts(
            plain_texts=[plain_text] if plain_text else (),
            html_parts=[html_content] if html_content else (),
            explicit_urls=urls,
        )
        return self._analyze_candidates(
            candidates,
            sender_domain=sender_domain.lower().strip() if sender_domain else None,
        )

    def _analyze_candidates(
        self,
        candidates: list[ExtractedUrlCandidate],
        *,
        sender_domain: str | None,
    ) -> UrlAnalysisResult:
        # Group occurrences by effective final defanged URL
        grouped: dict[str, dict[str, Any]] = {}
        for cand in candidates:
            final_raw, raw_chain, unwrap_reasons = unwrap_url_chain(cand.raw_url)
            defanged_final = defang_url(final_raw)
            defanged_orig = defang_url(cand.raw_url)
            defanged_chain = [defang_url(item) for item in raw_chain]

            entry = grouped.setdefault(
                defanged_final,
                {
                    "final_raw": final_raw,
                    "defanged_url": defanged_final,
                    "original_defanged_url": defanged_orig,
                    "unwrapped_chain": defanged_chain,
                    "unwrap_reasons": list(unwrap_reasons),
                    "sources": [],
                    "anchor_texts": [],
                    "raw_anchor_texts": [],
                },
            )
            if cand.source not in entry["sources"]:
                entry["sources"].append(cand.source)
            if cand.anchor_text:
                defanged_anchor = defang_text(cand.anchor_text)
                if defanged_anchor not in entry["anchor_texts"]:
                    entry["anchor_texts"].append(defanged_anchor)
                if cand.anchor_text not in entry["raw_anchor_texts"]:
                    entry["raw_anchor_texts"].append(cand.anchor_text)
            # Prefer showing an unwrapped version as original if any occurrence was wrapped
            if len(defanged_chain) > len(entry["unwrapped_chain"]):
                entry["original_defanged_url"] = defanged_orig
                entry["unwrapped_chain"] = defanged_chain
                entry["unwrap_reasons"] = list(unwrap_reasons)

        analyzed_urls: list[AnalyzedUrl] = []
        findings: list[UrlFindingSignal] = []

        for idx, (_key, info) in enumerate(grouped.items(), start=1):
            analyzed = self._score_url(
                index=idx,
                info=info,
                sender_domain=sender_domain,
            )
            analyzed_urls.append(analyzed)

        findings = self._build_findings(analyzed_urls)

        suspicious_count = sum(
            1 for u in analyzed_urls if u.risk_level in {"HIGH", "MEDIUM"}
        )
        anchor_mismatches = sum(1 for u in analyzed_urls if u.anchor_mismatch)
        unwrapped_count = sum(1 for u in analyzed_urls if u.was_unwrapped)
        ip_count = sum(1 for u in analyzed_urls if u.is_ip_host)
        punycode_count = sum(
            1 for u in analyzed_urls if u.is_punycode or u.has_non_ascii_host
        )
        shortener_count = sum(1 for u in analyzed_urls if u.is_shortener)

        summary = (
            f"Extracted {len(analyzed_urls)} unique defanged URL(s) "
            f"({len(candidates)} total occurrences): "
            f"{suspicious_count} suspicious, {anchor_mismatches} anchor mismatch(es), "
            f"{unwrapped_count} unwrapped redirect(s), mode=offline, network_calls=0."
        )

        return UrlAnalysisResult(
            analysis_mode="offline",
            network_calls_made=0,
            total_extracted=len(candidates),
            unique_url_count=len(analyzed_urls),
            suspicious_url_count=suspicious_count,
            anchor_mismatch_count=anchor_mismatches,
            unwrapped_count=unwrapped_count,
            ip_host_count=ip_count,
            punycode_count=punycode_count,
            shortener_count=shortener_count,
            urls=analyzed_urls,
            findings=findings,
            summary=summary,
        )

    @staticmethod
    def _score_url(
        *,
        index: int,
        info: dict[str, Any],
        sender_domain: str | None,
    ) -> AnalyzedUrl:
        final_raw: str = info["final_raw"]
        normalized_parse = refang_scheme(final_raw)
        if normalized_parse.startswith("//"):
            normalized_parse = "http:" + normalized_parse

        try:
            parts = urlsplit(normalized_parse)
        except ValueError:
            parts = urlsplit("")

        scheme = parts.scheme.lower() or "unknown"
        has_suspicious_scheme = scheme in SUSPICIOUS_SCHEMES
        raw_host = parts.hostname.lower().rstrip(".") if parts.hostname else None
        host_type, is_ip, is_private_ip, is_punycode, decoded_host, non_ascii = _classify_host(
            raw_host
        )

        port: int | None = None
        try:
            port = parts.port
        except ValueError:
            port = None

        has_userinfo = bool(parts.username is not None)
        is_non_tls_http = scheme == "http"
        org_dom = organizational_domain(raw_host) if host_type == "domain" else None
        is_shortener = bool(
            host_type == "domain"
            and (
                raw_host in KNOWN_SHORTENER_DOMAINS
                or (org_dom and org_dom in KNOWN_SHORTENER_DOMAINS)
            )
        )

        matches_sender: bool | None = None
        if sender_domain and raw_host and host_type == "domain":
            matches_sender = domains_align(raw_host, sender_domain)

        # Check anchor text vs destination host mismatch
        anchor_mismatch = False
        if raw_host and not has_suspicious_scheme:
            for raw_anchor in info["raw_anchor_texts"]:
                displayed_domains = _extract_anchor_domains(raw_anchor)
                for disp_dom in displayed_domains:
                    if domains_align(disp_dom, raw_host) is False:
                        anchor_mismatch = True
                        break
                if anchor_mismatch:
                    break

        risk_flags: list[str] = []
        if has_suspicious_scheme:
            risk_flags.append(f"suspicious_scheme:{scheme}")
        if anchor_mismatch:
            risk_flags.append("anchor_text_mismatch")
        if is_ip:
            risk_flags.append("ip_host")
        if is_punycode:
            risk_flags.append("punycode_idn")
        if non_ascii:
            risk_flags.append("non_ascii_homograph")
        if has_userinfo:
            risk_flags.append("userinfo_at_trap")
        if is_shortener:
            risk_flags.append("url_shortener")
        if len(info["unwrap_reasons"]) > 0:
            risk_flags.append("unwrapped_redirect")
        if port is not None and port not in {80, 443}:
            risk_flags.append(f"non_standard_port:{port}")
        if raw_host and host_type == "domain" and len(raw_host.split(".")) >= 5:
            risk_flags.append("excessive_subdomains")

        path_query = f"{parts.path}?{parts.query}".lower()
        if any(kw in path_query for kw in LURE_KEYWORDS) and matches_sender is False:
            risk_flags.append("external_lure_keywords")
        if is_non_tls_http and any(kw in path_query for kw in LURE_KEYWORDS):
            risk_flags.append("insecure_http_lure")

        high_flags = {
            "anchor_text_mismatch",
            "ip_host",
            "punycode_idn",
            "non_ascii_homograph",
            "userinfo_at_trap",
        }
        if has_suspicious_scheme or any(flag in high_flags for flag in risk_flags):
            risk_level = "HIGH"
        elif (
            is_shortener
            or "external_lure_keywords" in risk_flags
            or "insecure_http_lure" in risk_flags
            or any(f.startswith("non_standard_port:") for f in risk_flags)
            or "excessive_subdomains" in risk_flags
        ):
            risk_level = "MEDIUM"
        elif info["unwrap_reasons"]:
            risk_level = "LOW"
        else:
            risk_level = "INFO"

        return AnalyzedUrl(
            index=index,
            defanged_url=info["defanged_url"],
            original_defanged_url=info["original_defanged_url"],
            scheme=scheme,
            defanged_host=defang_host(raw_host) if raw_host else None,
            host_type=host_type,
            port=port,
            path=parts.path or "",
            sources=list(info["sources"]),
            anchor_texts=list(info["anchor_texts"]),
            anchor_mismatch=anchor_mismatch,
            was_unwrapped=len(info["unwrap_reasons"]) > 0,
            unwrap_depth=max(len(info["unwrapped_chain"]) - 1, 0),
            unwrap_reasons=list(info["unwrap_reasons"]),
            unwrapped_chain=list(info["unwrapped_chain"]),
            is_ip_host=is_ip,
            is_private_ip=is_private_ip,
            is_punycode=is_punycode,
            punycode_decoded_host=decoded_host,
            has_non_ascii_host=non_ascii,
            is_shortener=is_shortener,
            has_userinfo_trap=has_userinfo,
            has_suspicious_scheme=has_suspicious_scheme,
            is_non_tls_http=is_non_tls_http,
            matches_sender_domain=matches_sender,
            risk_flags=risk_flags,
            risk_level=risk_level,
        )

    @staticmethod
    def _build_findings(urls: list[AnalyzedUrl]) -> list[UrlFindingSignal]:
        findings: list[UrlFindingSignal] = []

        for u in urls:
            if u.anchor_mismatch:
                findings.append(
                    UrlFindingSignal(
                        finding_type="anchor_text_mismatch",
                        title="Misleading HTML anchor text vs destination URL",
                        description=(
                            f"Visible anchor text ({', '.join(u.anchor_texts)}) does not match "
                            f"destination URL {u.defanged_url}."
                        ),
                        severity="HIGH",
                        evidence={
                            "defanged_url": u.defanged_url,
                            "anchor_texts": u.anchor_texts,
                            "risk_flags": u.risk_flags,
                        },
                    )
                )

            if u.is_ip_host:
                findings.append(
                    UrlFindingSignal(
                        finding_type="ip_host_url",
                        title="URL uses raw IP address host",
                        description=f"Extracted URL uses an IP host instead of a domain: {u.defanged_url}.",
                        severity="HIGH",
                        evidence={
                            "defanged_url": u.defanged_url,
                            "defanged_host": u.defanged_host,
                            "is_private_ip": u.is_private_ip,
                        },
                    )
                )

            if u.is_punycode or u.has_non_ascii_host:
                findings.append(
                    UrlFindingSignal(
                        finding_type="punycode_or_homograph_url",
                        title="Punycode or non-ASCII homograph URL host detected",
                        description=(
                            f"URL host uses IDNA Punycode or non-ASCII characters: {u.defanged_url}."
                        ),
                        severity="HIGH",
                        evidence={
                            "defanged_url": u.defanged_url,
                            "defanged_host": u.defanged_host,
                            "punycode_decoded_host": u.punycode_decoded_host,
                        },
                    )
                )

            if u.has_userinfo_trap:
                findings.append(
                    UrlFindingSignal(
                        finding_type="userinfo_url_trap",
                        title="URL contains embedded '@' userinfo credential trap",
                        description=f"URL uses '@' authority obfuscation: {u.defanged_url}.",
                        severity="HIGH",
                        evidence={"defanged_url": u.defanged_url},
                    )
                )

            if u.has_suspicious_scheme:
                findings.append(
                    UrlFindingSignal(
                        finding_type="dangerous_uri_scheme",
                        title=f"Dangerous URI scheme ({u.scheme}) in email HTML",
                        description=f"HTML attribute contains non-HTTP script/data URI: {u.defanged_url}.",
                        severity="HIGH",
                        evidence={"defanged_url": u.defanged_url, "scheme": u.scheme},
                    )
                )

            if u.is_shortener:
                findings.append(
                    UrlFindingSignal(
                        finding_type="url_shortener_detected",
                        title="URL shortener service link detected",
                        description=f"Shortened URL hides final destination offline: {u.defanged_url}.",
                        severity="MEDIUM",
                        evidence={
                            "defanged_url": u.defanged_url,
                            "defanged_host": u.defanged_host,
                        },
                    )
                )

            if u.was_unwrapped:
                findings.append(
                    UrlFindingSignal(
                        finding_type="unwrapped_redirect_url",
                        title="Wrapped redirect / SafeLinks URL unwrapped",
                        description=(
                            f"Unwrapped {u.original_defanged_url} to {u.defanged_url} "
                            f"via {', '.join(u.unwrap_reasons)}."
                        ),
                        severity="MEDIUM" if u.risk_level in {"HIGH", "MEDIUM"} else "INFO",
                        evidence={
                            "original_defanged_url": u.original_defanged_url,
                            "defanged_url": u.defanged_url,
                            "unwrap_reasons": u.unwrap_reasons,
                            "unwrapped_chain": u.unwrapped_chain,
                        },
                    )
                )

            if (
                ("external_lure_keywords" in u.risk_flags or "insecure_http_lure" in u.risk_flags)
                and not u.anchor_mismatch
            ):
                findings.append(
                    UrlFindingSignal(
                        finding_type="suspicious_lure_url",
                        title="Suspicious credential or payment lure keywords in URL",
                        description=f"URL path/query contains lure keywords: {u.defanged_url}.",
                        severity="MEDIUM",
                        evidence={
                            "defanged_url": u.defanged_url,
                            "risk_flags": u.risk_flags,
                        },
                    )
                )

        return findings


def analyze_email_urls(parsed_email: ParsedEmail | dict[str, Any]) -> UrlAnalysisResult:
    """Convenience function to run Module 06 URL analysis on a parsed email."""
    return UrlAnalyzer().analyze_parsed_email(parsed_email)
