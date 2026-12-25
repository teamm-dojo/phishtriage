"""Evidence normalization adapter for PhishTriage Module 09 (Rule Engine).

Consumes real outputs from:
- Module 02: Email Parser (ParsedEmail / dict)
- Module 05: Email Authentication (AuthAnalysisResult / dict)
- Module 06: URL Analysis (UrlAnalysisResult / dict)
- Module 07: Attachment Inspection (AttachmentInspectionResult / dict)
- Module 08: Native YARA Detection Engine (YaraScanReport / dict)

Preserves provenance, trust level, verification status, execution status, and
per-attachment correlation without duplicating analyzers or making network calls.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.attachments.models import (
    AttachmentInspectionResult,
    EXECUTABLE_EXTENSIONS,
)
from app.auth.models import AuthAnalysisResult
from app.detection.yara_models import SEVERITY_LEVELS, YaraScanReport
from app.parser.models import ParsedEmail
from app.urls.defanger import defang_text
from app.urls.models import UrlAnalysisResult

_EXECUTABLE_MAGICS = frozenset(
    {"pe_executable", "elf_executable", "macho_executable", "lnk_shortcut"}
)
_SEVERITY_ORDER = {sev: idx for idx, sev in enumerate(SEVERITY_LEVELS)}
_CREDENTIAL_YARA_TAGS = frozenset({"credential", "phishing", "password", "form"})


def _as_dict(obj: Any) -> dict[str, Any] | None:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        result = obj.to_dict()
        return result if isinstance(result, dict) else None
    return None


def _defang_if_str(value: Any) -> Any:
    if isinstance(value, str):
        return defang_text(value)
    if isinstance(value, list):
        return [defang_text(item) if isinstance(item, str) else item for item in value]
    return value


def _max_severity(severities: list[str]) -> str | None:
    valid = [s.upper() for s in severities if isinstance(s, str) and s.upper() in _SEVERITY_ORDER]
    if not valid:
        return None
    return max(valid, key=lambda s: _SEVERITY_ORDER[s])


@dataclass(slots=True)
class AttachmentEvidenceContext:
    """Per-attachment normalized evidence binding Module 07 and Module 08 signals."""

    target_id: str
    filename: str | None
    sha256: str | None
    fields: dict[str, Any]
    provenance: dict[str, dict[str, Any]]


@dataclass(slots=True)
class NormalizedEvidence:
    """Complete normalized evidence bundle passed to RuleEngine."""

    fields: dict[str, Any] = field(default_factory=dict)
    provenance: dict[str, dict[str, Any]] = field(default_factory=dict)
    attachments: list[AttachmentEvidenceContext] = field(default_factory=list)
    analyzer_availability: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    provenance_mode: str = "live_evaluation"

    def set_field(
        self,
        path: str,
        value: Any,
        *,
        source_module: int,
        location: str,
        trust_level: str,
        verification_status: str,
        execution_status: str = "COMPLETED",
        target: str = "email",
        attachment_sha256: str | None = None,
        backend: str | None = None,
        rule_version: str | None = None,
    ) -> None:
        self.fields[path] = value
        self.provenance[path] = {
            "source_module": source_module,
            "location": location,
            "trust_level": trust_level,
            "verification_status": verification_status,
            "execution_status": execution_status,
            "target": target,
            "attachment_sha256": attachment_sha256,
            "backend": backend,
            "rule_version": rule_version,
        }


def _normalize_headers(
    bundle: NormalizedEvidence,
    parsed_dict: dict[str, Any] | None,
) -> None:
    if parsed_dict is None:
        bundle.analyzer_availability["email_parser"] = {
            "available": False,
            "status": "UNAVAILABLE",
        }
        bundle.warnings.append("Module 02 email parser output unavailable; header rules skipped.")
        return

    bundle.analyzer_availability["email_parser"] = {
        "available": True,
        "status": "COMPLETED",
    }

    headers = parsed_dict.get("headers") or {}
    delivery = parsed_dict.get("delivery_path") or {}

    sender = headers.get("sender")
    from_domain = sender.get("domain").lower() if isinstance(sender, dict) and sender.get("domain") else None

    reply_to = headers.get("reply_to") or []
    reply_to_domains = [
        str(rt["domain"]).lower()
        for rt in reply_to
        if isinstance(rt, dict) and rt.get("domain")
    ]

    return_path = headers.get("return_path")
    return_path_domain = (
        str(return_path["domain"]).lower()
        if isinstance(return_path, dict) and return_path.get("domain")
        else None
    )

    mismatch_reasons = [str(r) for r in (headers.get("mismatch_reasons") or [])]
    anomalies = [str(a) for a in (delivery.get("anomalies") or [])]

    reply_to_mismatch = any(r.startswith("reply_to_domain_mismatch:") for r in mismatch_reasons)
    return_path_mismatch = any(r.startswith("return_path_domain_mismatch:") for r in mismatch_reasons)
    multiple_from = "multiple_from_addresses" in mismatch_reasons

    has_negative_delay = any("negative_delay" in a for a in anomalies)
    has_high_delay = any("high_delay" in a for a in anomalies)
    has_unparseable_ts = any("unparseable_timestamp" in a for a in anomalies)
    has_missing_hop_ts = any("missing_timestamp" in a for a in anomalies)

    subject = headers.get("subject")
    x_mailer = headers.get("x_mailer")
    hop_count = int(delivery.get("hop_count") or 0)
    no_received = "no_received_headers" in anomalies or hop_count == 0

    meta = dict(
        source_module=2,
        location="email.headers",
        trust_level="structural",
        verification_status="not_verified",
        target="headers",
    )
    bundle.set_field("headers.from_domain", from_domain, **meta)
    bundle.set_field("headers.reply_to_domains", reply_to_domains, **meta)
    bundle.set_field("headers.return_path_domain", return_path_domain, **meta)
    bundle.set_field("headers.sender_mismatch", bool(headers.get("sender_mismatch", False)), **meta)
    bundle.set_field("headers.reply_to_domain_mismatch", reply_to_mismatch, **meta)
    bundle.set_field("headers.return_path_domain_mismatch", return_path_mismatch, **meta)
    bundle.set_field("headers.multiple_from_addresses", multiple_from, **meta)
    bundle.set_field("headers.mismatch_reasons", mismatch_reasons, **meta)
    bundle.set_field("headers.missing_from", not bool(sender and isinstance(sender, dict) and sender.get("address")), **meta)
    bundle.set_field("headers.missing_subject", not bool(isinstance(subject, str) and subject.strip()), **meta)
    bundle.set_field("headers.missing_date", not bool(headers.get("date_raw")), **meta)
    bundle.set_field("headers.missing_message_id", not bool(headers.get("message_id")), **meta)
    bundle.set_field("headers.x_mailer", x_mailer, **meta)
    bundle.set_field("headers.subject", subject, **meta)

    deliv_meta = dict(
        source_module=2,
        location="email.delivery_path",
        trust_level="reported",
        verification_status="not_verified",
        target="received_headers",
    )
    bundle.set_field("headers.no_received_headers", no_received, **deliv_meta)
    bundle.set_field("headers.hop_count", hop_count, **deliv_meta)
    bundle.set_field("headers.has_negative_delay", has_negative_delay, **deliv_meta)
    bundle.set_field("headers.has_high_delay", has_high_delay, **deliv_meta)
    bundle.set_field("headers.has_unparseable_timestamp", has_unparseable_ts, **deliv_meta)
    bundle.set_field("headers.has_missing_hop_timestamp", has_missing_hop_ts, **deliv_meta)
    bundle.set_field("headers.delivery_anomalies", anomalies, **deliv_meta)


def _normalize_auth(
    bundle: NormalizedEvidence,
    auth_dict: dict[str, Any] | None,
) -> None:
    if auth_dict is None:
        bundle.analyzer_availability["email_auth"] = {
            "available": False,
            "status": "UNAVAILABLE",
        }
        bundle.warnings.append("Module 05 email authentication output unavailable; auth rules skipped.")
        return

    mode = str(auth_dict.get("analysis_mode") or "offline")
    indep = bool(auth_dict.get("independent_verification", False))
    bundle.analyzer_availability["email_auth"] = {
        "available": True,
        "status": "COMPLETED",
        "analysis_mode": mode,
        "independent_verification": indep,
    }

    spf = auth_dict.get("spf") or {}
    dkim = auth_dict.get("dkim") or {}
    dmarc = auth_dict.get("dmarc") or {}
    trust_warnings = [str(w) for w in (auth_dict.get("header_trust_warnings") or [])]

    spf_raw = str(spf.get("reported_result") or "missing").lower()
    dkim_raw = str(dkim.get("reported_result") or "missing").lower()
    dmarc_raw = str(dmarc.get("reported_result") or "missing").lower()
    alignment = str(auth_dict.get("domain_alignment") or dmarc.get("alignment_status") or "missing").lower()

    # Map missing/unknown to None so 3-valued logic treats missing evidence as INDETERMINATE, not benign FALSE.
    spf_val = None if spf_raw in {"missing", "unknown"} else spf_raw
    dkim_val = None if dkim_raw in {"missing", "unknown"} else dkim_raw
    dmarc_val = None if dmarc_raw in {"missing", "unknown"} else dmarc_raw

    has_any_headers = bool(
        int(auth_dict.get("authentication_results_count") or 0) > 0
        or int(auth_dict.get("received_spf_count") or 0) > 0
        or int(dkim.get("signature_count") or 0) > 0
    )

    signatures = dkim.get("signatures") or []
    dkim_structural_issues = any(
        isinstance(s, dict) and not s.get("structural_valid", True)
        for s in signatures
    )
    dmarc_pass_conflict = dmarc_raw == "pass" and alignment == "mismatch"

    auth_ver_status = "verified" if indep else "reported"
    auth_trust = "verified" if indep else "reported"

    base_meta = dict(
        source_module=5,
        location="email.authentication",
        trust_level=auth_trust,
        verification_status=auth_ver_status,
        target="authentication_headers",
    )
    bundle.set_field("authentication.analysis_mode", mode, **base_meta)
    bundle.set_field("authentication.independent_verification", indep, **base_meta)
    bundle.set_field("authentication.has_any_auth_headers", has_any_headers, **base_meta)
    bundle.set_field(
        "authentication.domain_alignment",
        None if alignment == "missing" else alignment,
        **base_meta,
    )

    spf_meta = {
        **base_meta,
        "location": f"header:{spf.get('source_header') or 'SPF (missing)'}",
        "trust_level": "incomplete" if spf_val is None else auth_trust,
        "verification_status": "incomplete" if spf_val is None else auth_ver_status,
    }
    bundle.set_field("authentication.spf.reported_result", spf_val, **spf_meta)
    bundle.set_field("authentication.spf.raw_status", spf_raw, **spf_meta)
    bundle.set_field("authentication.spf.authenticated_domain", spf.get("authenticated_domain"), **spf_meta)
    bundle.set_field("authentication.spf.source_header", spf.get("source_header"), **spf_meta)

    dkim_meta = {
        **base_meta,
        "location": f"header:{dkim.get('source_header') or 'DKIM (missing)'}",
        "trust_level": "incomplete" if dkim_val is None else auth_trust,
        "verification_status": "incomplete" if dkim_val is None else auth_ver_status,
    }
    bundle.set_field("authentication.dkim.reported_result", dkim_val, **dkim_meta)
    bundle.set_field("authentication.dkim.raw_status", dkim_raw, **dkim_meta)
    bundle.set_field("authentication.dkim.signing_domains", list(dkim.get("signing_domains") or []), **dkim_meta)
    bundle.set_field("authentication.dkim.signature_count", int(dkim.get("signature_count") or 0), **dkim_meta)
    bundle.set_field("authentication.dkim.source_header", dkim.get("source_header"), **dkim_meta)
    bundle.set_field(
        "authentication.dkim.has_structural_issues",
        dkim_structural_issues,
        source_module=5,
        location="header:DKIM-Signature",
        trust_level="structural",
        verification_status="not_verified",
        target="authentication_headers",
    )

    dmarc_meta = {
        **base_meta,
        "location": f"header:{dmarc.get('source_header') or 'DMARC (missing)'}",
        "trust_level": "incomplete" if dmarc_val is None else auth_trust,
        "verification_status": "incomplete" if dmarc_val is None else auth_ver_status,
    }
    bundle.set_field("authentication.dmarc.reported_result", dmarc_val, **dmarc_meta)
    bundle.set_field("authentication.dmarc.raw_status", dmarc_raw, **dmarc_meta)
    bundle.set_field("authentication.dmarc.policy", dmarc.get("policy"), **dmarc_meta)
    bundle.set_field("authentication.dmarc.spf_aligned", dmarc.get("spf_aligned"), **dmarc_meta)
    bundle.set_field("authentication.dmarc.dkim_aligned", dmarc.get("dkim_aligned"), **dmarc_meta)
    bundle.set_field(
        "authentication.dmarc.alignment_status",
        None if alignment == "missing" else alignment,
        **dmarc_meta,
    )
    bundle.set_field("authentication.header_trust_warnings", trust_warnings, **base_meta)
    bundle.set_field("authentication.has_header_trust_warnings", bool(trust_warnings), **base_meta)
    bundle.set_field("authentication.dmarc_pass_alignment_conflict", dmarc_pass_conflict, **base_meta)


def _normalize_urls(
    bundle: NormalizedEvidence,
    url_dict: dict[str, Any] | None,
) -> None:
    if url_dict is None:
        bundle.analyzer_availability["url_analyzer"] = {
            "available": False,
            "status": "UNAVAILABLE",
        }
        bundle.warnings.append("Module 06 URL analysis output unavailable; URL rules skipped.")
        return

    bundle.analyzer_availability["url_analyzer"] = {
        "available": True,
        "status": "COMPLETED",
        "analysis_mode": str(url_dict.get("analysis_mode") or "offline"),
        "network_calls_made": int(url_dict.get("network_calls_made") or 0),
    }

    urls = [u for u in (url_dict.get("urls") or []) if isinstance(u, dict)]
    all_flags: list[str] = []
    defanged_samples: list[str] = []
    has_lure = False
    has_insecure_http_lure = False
    has_suspicious_scheme = False
    has_userinfo = False
    has_excessive_subdomains = False

    for u in urls:
        u_flags = [str(f) for f in (u.get("risk_flags") or [])]
        for flag in u_flags:
            if flag not in all_flags:
                all_flags.append(flag)
        if "external_lure_keywords" in u_flags:
            has_lure = True
        if "insecure_http_lure" in u_flags:
            has_insecure_http_lure = True
            has_lure = True
        if u.get("has_suspicious_scheme") or any(f.startswith("suspicious_scheme:") for f in u_flags):
            has_suspicious_scheme = True
        if u.get("has_userinfo_trap") or "userinfo_at_trap" in u_flags:
            has_userinfo = True
        if "excessive_subdomains" in u_flags:
            has_excessive_subdomains = True
        if len(defanged_samples) < 5 and u.get("defanged_url"):
            defanged_samples.append(_defang_if_str(str(u["defanged_url"])))

    meta = dict(
        source_module=6,
        location="email.urls",
        trust_level="structural",
        verification_status="not_verified",
        target="urls",
    )
    bundle.set_field("urls.unique_url_count", int(url_dict.get("unique_url_count") or 0), **meta)
    bundle.set_field("urls.suspicious_url_count", int(url_dict.get("suspicious_url_count") or 0), **meta)
    bundle.set_field("urls.anchor_mismatch_count", int(url_dict.get("anchor_mismatch_count") or 0), **meta)
    bundle.set_field("urls.unwrapped_count", int(url_dict.get("unwrapped_count") or 0), **meta)
    bundle.set_field("urls.ip_host_count", int(url_dict.get("ip_host_count") or 0), **meta)
    bundle.set_field("urls.punycode_count", int(url_dict.get("punycode_count") or 0), **meta)
    bundle.set_field("urls.shortener_count", int(url_dict.get("shortener_count") or 0), **meta)
    bundle.set_field("urls.has_lure_keywords", has_lure, **meta)
    bundle.set_field("urls.has_insecure_http_lure", has_insecure_http_lure, **meta)
    bundle.set_field("urls.has_suspicious_scheme", has_suspicious_scheme, **meta)
    bundle.set_field("urls.has_userinfo_trap", has_userinfo, **meta)
    bundle.set_field("urls.has_excessive_subdomains", has_excessive_subdomains, **meta)
    bundle.set_field("urls.risk_flags", all_flags, **meta)
    bundle.set_field("urls.defanged_samples", defanged_samples, **meta)


def _normalize_yara_and_attachments(
    bundle: NormalizedEvidence,
    att_dict: dict[str, Any] | None,
    yara_dict: dict[str, Any] | None,
    persisted_yara_findings: list[dict[str, Any]] | None = None,
) -> None:
    persisted_yara = [f for f in (persisted_yara_findings or []) if isinstance(f, dict)]

    # --- Module 08: YARA status & matches ---
    yara_available = False
    yara_status = "UNAVAILABLE"
    yara_backend = "unavailable"
    yara_version: str | None = None
    live_matches: list[dict[str, Any]] = []
    targets: list[dict[str, Any]] = []
    skipped_count = 0
    timed_out_count = 0
    errored_count = 0

    if yara_dict is not None:
        yara_available = bool(yara_dict.get("yara_available", False))
        yara_status = str(yara_dict.get("status") or ("UNAVAILABLE" if not yara_available else "UNKNOWN")).upper()
        yara_backend = str(yara_dict.get("backend") or "unavailable")
        yara_version = yara_dict.get("yara_version")
        live_matches = [m for m in (yara_dict.get("matches") or []) if isinstance(m, dict)]
        targets = [t for t in (yara_dict.get("targets") or []) if isinstance(t, dict)]
        skipped_count = int(yara_dict.get("targets_skipped") or 0)
        timed_out_count = int(yara_dict.get("targets_timed_out") or 0)
        errored_count = int(yara_dict.get("targets_errored") or 0)

        bundle.analyzer_availability["yara_engine"] = {
            "available": yara_available,
            "status": yara_status,
            "backend": yara_backend,
            "yara_version": yara_version,
            "targets_skipped": skipped_count,
            "targets_timed_out": timed_out_count,
            "targets_errored": errored_count,
        }
        if not yara_available or yara_status == "UNAVAILABLE":
            bundle.warnings.append("Module 08 native YARA engine unavailable; YARA rules skipped.")
        elif timed_out_count > 0:
            bundle.warnings.append(f"Module 08 reported {timed_out_count} timed-out YARA target(s); not treated as NO_MATCH.")
        elif errored_count > 0:
            bundle.warnings.append(f"Module 08 reported {errored_count} errored YARA target(s); not treated as NO_MATCH.")
    else:
        bundle.analyzer_availability["yara_engine"] = {
            "available": False,
            "status": "UNAVAILABLE",
            "backend": "unavailable",
        }
        bundle.warnings.append("Module 08 YARA scan report unavailable; YARA rules skipped.")

    # Combine live matches with explicit persisted YARA findings (keeping provenance distinct)
    combined_matches: list[dict[str, Any]] = []
    seen_match_keys: set[tuple[str, str, str, str]] = set()
    for m in live_matches:
        key = (
            str(m.get("rule_id") or ""),
            str(m.get("target_type") or ""),
            str(m.get("attachment_sha256") or ""),
            str(m.get("attachment_filename") or m.get("target_id") or ""),
        )
        seen_match_keys.add(key)
        combined_matches.append({**m, "_provenance": "live_yara_scan"})

    used_persisted_yara = False
    for pf in persisted_yara:
        ev = pf.get("evidence")
        if not isinstance(ev, dict):
            continue
        key = (
            str(ev.get("rule_id") or ""),
            str(ev.get("target_type") or ""),
            str(ev.get("attachment_sha256") or ""),
            str(ev.get("attachment_filename") or ev.get("target_id") or ""),
        )
        if key in seen_match_keys:
            continue
        seen_match_keys.add(key)
        used_persisted_yara = True
        combined_matches.append(
            {
                "rule_id": ev.get("rule_id"),
                "rule_namespace": ev.get("rule_namespace"),
                "rule_version": ev.get("rule_version"),
                "rule_tags": list(ev.get("rule_tags") or []),
                "severity": pf.get("severity") or "INFO",
                "target_type": ev.get("target_type"),
                "target_id": ev.get("target_id"),
                "attachment_filename": ev.get("attachment_filename"),
                "attachment_sha256": ev.get("attachment_sha256"),
                "backend": ev.get("backend") or yara_backend,
                "status": ev.get("status") or "MATCHED",
                "_provenance": "persisted_finding",
            }
        )

    if used_persisted_yara:
        bundle.provenance_mode = "mixed_with_persisted_findings"
        bundle.warnings.append(
            "One or more persisted Module 08 YARA findings were reused with their original provenance (not freshly rescanned)."
        )

    # Determine per-target execution status carefully: never turn SKIPPED/TIMEOUT/ERROR into NO_MATCH!
    def _section_state(target_types: set[str]) -> bool | None:
        section_matches = [m for m in combined_matches if str(m.get("target_type") or "") in target_types]
        if section_matches:
            return True
        if not yara_available and not persisted_yara:
            return None
        section_targets = [t for t in targets if str(t.get("target_type") or "") in target_types]
        if not section_targets:
            return False if yara_available else None
        statuses = {str(t.get("status") or "").upper() for t in section_targets}
        if statuses & {"TIMEOUT", "ERROR", "UNAVAILABLE", "SKIPPED"}:
            return None
        if statuses <= {"NO_MATCH", "MATCHED"}:
            return False
        return None

    has_header_match = _section_state({"headers"})
    has_body_text_match = _section_state({"body_text"})
    has_body_html_match = _section_state({"body_html"})
    has_raw_match = _section_state({"raw_email"})

    email_section_vals = [has_header_match, has_body_text_match, has_body_html_match, has_raw_match]
    if any(v is True for v in email_section_vals):
        has_email_content_match: bool | None = True
    elif any(v is None for v in email_section_vals) and not all(v is False for v in email_section_vals):
        has_email_content_match = None
    else:
        has_email_content_match = False

    has_cred_lure_match: bool | None = None
    if yara_available or combined_matches:
        cred_hit = any(
            (
                str(m.get("target_type") or "") in {"body_text", "body_html", "headers"}
                and (
                    "credential" in str(m.get("rule_id") or "").lower()
                    or "phish" in str(m.get("rule_id") or "").lower()
                    or bool({str(t).lower() for t in (m.get("rule_tags") or [])} & _CREDENTIAL_YARA_TAGS)
                )
            )
            for m in combined_matches
        )
        if cred_hit:
            has_cred_lure_match = True
        elif has_email_content_match is False:
            has_cred_lure_match = False

    matched_rule_ids = sorted({str(m.get("rule_id")) for m in combined_matches if m.get("rule_id")})
    matched_rule_tags = sorted(
        {str(t).lower() for m in combined_matches for t in (m.get("rule_tags") or []) if t}
    )
    matched_severities = sorted(
        {str(m.get("severity")).upper() for m in combined_matches if m.get("severity")}
    )

    # Attachment-level YARA state
    att_targets = [t for t in targets if str(t.get("target_type") or "") == "attachment"]
    att_yara_matches = [m for m in combined_matches if str(m.get("target_type") or "") == "attachment"]
    if att_yara_matches:
        has_att_match_global: bool | None = True
    elif not yara_available:
        has_att_match_global = None
    elif not att_targets:
        att_count_hint = int((att_dict or {}).get("attachment_count") or 0)
        has_att_match_global = False if att_count_hint == 0 else None
    else:
        att_statuses = {str(t.get("status") or "").upper() for t in att_targets}
        if att_statuses & {"TIMEOUT", "ERROR", "UNAVAILABLE", "SKIPPED"}:
            has_att_match_global = None
        else:
            has_att_match_global = False

    yara_trust = "derived" if used_persisted_yara and not live_matches else ("structural" if yara_available else "unavailable")
    yara_ver = "verified" if yara_available and not (timed_out_count or errored_count or skipped_count) else (
        "incomplete" if yara_available else "unavailable"
    )
    yara_meta = dict(
        source_module=8,
        location="yara.scan_report",
        trust_level=yara_trust,
        verification_status=yara_ver,
        execution_status=yara_status,
        target="yara",
        backend=yara_backend,
    )
    bundle.set_field("yara.yara_available", yara_available or bool(persisted_yara), **yara_meta)
    bundle.set_field("yara.status", yara_status, **yara_meta)
    bundle.set_field("yara.backend", yara_backend, **yara_meta)
    bundle.set_field("yara.matched_rule_count", len(matched_rule_ids), **yara_meta)
    bundle.set_field("yara.match_count", len(combined_matches), **yara_meta)
    bundle.set_field("yara.targets_skipped", skipped_count, **yara_meta)
    bundle.set_field("yara.targets_timed_out", timed_out_count, **yara_meta)
    bundle.set_field("yara.targets_errored", errored_count, **yara_meta)
    bundle.set_field("yara.has_email_content_match", has_email_content_match, **yara_meta)
    bundle.set_field("yara.has_header_match", has_header_match, **yara_meta)
    bundle.set_field("yara.has_body_text_match", has_body_text_match, **yara_meta)
    bundle.set_field("yara.has_body_html_match", has_body_html_match, **yara_meta)
    bundle.set_field("yara.has_attachment_match", has_att_match_global, **yara_meta)
    bundle.set_field("yara.has_raw_match", has_raw_match, **yara_meta)
    bundle.set_field("yara.has_credential_lure_match", has_cred_lure_match, **yara_meta)
    bundle.set_field("yara.matched_rule_ids", matched_rule_ids, **yara_meta)
    bundle.set_field("yara.matched_rule_tags", matched_rule_tags, **yara_meta)
    bundle.set_field("yara.matched_severities", matched_severities, **yara_meta)

    # --- Module 07: Attachment inspection ---
    if att_dict is None:
        bundle.analyzer_availability["attachment_inspector"] = {
            "available": False,
            "status": "UNAVAILABLE",
        }
        bundle.warnings.append("Module 07 attachment inspection output unavailable; attachment rules skipped.")
        return

    attachments = [a for a in (att_dict.get("attachments") or []) if isinstance(a, dict)]
    has_metadata_only = any(not a.get("inspected_from_bytes", True) for a in attachments)
    bundle.analyzer_availability["attachment_inspector"] = {
        "available": True,
        "status": "INCOMPLETE" if has_metadata_only else "COMPLETED",
        "metadata_only": has_metadata_only,
    }
    if has_metadata_only:
        bundle.warnings.append(
            "One or more attachments were inspected from metadata only (raw bytes unavailable)."
        )

    all_att_flags: list[str] = []
    filenames: list[str] = []
    has_rtl = False
    has_exec_magic = False
    has_exec_ext = False
    has_dde = False
    has_zip_risky = False
    has_encrypted_zip = False
    has_pdf_active = False
    has_html_suspicious = False

    # Map YARA attachment targets & matches for exact same-attachment correlation
    for att in attachments:
        idx = int(att.get("index") or 0)
        fname = att.get("filename")
        sha256 = str(att.get("sha256") or "").lower() or None
        from_bytes = bool(att.get("inspected_from_bytes", True))
        flags = [str(f) for f in (att.get("risk_flags") or [])]
        ext = str(att.get("declared_extension") or "").lower()
        magic = str(att.get("detected_magic_type") or "").lower()

        if fname:
            filenames.append(str(fname))
        for flag in flags:
            if flag not in all_att_flags:
                all_att_flags.append(flag)

        att_rtl = bool(att.get("has_rtl_override")) or "rtl_override_filename" in flags
        att_exec_magic = magic in _EXECUTABLE_MAGICS or any(f.startswith("executable_magic:") for f in flags)
        att_exec_ext = bool(ext and ext in EXECUTABLE_EXTENSIONS)
        att_dde = "office_dde_detected" in flags
        att_zip_risky = "zip_contains_risky_files" in flags or "zip_bomb_guard_triggered" in flags
        att_zip_enc = "encrypted_zip_entries" in flags
        att_pdf_active = any(
            f in {"pdf_javascript", "pdf_launch_action", "pdf_open_action", "pdf_embedded_files"}
            for f in flags
        )
        att_html_susp = any(
            f in {
                "html_attachment_script",
                "html_attachment_form",
                "html_attachment_obfuscation",
                "html_attachment_meta_refresh",
            }
            for f in flags
        )
        att_macro = "office_macros_detected" in flags or "macro_auto_exec_trigger" in flags or att_dde

        if att_rtl:
            has_rtl = True
        if att_exec_magic:
            has_exec_magic = True
        if att_exec_ext:
            has_exec_ext = True
        if att_dde:
            has_dde = True
        if att_zip_risky:
            has_zip_risky = True
        if att_zip_enc:
            has_encrypted_zip = True
        if att_pdf_active:
            has_pdf_active = True
        if att_html_susp:
            has_html_suspicious = True

        # Exact same-attachment correlation with Module 08 YARA targets/matches
        def _same_attachment(entry: dict[str, Any]) -> bool:
            e_sha = str(entry.get("attachment_sha256") or "").lower() or None
            if sha256 and e_sha:
                return sha256 == e_sha
            e_tid = str(entry.get("target_id") or "")
            e_name = entry.get("attachment_filename")
            if e_tid == f"attachment:{idx}" and (fname is None or e_name is None or e_name == fname):
                return True
            return False

        matched_yara_for_att = [m for m in att_yara_matches if _same_attachment(m)]
        target_yara_for_att = [t for t in att_targets if _same_attachment(t)]

        if matched_yara_for_att:
            att_yara_status = "MATCHED"
            att_has_yara: bool | None = True
            att_yara_rule_ids = sorted(
                {str(m.get("rule_id")) for m in matched_yara_for_att if m.get("rule_id")}
            )
            att_yara_max_sev = _max_severity([str(m.get("severity") or "") for m in matched_yara_for_att])
            att_yara_from_persisted = all(
                m.get("_provenance") == "persisted_finding" for m in matched_yara_for_att
            )
        elif target_yara_for_att:
            t_status = str(target_yara_for_att[0].get("status") or "UNKNOWN").upper()
            att_yara_status = t_status
            att_has_yara = False if t_status == "NO_MATCH" else None
            att_yara_rule_ids = []
            att_yara_max_sev = None
            att_yara_from_persisted = False
        else:
            att_yara_status = "UNAVAILABLE" if not yara_available else "SKIPPED"
            att_has_yara = None
            att_yara_rule_ids = []
            att_yara_max_sev = None
            att_yara_from_persisted = False

        att_risk_level = str(att.get("risk_level") or "INFO").upper()
        att_suspicious = att_risk_level in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        att_label = f"attachment:{fname or idx}"

        att_fields: dict[str, Any] = {
            "attachment.filename": fname,
            "attachment.sha256": sha256,
            "attachment.inspected_from_bytes": from_bytes,
            "attachment.risk_level": att_risk_level,
            "attachment.is_suspicious": att_suspicious,
            "attachment.has_double_extension": bool(att.get("has_double_extension")),
            "attachment.has_rtl_override": att_rtl,
            "attachment.magic_vs_extension_mismatch": bool(att.get("magic_vs_extension_mismatch")) if from_bytes else None,
            "attachment.declared_mime_mismatch": bool(att.get("declared_mime_mismatch")),
            "attachment.has_executable_indicator": bool(att_exec_magic or att_exec_ext),
            "attachment.has_macro_indicator": att_macro if from_bytes else None,
            "attachment.has_suspicious_archive_or_active": bool(att_zip_risky or att_pdf_active or att_html_susp) if from_bytes else None,
            "attachment.risk_flags": flags,
            "attachment.has_yara_match": att_has_yara,
            "attachment.yara_status": att_yara_status,
            "attachment.yara_rule_ids": att_yara_rule_ids,
            "attachment.yara_max_severity": att_yara_max_sev,
        }
        att_prov: dict[str, dict[str, Any]] = {}
        for k in att_fields:
            if k.startswith("attachment.yara") or k == "attachment.has_yara_match":
                att_prov[k] = {
                    "source_module": 8,
                    "location": att_label,
                    "trust_level": "derived" if att_yara_from_persisted else ("structural" if att_yara_status in {"MATCHED", "NO_MATCH"} else "incomplete"),
                    "verification_status": "reported" if att_yara_from_persisted else ("verified" if att_yara_status in {"MATCHED", "NO_MATCH"} else "incomplete"),
                    "execution_status": att_yara_status,
                    "target": att_label,
                    "attachment_sha256": sha256,
                    "backend": yara_backend,
                    "rule_version": None,
                }
            else:
                att_prov[k] = {
                    "source_module": 7,
                    "location": att_label,
                    "trust_level": "structural" if from_bytes else "incomplete",
                    "verification_status": "verified" if from_bytes else "incomplete",
                    "execution_status": "COMPLETED" if from_bytes else "INCOMPLETE",
                    "target": att_label,
                    "attachment_sha256": sha256,
                    "backend": "static_in_memory",
                    "rule_version": None,
                }

        bundle.attachments.append(
            AttachmentEvidenceContext(
                target_id=f"attachment:{idx}",
                filename=fname,
                sha256=sha256,
                fields=att_fields,
                provenance=att_prov,
            )
        )

    att_meta = dict(
        source_module=7,
        location="email.attachments",
        trust_level="incomplete" if has_metadata_only else "structural",
        verification_status="incomplete" if has_metadata_only else "verified",
        execution_status="INCOMPLETE" if has_metadata_only else "COMPLETED",
        target="attachments",
    )
    bundle.set_field("attachments.attachment_count", int(att_dict.get("attachment_count") or len(attachments)), **att_meta)
    bundle.set_field("attachments.suspicious_count", int(att_dict.get("suspicious_count") or 0), **att_meta)
    # If all attachments are metadata-only, byte-dependent counts are incomplete (None), not benign 0
    all_meta_only = bool(attachments) and all(not a.get("inspected_from_bytes", True) for a in attachments)
    bundle.set_field(
        "attachments.mismatch_count",
        None if all_meta_only else int(att_dict.get("mismatch_count") or 0),
        **att_meta,
    )
    bundle.set_field("attachments.double_extension_count", int(att_dict.get("double_extension_count") or 0), **att_meta)
    bundle.set_field(
        "attachments.macro_count",
        None if all_meta_only else int(att_dict.get("macro_count") or 0),
        **att_meta,
    )
    bundle.set_field(
        "attachments.zip_bomb_count",
        None if all_meta_only else int(att_dict.get("zip_bomb_count") or 0),
        **att_meta,
    )
    bundle.set_field("attachments.has_rtl_override", has_rtl, **att_meta)
    bundle.set_field("attachments.has_executable_magic", None if all_meta_only else has_exec_magic, **att_meta)
    bundle.set_field("attachments.has_executable_extension", has_exec_ext, **att_meta)
    bundle.set_field("attachments.has_dde", None if all_meta_only else has_dde, **att_meta)
    bundle.set_field("attachments.has_zip_risky_files", None if all_meta_only else has_zip_risky, **att_meta)
    bundle.set_field("attachments.has_encrypted_zip", None if all_meta_only else has_encrypted_zip, **att_meta)
    bundle.set_field("attachments.has_pdf_active_content", None if all_meta_only else has_pdf_active, **att_meta)
    bundle.set_field("attachments.has_html_suspicious_content", None if all_meta_only else has_html_suspicious, **att_meta)
    bundle.set_field("attachments.has_metadata_only", has_metadata_only, **att_meta)
    bundle.set_field("attachments.risk_flags", all_att_flags, **att_meta)
    bundle.set_field("attachments.filenames", filenames, **att_meta)


def normalize_evidence(
    *,
    parsed_email: ParsedEmail | dict[str, Any] | None = None,
    auth_result: AuthAnalysisResult | dict[str, Any] | None = None,
    url_result: UrlAnalysisResult | dict[str, Any] | None = None,
    attachment_result: AttachmentInspectionResult | dict[str, Any] | None = None,
    yara_report: YaraScanReport | dict[str, Any] | None = None,
    persisted_yara_findings: list[dict[str, Any]] | None = None,
) -> NormalizedEvidence:
    """Normalize real outputs from Modules 02, 05, 06, 07, and 08 into a unified bundle."""
    bundle = NormalizedEvidence()
    _normalize_headers(bundle, _as_dict(parsed_email))
    _normalize_auth(bundle, _as_dict(auth_result))
    _normalize_urls(bundle, _as_dict(url_result))
    _normalize_yara_and_attachments(
        bundle,
        _as_dict(attachment_result),
        _as_dict(yara_report),
        persisted_yara_findings=persisted_yara_findings,
    )
    return bundle
