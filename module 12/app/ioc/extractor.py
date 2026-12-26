"""Centralized IOC extractor reusing outputs from Modules 02, 05, 06, 07, 08, and 09."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any

from app.ioc.exceptions import IOCValidationError
from app.ioc.models import (
    IOCExtractionReport,
    IOCObservation,
    NormalizedIndicator,
    stable_occurrence_id,
)
from app.ioc.normalizer import IOCNormalizer, detect_ip_type


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _to_dict(obj: Any) -> dict[str, Any] | None:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        res = to_dict()
        return res if isinstance(res, dict) else None
    return None


class IOCExtractor:
    """Extracts normalized, provenance-rich IOC observations from existing PhishTriage outputs.

    Design guarantees:
    - Never re-runs YARA or duplicates existing analyzers.
    - Never fetches URLs or executes attachments.
    - Never invents indicators absent from parsed headers, analyzer outputs, or persisted findings.
    - Clearly distinguishes live extraction from historical metadata-only extraction.
    """

    def __init__(self, normalizer: IOCNormalizer | None = None) -> None:
        self._normalizer = normalizer or IOCNormalizer()

    def extract_from_email(
        self,
        *,
        parsed_email: Any,
        auth_result: Any = None,
        url_result: Any = None,
        attachment_result: Any = None,
        yara_report: Any = None,
        rule_report: Any = None,
        persisted_yara_findings: list[dict[str, Any]] | None = None,
        persisted_rule_findings: list[dict[str, Any]] | None = None,
        case_id: int | None = None,
        provenance: str = "live_extraction",
        observed_at: str | None = None,
    ) -> IOCExtractionReport:
        """Extract all supported indicators from precomputed analyzer outputs."""
        ts = observed_at or _utc_now_iso()
        warnings: list[str] = []
        observations: list[IOCObservation] = []
        seen_occ_ids: set[str] = set()
        indicators_by_id: dict[str, NormalizedIndicator] = {}

        def add_obs(
            ioc_type: str,
            raw_value: Any,
            *,
            source_module: str,
            source_analyzer: str,
            evidence_location: str,
            target_id: str | None = None,
            related_finding_id: str | None = None,
            trust_level: str = "reported",
            verification_status: str = "not_verified",
            classification: str = "observed",
            obs_provenance: str | None = None,
            extra_tags: list[str] | None = None,
            extra_warnings: list[str] | None = None,
            overlap_note: str | None = None,
        ) -> None:
            if not isinstance(raw_value, str) or not raw_value.strip():
                return
            try:
                norm = self._normalizer.normalize(ioc_type, raw_value)
            except IOCValidationError:
                return

            occ_id = stable_occurrence_id(
                ioc_id=norm.ioc_id,
                case_id=case_id,
                source_module=source_module,
                source_analyzer=source_analyzer,
                evidence_location=evidence_location,
                target_id=target_id,
                related_finding_id=related_finding_id,
            )
            if occ_id in seen_occ_ids:
                return
            seen_occ_ids.add(occ_id)

            indicators_by_id.setdefault(norm.ioc_id, norm)
            tags = list(norm.tags)
            for t in extra_tags or []:
                if t not in tags:
                    tags.append(t)
            item_warnings = list(norm.warnings)
            for w in extra_warnings or []:
                if w not in item_warnings:
                    item_warnings.append(w)

            observations.append(
                IOCObservation(
                    occurrence_id=occ_id,
                    ioc_id=norm.ioc_id,
                    indicator_type=norm.indicator_type,
                    canonical_value=norm.canonical_value,
                    display_value=norm.display_value,
                    original_value=norm.original_value,
                    source_module=source_module,
                    source_analyzer=source_analyzer,
                    evidence_location=evidence_location,
                    target_id=target_id,
                    related_finding_id=related_finding_id,
                    observed_at=ts,
                    provenance=obs_provenance or provenance,
                    trust_level=trust_level,
                    verification_status=verification_status,
                    classification=classification,
                    ip_classification=norm.ip_classification,
                    is_internal_or_special=norm.is_internal_or_special,
                    is_common_infrastructure=norm.is_common_infrastructure,
                    tags=tags,
                    warnings=item_warnings,
                    overlap_note=overlap_note,
                )
            )

        def add_ip_or_domain(raw: Any, **kwargs: Any) -> None:
            if not isinstance(raw, str) or not raw.strip():
                return
            text = raw.strip()
            try:
                ip_type = detect_ip_type(text)
            except IOCValidationError:
                add_obs("domain", text, **kwargs)
            else:
                add_obs(ip_type, text, **kwargs)

        # --------------------------------------------------------------
        # Module 02 — Email Parser
        # --------------------------------------------------------------
        parsed_dict = _to_dict(parsed_email)
        if parsed_dict is not None:
            headers = parsed_dict.get("headers") or {}
            if isinstance(headers, dict):
                self._extract_header_address(
                    headers.get("sender"),
                    "headers.from",
                    add_obs,
                    trust_level="untrusted",
                    tags=["header_from"],
                )
                self._extract_header_address(
                    headers.get("envelope_sender"),
                    "headers.sender",
                    add_obs,
                    trust_level="reported",
                    tags=["header_sender"],
                )
                self._extract_header_address(
                    headers.get("return_path"),
                    "headers.return_path",
                    add_obs,
                    trust_level="reported",
                    tags=["return_path"],
                )
                reply_to = headers.get("reply_to") or []
                if isinstance(reply_to, list):
                    for idx, entry in enumerate(reply_to):
                        self._extract_header_address(
                            entry,
                            f"headers.reply_to[{idx}]",
                            add_obs,
                            trust_level="untrusted",
                            tags=["reply_to"],
                        )

            delivery = parsed_dict.get("delivery_path") or {}
            if isinstance(delivery, dict):
                origin_ip = delivery.get("origin_ip")
                if isinstance(origin_ip, str) and origin_ip.strip():
                    add_ip_or_domain(
                        origin_ip,
                        source_module="parser",
                        source_analyzer="module_02_email_parser",
                        evidence_location="delivery_path.origin_ip",
                        trust_level="reported",
                        verification_status="not_verified",
                        extra_tags=["origin_ip", "received_hop"],
                    )
                hops = delivery.get("hops") or []
                if isinstance(hops, list):
                    for hop in hops:
                        if not isinstance(hop, dict):
                            continue
                        hop_idx = hop.get("hop_index", 0)
                        for ip_key in ("from_ip", "by_ip"):
                            ip_val = hop.get(ip_key)
                            if isinstance(ip_val, str) and ip_val.strip():
                                add_ip_or_domain(
                                    ip_val,
                                    source_module="parser",
                                    source_analyzer="module_02_email_parser",
                                    evidence_location=f"delivery_path.hops[{hop_idx}].{ip_key}",
                                    target_id=f"hop_{hop_idx}",
                                    trust_level="reported",
                                    verification_status="not_verified",
                                    extra_tags=["received_hop"],
                                )
                        for host_key in ("from_host", "by_host", "helo"):
                            host_val = hop.get(host_key)
                            if isinstance(host_val, str) and host_val.strip():
                                add_ip_or_domain(
                                    host_val,
                                    source_module="parser",
                                    source_analyzer="module_02_email_parser",
                                    evidence_location=f"delivery_path.hops[{hop_idx}].{host_key}",
                                    target_id=f"hop_{hop_idx}",
                                    trust_level="reported",
                                    verification_status="not_verified",
                                    extra_tags=["received_relay", host_key],
                                )

            # Parsed attachment metadata (contextual validated hashes)
            attachments = parsed_dict.get("attachments") or []
            if isinstance(attachments, list):
                for idx, att in enumerate(attachments):
                    if not isinstance(att, dict):
                        continue
                    fname = att.get("filename") or f"attachment_{idx}"
                    target_ref = f"attachment:{idx}:{fname}"
                    att_prov = (
                        "historical_case_metadata"
                        if provenance == "historical_case_metadata"
                        else provenance
                    )
                    if isinstance(att.get("sha256"), str) and att["sha256"].strip():
                        add_obs(
                            "sha256",
                            att["sha256"],
                            source_module="parser",
                            source_analyzer="module_02_email_parser",
                            evidence_location=f"attachments[{idx}].sha256",
                            target_id=target_ref,
                            trust_level="structural",
                            verification_status="verified",
                            obs_provenance=att_prov,
                            extra_tags=["attachment_hash"],
                        )
                    if isinstance(att.get("md5"), str) and att["md5"].strip():
                        add_obs(
                            "md5",
                            att["md5"],
                            source_module="parser",
                            source_analyzer="module_02_email_parser",
                            evidence_location=f"attachments[{idx}].md5",
                            target_id=target_ref,
                            trust_level="structural",
                            verification_status="verified",
                            obs_provenance=att_prov,
                            extra_tags=["attachment_hash"],
                        )
        else:
            warnings.append("Parsed email object unavailable; Module 02 indicators skipped.")

        # --------------------------------------------------------------
        # Module 05 — Email Authentication
        # --------------------------------------------------------------
        auth_dict = _to_dict(auth_result)
        if auth_dict is not None:
            ind_verified = bool(auth_dict.get("independent_verification", False))
            auth_trust = "verified" if ind_verified else "reported"
            auth_verif = "verified" if ind_verified else "not_verified"

            spf = auth_dict.get("spf") or {}
            if isinstance(spf, dict):
                if spf.get("authenticated_domain"):
                    add_obs(
                        "domain",
                        spf["authenticated_domain"],
                        source_module="email_auth",
                        source_analyzer="module_05_auth",
                        evidence_location="auth.spf.authenticated_domain",
                        trust_level=auth_trust,
                        verification_status=auth_verif,
                        extra_tags=["spf_identity"],
                    )
                if spf.get("envelope_from"):
                    env_from = str(spf["envelope_from"])
                    if "@" in env_from:
                        add_obs(
                            "email",
                            env_from,
                            source_module="email_auth",
                            source_analyzer="module_05_auth",
                            evidence_location="auth.spf.envelope_from",
                            trust_level=auth_trust,
                            verification_status=auth_verif,
                            extra_tags=["spf_envelope_from"],
                        )
                    else:
                        add_obs(
                            "domain",
                            env_from,
                            source_module="email_auth",
                            source_analyzer="module_05_auth",
                            evidence_location="auth.spf.envelope_from",
                            trust_level=auth_trust,
                            verification_status=auth_verif,
                            extra_tags=["spf_envelope_domain"],
                        )
                if spf.get("client_ip"):
                    add_ip_or_domain(
                        spf["client_ip"],
                        source_module="email_auth",
                        source_analyzer="module_05_auth",
                        evidence_location="auth.spf.client_ip",
                        trust_level=auth_trust,
                        verification_status=auth_verif,
                        extra_tags=["spf_client_ip"],
                    )
                if spf.get("helo_domain"):
                    add_ip_or_domain(
                        spf["helo_domain"],
                        source_module="email_auth",
                        source_analyzer="module_05_auth",
                        evidence_location="auth.spf.helo_domain",
                        trust_level=auth_trust,
                        verification_status=auth_verif,
                        extra_tags=["spf_helo"],
                    )

            dkim = auth_dict.get("dkim") or {}
            if isinstance(dkim, dict):
                signing_domains = dkim.get("signing_domains") or []
                if isinstance(signing_domains, list):
                    for idx, dom in enumerate(signing_domains):
                        add_obs(
                            "domain",
                            dom,
                            source_module="email_auth",
                            source_analyzer="module_05_auth",
                            evidence_location=f"auth.dkim.signing_domains[{idx}]",
                            trust_level=auth_trust,
                            verification_status=auth_verif,
                            extra_tags=["dkim_signing_domain"],
                        )

            dmarc = auth_dict.get("dmarc") or {}
            if isinstance(dmarc, dict) and dmarc.get("header_from_domain"):
                add_obs(
                    "domain",
                    dmarc["header_from_domain"],
                    source_module="email_auth",
                    source_analyzer="module_05_auth",
                    evidence_location="auth.dmarc.header_from_domain",
                    trust_level=auth_trust,
                    verification_status=auth_verif,
                    extra_tags=["dmarc_header_from"],
                )

            if auth_dict.get("envelope_from_domain"):
                add_obs(
                    "domain",
                    auth_dict["envelope_from_domain"],
                    source_module="email_auth",
                    source_analyzer="module_05_auth",
                    evidence_location="auth.envelope_from_domain",
                    trust_level=auth_trust,
                    verification_status=auth_verif,
                    extra_tags=["auth_envelope_domain"],
                )
        elif auth_result is None:
            warnings.append("Authentication analysis unavailable; Module 05 indicators skipped.")

        # --------------------------------------------------------------
        # Module 06 — URL Analysis
        # --------------------------------------------------------------
        url_dict = _to_dict(url_result)
        if url_dict is not None:
            urls = url_dict.get("urls") or []
            if isinstance(urls, list):
                for entry in urls:
                    if not isinstance(entry, dict):
                        continue
                    idx = entry.get("index", 0)
                    risk_level = str(entry.get("risk_level") or "INFO").upper()
                    is_suspicious = risk_level in {"MEDIUM", "HIGH", "CRITICAL"}
                    u_class = "suspicious" if is_suspicious else "observed"
                    u_tags = ["url_extracted"]
                    if is_suspicious:
                        u_tags.append("url_suspicious")
                    if entry.get("anchor_mismatch"):
                        u_tags.append("anchor_mismatch")
                    if entry.get("is_shortener"):
                        u_tags.append("url_shortener")
                    if entry.get("is_punycode"):
                        u_tags.append("punycode")
                    target_ref = f"url:{idx}"

                    primary_url = entry.get("defanged_url") or entry.get("original_defanged_url")
                    if isinstance(primary_url, str) and primary_url.strip():
                        add_obs(
                            "url",
                            primary_url,
                            source_module="url_analyzer",
                            source_analyzer="module_06_url_analysis",
                            evidence_location=f"urls[{idx}].defanged_url",
                            target_id=target_ref,
                            trust_level="derived",
                            verification_status="verified",
                            classification=u_class,
                            extra_tags=u_tags,
                        )

                    orig_url = entry.get("original_defanged_url")
                    if isinstance(orig_url, str) and orig_url.strip() and orig_url != primary_url:
                        add_obs(
                            "url",
                            orig_url,
                            source_module="url_analyzer",
                            source_analyzer="module_06_url_analysis",
                            evidence_location=f"urls[{idx}].original_defanged_url",
                            target_id=target_ref,
                            trust_level="derived",
                            verification_status="verified",
                            classification=u_class,
                            extra_tags=u_tags + ["redirect_source"],
                        )

                    chain = entry.get("unwrapped_chain") or []
                    if isinstance(chain, list):
                        for c_idx, hop_url in enumerate(chain):
                            if isinstance(hop_url, str) and hop_url.strip():
                                add_obs(
                                    "url",
                                    hop_url,
                                    source_module="url_analyzer",
                                    source_analyzer="module_06_url_analysis",
                                    evidence_location=f"urls[{idx}].unwrapped_chain[{c_idx}]",
                                    target_id=target_ref,
                                    trust_level="derived",
                                    verification_status="verified",
                                    classification=u_class,
                                    extra_tags=u_tags + ["redirect_destination"],
                                )

                    host = entry.get("defanged_host")
                    if isinstance(host, str) and host.strip():
                        host_type = str(entry.get("host_type") or "").lower()
                        extra_host_tags = list(u_tags) + ["url_host"]
                        if host_type in {"ip_v4", "ip_v6"} or entry.get("is_ip_host"):
                            extra_host_tags.append("ip_url_host")
                            add_ip_or_domain(
                                host,
                                source_module="url_analyzer",
                                source_analyzer="module_06_url_analysis",
                                evidence_location=f"urls[{idx}].host",
                                target_id=target_ref,
                                trust_level="derived",
                                verification_status="verified",
                                classification=u_class,
                                extra_tags=extra_host_tags,
                            )
                        else:
                            add_obs(
                                "domain",
                                host,
                                source_module="url_analyzer",
                                source_analyzer="module_06_url_analysis",
                                evidence_location=f"urls[{idx}].host",
                                target_id=target_ref,
                                trust_level="derived",
                                verification_status="verified",
                                classification=u_class,
                                extra_tags=extra_host_tags,
                            )
        elif url_result is None:
            warnings.append("URL analysis unavailable; Module 06 indicators skipped.")

        # --------------------------------------------------------------
        # Module 07 — Attachment Inspection
        # --------------------------------------------------------------
        att_dict = _to_dict(attachment_result)
        if att_dict is not None:
            att_list = att_dict.get("attachments") or []
            if isinstance(att_list, list):
                for entry in att_list:
                    if not isinstance(entry, dict):
                        continue
                    idx = entry.get("index", 0)
                    fname = entry.get("filename") or f"attachment_{idx}"
                    target_ref = f"attachment:{idx}:{fname}"
                    from_bytes = bool(entry.get("inspected_from_bytes", True))
                    risk_level = str(entry.get("risk_level") or "INFO").upper()
                    is_suspicious = risk_level in {"MEDIUM", "HIGH", "CRITICAL"}
                    a_class = "suspicious" if is_suspicious else "observed"
                    a_tags = ["attachment_hash"]
                    if is_suspicious:
                        a_tags.append("attachment_suspicious")
                    if not from_bytes:
                        a_tags.append("historical_metadata_only")
                    att_prov = provenance if from_bytes else "historical_case_metadata"
                    att_extra_warnings = (
                        []
                        if from_bytes
                        else ["Raw attachment bytes unavailable; hash reused from stored metadata without rescanning."]
                    )

                    if isinstance(entry.get("sha256"), str) and entry["sha256"].strip():
                        add_obs(
                            "sha256",
                            entry["sha256"],
                            source_module="attachment_inspector",
                            source_analyzer="module_07_attachment_inspection",
                            evidence_location=f"attachments[{idx}].sha256",
                            target_id=target_ref,
                            trust_level="structural" if from_bytes else "historical",
                            verification_status="verified" if from_bytes else "incomplete",
                            classification=a_class,
                            obs_provenance=att_prov,
                            extra_tags=a_tags,
                            extra_warnings=att_extra_warnings,
                        )
                    if isinstance(entry.get("md5"), str) and entry["md5"].strip():
                        add_obs(
                            "md5",
                            entry["md5"],
                            source_module="attachment_inspector",
                            source_analyzer="module_07_attachment_inspection",
                            evidence_location=f"attachments[{idx}].md5",
                            target_id=target_ref,
                            trust_level="structural" if from_bytes else "historical",
                            verification_status="verified" if from_bytes else "incomplete",
                            classification=a_class,
                            obs_provenance=att_prov,
                            extra_tags=a_tags,
                            extra_warnings=att_extra_warnings,
                        )
                    if isinstance(entry.get("sha1"), str) and entry["sha1"].strip():
                        add_obs(
                            "sha1",
                            entry["sha1"],
                            source_module="attachment_inspector",
                            source_analyzer="module_07_attachment_inspection",
                            evidence_location=f"attachments[{idx}].sha1",
                            target_id=target_ref,
                            trust_level="structural" if from_bytes else "historical",
                            verification_status="verified" if from_bytes else "incomplete",
                            classification=a_class,
                            obs_provenance=att_prov,
                            extra_tags=a_tags,
                            extra_warnings=att_extra_warnings,
                        )
        elif attachment_result is None:
            warnings.append("Attachment inspection unavailable; Module 07 indicators skipped.")

        # --------------------------------------------------------------
        # Module 08 — Native YARA Detection
        # --------------------------------------------------------------
        yara_dict = _to_dict(yara_report)
        if yara_dict is not None:
            yara_status = str(yara_dict.get("status") or "").upper()
            if not yara_dict.get("yara_available", True) or yara_status == "UNAVAILABLE":
                warnings.append("YARA engine unavailable during IOC extraction; no YARA IOCs assumed.")
            elif yara_status == "SKIPPED":
                warnings.append("YARA scan was skipped; preserving skipped state without inventing IOCs.")
            matches = yara_dict.get("matches") or []
            if isinstance(matches, list):
                for m_idx, match in enumerate(matches):
                    if not isinstance(match, dict):
                        continue
                    att_sha = match.get("attachment_sha256")
                    rule_id = match.get("rule_id")
                    target_id = match.get("target_id") or f"yara_match:{m_idx}"
                    if isinstance(att_sha, str) and att_sha.strip():
                        add_obs(
                            "sha256",
                            att_sha,
                            source_module="yara_engine",
                            source_analyzer="module_08_yara",
                            evidence_location=f"yara.matches[{m_idx}].attachment_sha256",
                            target_id=str(target_id),
                            related_finding_id=str(rule_id) if rule_id else None,
                            trust_level="verified",
                            verification_status="verified",
                            classification="suspicious",
                            extra_tags=["yara_matched", f"yara_rule:{rule_id}"] if rule_id else ["yara_matched"],
                            overlap_note="Shares attachment SHA-256 evidence with Module 08 YARA finding.",
                        )
        if persisted_yara_findings:
            for pf in persisted_yara_findings:
                ev = pf.get("evidence") if isinstance(pf, dict) else None
                if not isinstance(ev, dict):
                    continue
                att_sha = ev.get("attachment_sha256")
                rule_id = ev.get("rule_id")
                if isinstance(att_sha, str) and att_sha.strip():
                    add_obs(
                        "sha256",
                        att_sha,
                        source_module="yara_engine",
                        source_analyzer="module_08_yara_persisted",
                        evidence_location="persisted_yara_findings.attachment_sha256",
                        target_id=str(ev.get("target_id") or "persisted_yara"),
                        related_finding_id=str(rule_id) if rule_id else None,
                        trust_level="historical",
                        verification_status="verified",
                        classification="suspicious",
                        obs_provenance="historical_persisted_finding",
                        extra_tags=["yara_matched", "historical_finding"],
                        overlap_note="Reused from persisted Module 08 YARA finding (attachment not rescanned).",
                    )

        # --------------------------------------------------------------
        # Module 09 — Explainable Detection Rule Engine
        # --------------------------------------------------------------
        rule_findings_list: list[dict[str, Any]] = []
        rule_dict = _to_dict(rule_report)
        if rule_dict is not None:
            for rf in rule_dict.get("findings") or []:
                rf_d = _to_dict(rf)
                if rf_d is not None:
                    rule_findings_list.append(rf_d)
        if persisted_rule_findings:
            for pf in persisted_rule_findings:
                if isinstance(pf, dict):
                    ev = pf.get("evidence")
                    if isinstance(ev, dict) and ev.get("finding_id"):
                        rule_findings_list.append(ev)

        for rf in rule_findings_list:
            finding_id = rf.get("finding_id")
            rule_id = rf.get("rule_id")
            trust = str(rf.get("evidence_trust_level") or "derived")
            verif = str(rf.get("verification_status") or "not_verified")
            overlap_note = rf.get("overlap_note") or (
                f"Correlated with Module 09 finding {finding_id} ({rule_id}); do not double-count in risk scoring."
            )
            severity = str(rf.get("severity") or "INFO").upper()
            cls_label = "suspicious" if severity in {"MEDIUM", "HIGH", "CRITICAL"} else "observed"

            for ev_item in rf.get("supporting_evidence") or []:
                if not isinstance(ev_item, dict):
                    continue
                att_sha = ev_item.get("attachment_sha256")
                if isinstance(att_sha, str) and att_sha.strip():
                    add_obs(
                        "sha256",
                        att_sha,
                        source_module="rule_engine",
                        source_analyzer="module_09_rule_engine",
                        evidence_location=f"rule_finding.{rule_id}.{ev_item.get('field', 'attachment_sha256')}",
                        target_id=str(ev_item.get("target") or rf.get("affected_target") or "email"),
                        related_finding_id=str(finding_id) if finding_id else None,
                        trust_level=trust,
                        verification_status=verif,
                        classification=cls_label,
                        extra_tags=["rule_evidence", f"rule:{rule_id}"] if rule_id else ["rule_evidence"],
                        overlap_note=overlap_note,
                    )

        counts = Counter(ind.indicator_type for ind in indicators_by_id.values())
        return IOCExtractionReport(
            mode="offline",
            provenance=provenance,
            total_observations=len(observations),
            unique_indicator_count=len(indicators_by_id),
            counts_by_type=dict(sorted(counts.items())),
            indicators=list(indicators_by_id.values()),
            observations=observations,
            warnings=warnings,
            risk_score=None,
            threat_class=None,
        )

    @staticmethod
    def _extract_header_address(
        addr_obj: Any,
        location: str,
        add_obs: Any,
        *,
        trust_level: str,
        tags: list[str],
    ) -> None:
        if not isinstance(addr_obj, dict):
            return
        address = addr_obj.get("address")
        if isinstance(address, str) and address.strip():
            add_obs(
                "email",
                address,
                source_module="parser",
                source_analyzer="module_02_email_parser",
                evidence_location=location,
                trust_level=trust_level,
                verification_status="not_verified",
                extra_tags=tags,
            )
        domain = addr_obj.get("domain")
        if isinstance(domain, str) and domain.strip():
            add_obs(
                "domain",
                domain,
                source_module="parser",
                source_analyzer="module_02_email_parser",
                evidence_location=f"{location}.domain",
                trust_level=trust_level,
                verification_status="not_verified",
                extra_tags=tags + ["header_domain"],
            )
