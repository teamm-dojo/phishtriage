"""Deterministic, explainable Risk Scoring Engine for PhishTriage (Module 11).

Consumes upstream evidence from Modules 02, 05, 06, 07, 08, 09 (Rule Engine), and
Module 10 (IOC Extraction, Threat Feeds, and Cross-Case Correlation) to compute:
- A bounded 0-100 risk score via capped additive category scoring
- A risk band: Benign (<20), Low (20-39), Suspicious (40-69), High (>=70)
- A threat class: BEC, credential_phish, malware (plus benign / suspicious)
- A corroboration-driven confidence level: low, medium, high

Strictly offline: never executes attachments, never fetches URLs, never makes DNS/network calls.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from app.attachments import AttachmentInspector
from app.auth import analyze_email_auth
from app.detection import RuleEngine, YaraEngine
from app.ioc import IOCExtractor
from app.parser import parse_email
from app.parser.models import ParsedEmail
from app.scoring.exceptions import ScoringValidationError
from app.scoring.models import (
    ENGINE_VERSION,
    SCORE_CATEGORIES,
    THREAT_CLASS_LABELS,
    CategoryScore,
    RiskAssessment,
    ScoringConfig,
    ScoringContribution,
    classify_risk_band,
)
from app.urls import analyze_email_urls

# Deterministic rule -> threat class affinities
_MALWARE_RULE_AFFINITY: dict[str, float] = {
    "ATT_001": 30.0,
    "ATT_002": 25.0,
    "ATT_003": 40.0,
    "ATT_004": 35.0,
    "ATT_005": 25.0,
    "YARA_002": 25.0,
    "COMP_003": 35.0,
}

_CREDENTIAL_PHISH_RULE_AFFINITY: dict[str, float] = {
    "URL_001": 20.0,
    "URL_002": 25.0,
    "URL_003": 30.0,
    "URL_004": 10.0,
    "URL_005": 30.0,
    "COMP_002": 35.0,
    "YARA_001": 20.0,
    "HDR_001": 10.0,
    "HDR_002": 10.0,
    "AUTH_001": 10.0,
    "AUTH_002": 10.0,
    "AUTH_003": 10.0,
    "AUTH_004": 10.0,
    "AUTH_005": 10.0,
    "COMP_001": 15.0,
}

_BEC_RULE_AFFINITY: dict[str, float] = {
    "HDR_001": 25.0,
    "HDR_002": 10.0,
    "AUTH_001": 8.0,
    "AUTH_002": 8.0,
    "AUTH_003": 8.0,
    "AUTH_004": 8.0,
    "AUTH_005": 8.0,
    "COMP_001": 15.0,
}

_BEC_CONTEXT_RE = re.compile(
    r"\b("
    r"wire\s+transfer|ach|remittance|bank\s+details|routing\s+number|"
    r"invoice|urgent\s+payment|gift\s+card|confidential|board\s+meeting|"
    r"cfo|ceo|chief\s+executive|controller|vendor\s+billing|bank\s+account"
    r")\b",
    re.IGNORECASE,
)

_CREDENTIAL_CONTEXT_RE = re.compile(
    r"\b("
    r"password|re-?verification|verify\s+your\s+(?:account|mailbox|identity)|"
    r"login|sign\s+in|sso|oauth|payroll|suspended|unlock\s+account|credentials"
    r")\b",
    re.IGNORECASE,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _as_dict(obj: Any) -> dict[str, Any] | None:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        res = obj.to_dict()
        return res if isinstance(res, dict) else None
    return None


def _extract_email_text_context(parsed_dict: dict[str, Any] | None) -> str:
    """Safely collect bounded lowercase subject and body text for threat-class context."""
    if not isinstance(parsed_dict, dict):
        return ""
    parts: list[str] = []
    headers = parsed_dict.get("headers") or {}
    subj = headers.get("subject")
    if isinstance(subj, str) and subj.strip():
        parts.append(subj[:512])
    body = parsed_dict.get("body") or {}
    for key in ("plain_text", "html_text"):
        val = body.get(key)
        if isinstance(val, str) and val.strip():
            parts.append(val[:4000])
    return "\n".join(parts)


def _extract_ioc_items(
    *,
    ioc_records: list[Any] | None = None,
    ioc_report: Any | None = None,
    feed_matches: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Normalize Module 10 IOC records or live extraction payloads into uniform dicts."""
    items_by_id: dict[str, dict[str, Any]] = {}

    if ioc_records:
        for rec in ioc_records:
            d = _as_dict(rec)
            if not d or not d.get("ioc_id"):
                continue
            iid = str(d["ioc_id"])
            items_by_id[iid] = d

    rep_dict = _as_dict(ioc_report)
    if rep_dict:
        # Handle either IOCExtractionReport.to_dict() or IOCService.extract_and_optionally_persist()
        f_matches = feed_matches
        if f_matches is None and isinstance(rep_dict.get("feed_matches"), dict):
            f_matches = rep_dict["feed_matches"]
        for ind in rep_dict.get("indicators") or []:
            d = _as_dict(ind)
            if not d or not d.get("ioc_id"):
                continue
            iid = str(d["ioc_id"])
            if iid in items_by_id:
                continue
            fm_entry = (f_matches or {}).get(iid) if isinstance(f_matches, dict) else None
            fm_status = "no_match"
            fm_list: list[dict[str, Any]] = []
            if isinstance(fm_entry, dict):
                fm_status = str(fm_entry.get("status") or "no_match")
                fm_list = list(fm_entry.get("matches") or [])
            items_by_id[iid] = {
                "ioc_id": iid,
                "indicator_type": d.get("indicator_type", ""),
                "canonical_value": d.get("canonical_value", ""),
                "display_value": d.get("display_value", d.get("canonical_value", "")),
                "distinct_case_count": int(d.get("distinct_case_count") or 1),
                "significance": d.get("significance", "informational"),
                "feed_match_status": fm_status,
                "feed_matches": fm_list,
                "is_internal_or_special": bool(d.get("is_internal_or_special", False)),
                "is_common_infrastructure": bool(d.get("is_common_infrastructure", False)),
                "classification": d.get("classification", "observed"),
            }

    return [items_by_id[k] for k in sorted(items_by_id)]


class RiskScoringEngine:
    """Deterministic, explainable Module 11 Risk Scoring Engine."""

    def __init__(self, config: ScoringConfig | None = None) -> None:
        self._config = config or ScoringConfig()

    @property
    def config(self) -> ScoringConfig:
        return self._config

    def score_from_reports(
        self,
        *,
        rule_report: Any | None = None,
        ioc_records: list[Any] | None = None,
        ioc_report: Any | None = None,
        feed_matches: dict[str, Any] | None = None,
        parsed_email: ParsedEmail | dict[str, Any] | None = None,
        auth_result: Any | None = None,
        url_result: Any | None = None,
        attachment_result: Any | None = None,
        yara_report: Any | None = None,
    ) -> RiskAssessment:
        """Compute a deterministic 0-100 RiskAssessment from Module 09 & 10 outputs."""
        rule_dict = _as_dict(rule_report)
        parsed_dict = _as_dict(parsed_email)
        auth_dict = _as_dict(auth_result)
        url_dict = _as_dict(url_result)
        att_dict = _as_dict(attachment_result)
        yara_dict = _as_dict(yara_report)

        if (
            rule_dict is None
            and not ioc_records
            and ioc_report is None
            and yara_dict is None
        ):
            raise ScoringValidationError(
                "At least one of rule_report, ioc_records, ioc_report, or yara_report is required."
            )

        warnings: list[str] = []
        contributions: list[ScoringContribution] = []
        seen_finding_keys: set[tuple[str, str]] = set()
        seen_finding_ids: set[str] = set()
        dedup_counts: dict[str, int] = {cat: 0 for cat in SCORE_CATEGORIES}

        matched_rule_ids: set[str] = set()
        corroborating_domains: set[str] = set()
        has_composite = False
        has_malformed_headers = False
        has_conflicting_evidence = False

        # 1. Process Module 09 Rule Engine findings
        raw_findings = list((rule_dict or {}).get("findings") or [])
        for f in raw_findings:
            fd = _as_dict(f)
            if not fd:
                continue
            rule_id = str(fd.get("rule_id") or "UNKNOWN_RULE")
            finding_id = str(fd.get("finding_id") or rule_id)
            target = str(fd.get("affected_target") or "email")
            cat = str(fd.get("category") or "headers").lower()
            if cat not in SCORE_CATEGORIES or cat == "ioc_intelligence":
                cat = "headers"

            dedup_key = (rule_id, target)
            if finding_id in seen_finding_ids or dedup_key in seen_finding_keys:
                dedup_counts[cat] = dedup_counts.get(cat, 0) + 1
                contributions.append(
                    ScoringContribution(
                        signal_id=rule_id,
                        source_module="rule_engine",
                        category=cat,
                        title=str(fd.get("rule_name") or rule_id),
                        severity=str(fd.get("severity") or "INFO"),
                        raw_weight=float(fd.get("weight") or 0.0),
                        effective_weight=0.0,
                        affected_target=target,
                        reason="Duplicate finding for same rule and target; excluded from additive score.",
                        mitre_attack=list(fd.get("mitre_attack") or []),
                        overlap_note=fd.get("overlap_note"),
                        deduplicated=True,
                    )
                )
                continue

            seen_finding_ids.add(finding_id)
            seen_finding_keys.add(dedup_key)
            matched_rule_ids.add(rule_id)

            weight = max(0.0, float(fd.get("weight") or 0.0))
            contributions.append(
                ScoringContribution(
                    signal_id=rule_id,
                    source_module="rule_engine",
                    category=cat,
                    title=str(fd.get("rule_name") or rule_id),
                    severity=str(fd.get("severity") or "INFO"),
                    raw_weight=weight,
                    effective_weight=weight,
                    affected_target=target,
                    reason=str(fd.get("analyst_explanation") or fd.get("description") or ""),
                    mitre_attack=list(fd.get("mitre_attack") or []),
                    overlap_note=fd.get("overlap_note"),
                    deduplicated=False,
                )
            )

            # Track corroborating signal domains
            if cat == "composite":
                has_composite = True
                for mod in fd.get("source_modules") or []:
                    if mod == 2:
                        corroborating_domains.add("headers")
                    elif mod == 5:
                        corroborating_domains.add("authentication")
                    elif mod == 6:
                        corroborating_domains.add("urls")
                    elif mod == 7:
                        corroborating_domains.add("attachments")
                    elif mod == 8:
                        corroborating_domains.add("yara")
            else:
                if rule_id == "HDR_004":
                    has_malformed_headers = True
                else:
                    corroborating_domains.add(cat)
                if rule_id == "AUTH_005":
                    has_conflicting_evidence = True

        # Optional direct YARA fallback ONLY when Module 09 did not produce YARA findings
        if not any(c.category == "yara" and not c.deduplicated for c in contributions):
            if yara_dict and str(yara_dict.get("status", "")).upper() == "MATCHED":
                has_email_yara = False
                has_att_yara = False
                for m in yara_dict.get("matches") or []:
                    if not isinstance(m, dict):
                        continue
                    t_type = str(m.get("target_type") or "")
                    if t_type == "attachment":
                        has_att_yara = True
                    else:
                        has_email_yara = True
                if has_email_yara:
                    matched_rule_ids.add("YARA_001")
                    corroborating_domains.add("yara")
                    contributions.append(
                        ScoringContribution(
                            signal_id="YARA_001_DIRECT",
                            source_module="yara_engine",
                            category="yara",
                            title="Email-content YARA signature match",
                            severity="MEDIUM",
                            raw_weight=14.0,
                            effective_weight=14.0,
                            affected_target="email.yara",
                            reason="Direct Module 08 YARA content match (Module 09 YARA rule not present).",
                            mitre_attack=["T1566"],
                        )
                    )
                if has_att_yara:
                    matched_rule_ids.add("YARA_002")
                    corroborating_domains.add("yara")
                    contributions.append(
                        ScoringContribution(
                            signal_id="YARA_002_DIRECT",
                            source_module="yara_engine",
                            category="yara",
                            title="Attachment YARA signature match",
                            severity="MEDIUM",
                            raw_weight=16.0,
                            effective_weight=16.0,
                            affected_target="email.yara.attachment",
                            reason="Direct Module 08 YARA attachment match (Module 09 YARA rule not present).",
                            mitre_attack=["T1566.001"],
                        )
                    )

        # 2. Process Module 10 IOC feed matches & cross-case correlations
        ioc_items = _extract_ioc_items(
            ioc_records=ioc_records,
            ioc_report=ioc_report,
            feed_matches=feed_matches,
        )
        active_feed_hits = 0
        conflict_feed_added = False
        expired_feed_added = False
        correlation_points_added = 0.0
        matched_feed_classifications: list[str] = []

        for item in ioc_items:
            is_internal = bool(item.get("is_internal_or_special", False))
            is_common = bool(item.get("is_common_infrastructure", False))
            if is_internal or is_common:
                continue

            iid = str(item["ioc_id"])
            disp = str(item.get("display_value") or item.get("canonical_value") or iid)
            itype = str(item.get("indicator_type") or "")
            fm_status = str(item.get("feed_match_status") or "no_match")
            distinct_cases = int(item.get("distinct_case_count") or 1)
            significance = str(item.get("significance") or "informational")

            if fm_status == "matched":
                weight = 15.0 if active_feed_hits == 0 else 5.0
                active_feed_hits += 1
                corroborating_domains.add("ioc_feeds")
                feed_names: list[str] = []
                for fm in item.get("feed_matches") or []:
                    if isinstance(fm, dict):
                        if fm.get("feed_name"):
                            feed_names.append(str(fm["feed_name"]))
                        if not fm.get("is_expired") and fm.get("classification"):
                            matched_feed_classifications.append(str(fm["classification"]).lower())
                contributions.append(
                    ScoringContribution(
                        signal_id=f"IOC_FEED:{iid}",
                        source_module="ioc_engine",
                        category="ioc_intelligence",
                        title=f"Offline feed match ({itype}: {disp})",
                        severity="HIGH" if active_feed_hits == 1 else "MEDIUM",
                        raw_weight=weight,
                        effective_weight=weight,
                        affected_target=f"ioc:{disp}",
                        reason=(
                            f"Active offline threat feed match ({', '.join(sorted(set(feed_names))) or 'local feed'})."
                        ),
                    )
                )
            elif fm_status == "conflicting_match":
                has_conflicting_evidence = True
                if not conflict_feed_added:
                    conflict_feed_added = True
                    corroborating_domains.add("ioc_feeds")
                    contributions.append(
                        ScoringContribution(
                            signal_id=f"IOC_CONFLICT:{iid}",
                            source_module="ioc_engine",
                            category="ioc_intelligence",
                            title=f"Conflicting threat feed classification ({itype}: {disp})",
                            severity="MEDIUM",
                            raw_weight=8.0,
                            effective_weight=8.0,
                            affected_target=f"ioc:{disp}",
                            reason="Multiple offline threat feeds report conflicting classifications; analyst verification needed.",
                        )
                    )
            elif fm_status == "expired_match" and not expired_feed_added:
                expired_feed_added = True
                contributions.append(
                    ScoringContribution(
                        signal_id=f"IOC_EXPIRED:{iid}",
                        source_module="ioc_engine",
                        category="ioc_intelligence",
                        title=f"Expired threat feed match ({itype}: {disp})",
                        severity="LOW",
                        raw_weight=3.0,
                        effective_weight=3.0,
                        affected_target=f"ioc:{disp}",
                        reason="Indicator matched an expired offline threat feed entry (historical context only).",
                    )
                )

            if distinct_cases >= 2 and correlation_points_added < 12.0:
                corr_w = 0.0
                if significance == "strong":
                    corr_w = 10.0
                elif significance == "moderate":
                    corr_w = 6.0
                elif significance == "weak":
                    corr_w = 3.0
                if corr_w > 0.0:
                    effective_corr = min(corr_w, 12.0 - correlation_points_added)
                    correlation_points_added += effective_corr
                    corroborating_domains.add("ioc_correlation")
                    contributions.append(
                        ScoringContribution(
                            signal_id=f"IOC_CORR:{iid}",
                            source_module="ioc_engine",
                            category="ioc_intelligence",
                            title=f"Cross-case correlation ({itype}: {disp})",
                            severity="MEDIUM" if significance == "strong" else "LOW",
                            raw_weight=corr_w,
                            effective_weight=effective_corr,
                            affected_target=f"ioc:{disp}",
                            reason=(
                                f"Normalized {itype} observed across {distinct_cases} distinct cases "
                                f"(significance: {significance})."
                            ),
                        )
                    )

        # 3. Deterministic category capping (0-100 total)
        category_breakdown: dict[str, CategoryScore] = {}
        uncapped_total = 0.0
        total_capped_sum = 0.0

        for cat in SCORE_CATEGORIES:
            cap = float(self._config.category_caps[cat])
            cat_contribs = [
                c for c in contributions if c.category == cat and not c.deduplicated
            ]
            raw_sum = round(sum(c.effective_weight for c in cat_contribs), 2)
            capped = round(min(raw_sum, cap), 2)
            uncapped_total += raw_sum
            total_capped_sum += capped
            category_breakdown[cat] = CategoryScore(
                category=cat,
                cap=cap,
                raw_score=raw_sum,
                capped_score=capped,
                cap_applied=raw_sum > cap,
                signal_count=len(cat_contribs),
                deduplicated_count=dedup_counts.get(cat, 0),
                signal_ids=[c.signal_id for c in cat_contribs],
            )

        uncapped_total = round(uncapped_total, 2)
        total_capped_sum = round(total_capped_sum, 2)
        risk_score = round(min(self._config.max_total_score, total_capped_sum), 2)
        overall_cap_applied = total_capped_sum > self._config.max_total_score
        risk_band = classify_risk_band(risk_score)

        # Sort contributions deterministically
        contributions.sort(
            key=lambda c: (
                c.deduplicated,
                -c.effective_weight,
                SCORE_CATEGORIES.index(c.category) if c.category in SCORE_CATEGORIES else 99,
                c.signal_id,
                c.affected_target,
            )
        )

        # 4. Deterministic Threat Class determination
        threat_class, class_scores, class_reasons = self._classify_threat(
            risk_score=risk_score,
            risk_band=risk_band,
            matched_rule_ids=matched_rule_ids,
            matched_feed_classifications=matched_feed_classifications,
            parsed_dict=parsed_dict,
            att_dict=att_dict,
        )
        threat_class_label = THREAT_CLASS_LABELS.get(threat_class, threat_class)

        # 5. Analyzer coverage & Confidence from Signal Corroboration
        analyzer_avail = dict((rule_dict or {}).get("analyzer_availability") or {})
        yara_info = analyzer_avail.get("yara_engine") or {}
        if yara_dict is not None and not yara_info:
            yara_info = {
                "available": bool(yara_dict.get("yara_available", False)),
                "status": str(yara_dict.get("status") or "UNAVAILABLE"),
            }
            analyzer_avail["yara_engine"] = yara_info

        yara_available = bool(yara_info.get("available", False))
        if not yara_available:
            warnings.append(
                "Module 08 YARA engine unavailable; scoring ran without YARA signatures."
            )

        confidence_level, confidence_score, confidence_reasons = self._compute_confidence(
            risk_band=risk_band,
            corroborating_domains=sorted(corroborating_domains),
            has_composite=has_composite,
            has_malformed_headers=has_malformed_headers,
            has_conflicting_evidence=has_conflicting_evidence,
            yara_available=yara_available,
            active_feed_hits=active_feed_hits,
            contribution_count=sum(1 for c in contributions if not c.deduplicated),
            auth_dict=auth_dict,
            url_dict=url_dict,
            att_dict=att_dict,
            parsed_dict=parsed_dict,
            analyzer_avail=analyzer_avail,
        )

        return RiskAssessment(
            risk_score=risk_score,
            risk_band=risk_band,
            threat_class=threat_class,
            threat_class_label=threat_class_label,
            confidence_level=confidence_level,
            confidence_score=confidence_score,
            uncapped_total=uncapped_total,
            total_capped_sum=total_capped_sum,
            overall_cap_applied=overall_cap_applied,
            category_breakdown=category_breakdown,
            contributions=contributions,
            corroborating_domains=sorted(corroborating_domains),
            corroboration_count=len(corroborating_domains),
            confidence_reasons=confidence_reasons,
            threat_class_scores=class_scores,
            threat_class_reasons=class_reasons,
            analyzer_coverage=analyzer_avail,
            warnings=warnings,
            engine_version=ENGINE_VERSION,
            catalog_version=(rule_dict or {}).get("catalog_version"),
            scoring_mode="offline",
            scored_at=_utc_now_iso(),
        )

    @staticmethod
    def _classify_threat(
        *,
        risk_score: float,
        risk_band: str,
        matched_rule_ids: set[str],
        matched_feed_classifications: list[str],
        parsed_dict: dict[str, Any] | None,
        att_dict: dict[str, Any] | None,
    ) -> tuple[str, dict[str, float], list[str]]:
        scores: dict[str, float] = {
            "malware": 0.0,
            "credential_phish": 0.0,
            "bec": 0.0,
        }
        reasons: list[str] = []

        if risk_band == "Benign":
            reasons.append(
                f"Risk score ({risk_score}) is below 20 (Benign band); no active threat class assigned."
            )
            return "benign", scores, reasons

        # Rule-driven affinity
        for rid in sorted(matched_rule_ids):
            if rid in _MALWARE_RULE_AFFINITY:
                w = _MALWARE_RULE_AFFINITY[rid]
                # If ATT_005 fired solely from an HTML credential form attachment, split affinity
                if rid == "ATT_005" and att_dict:
                    att_flags = {
                        str(f)
                        for a in (att_dict.get("attachments") or [])
                        if isinstance(a, dict)
                        for f in (a.get("risk_flags") or [])
                    }
                    if "html_attachment_form" in att_flags and not (
                        {"zip_bomb_guard", "zip_contains_risky_files", "pdf_javascript", "pdf_open_action", "pdf_launch_action"}
                        & att_flags
                    ):
                        scores["credential_phish"] += 25.0
                        scores["malware"] += 15.0
                        reasons.append("ATT_005 HTML credential-form attachment contributes to credential_phish and malware.")
                        continue
                scores["malware"] += w
                reasons.append(f"Rule {rid} contributes +{w:g} to malware affinity.")
            if rid in _CREDENTIAL_PHISH_RULE_AFFINITY:
                w = _CREDENTIAL_PHISH_RULE_AFFINITY[rid]
                scores["credential_phish"] += w
                reasons.append(f"Rule {rid} contributes +{w:g} to credential_phish affinity.")
            if rid in _BEC_RULE_AFFINITY:
                w = _BEC_RULE_AFFINITY[rid]
                scores["bec"] += w
                reasons.append(f"Rule {rid} contributes +{w:g} to bec affinity.")

        # Feed classification affinity
        for fc in matched_feed_classifications:
            if fc in {"malware", "c2"}:
                scores["malware"] += 30.0
                reasons.append(f"Offline threat feed classification '{fc}' adds +30 to malware.")
            elif fc in {"phishing", "credential_phishing"}:
                scores["credential_phish"] += 30.0
                reasons.append(f"Offline threat feed classification '{fc}' adds +30 to credential_phish.")
            elif fc == "impersonation":
                scores["bec"] += 25.0
                reasons.append("Offline threat feed classification 'impersonation' adds +25 to bec.")

        # Safe in-memory subject/body context cues
        text_ctx = _extract_email_text_context(parsed_dict)
        if text_ctx:
            bec_hits = len(set(_BEC_CONTEXT_RE.findall(text_ctx)))
            cred_hits = len(set(_CREDENTIAL_CONTEXT_RE.findall(text_ctx)))
            if bec_hits > 0:
                bec_boost = 35.0 if bec_hits >= 2 or "HDR_001" in matched_rule_ids else 20.0
                scores["bec"] += bec_boost
                reasons.append(
                    f"Financial/executive urgency context ({bec_hits} BEC marker(s)) adds +{bec_boost:g} to bec."
                )
            if cred_hits > 0:
                cred_boost = 20.0
                scores["credential_phish"] += cred_boost
                reasons.append(
                    f"Account/credential lure context ({cred_hits} marker(s)) adds +{cred_boost:g} to credential_phish."
                )

        # Pick winning class deterministically (tie-break: malware > credential_phish > bec)
        best_class = max(
            ("malware", "credential_phish", "bec"),
            key=lambda cls: (scores[cls], 3 if cls == "malware" else (2 if cls == "credential_phish" else 1)),
        )
        if scores[best_class] <= 0.0:
            reasons.append("Risk score >= 20 without strong BEC, credential phish, or malware class markers.")
            return "suspicious", scores, reasons

        reasons.append(
            f"Selected '{best_class}' with highest class affinity ({scores[best_class]:g})."
        )
        return best_class, scores, reasons

    @staticmethod
    def _compute_confidence(
        *,
        risk_band: str,
        corroborating_domains: list[str],
        has_composite: bool,
        has_malformed_headers: bool,
        has_conflicting_evidence: bool,
        yara_available: bool,
        active_feed_hits: int,
        contribution_count: int,
        auth_dict: dict[str, Any] | None,
        url_dict: dict[str, Any] | None,
        att_dict: dict[str, Any] | None,
        parsed_dict: dict[str, Any] | None,
        analyzer_avail: dict[str, Any],
    ) -> tuple[str, float, list[str]]:
        reasons: list[str] = []
        domain_count = len(corroborating_domains)

        if risk_band == "Benign":
            if has_malformed_headers:
                reasons.append("Malformed or missing RFC 5322 headers reduce benign confidence.")
                return "low", 45.0, reasons

            if contribution_count == 0:
                # Count how many static analyzers ran cleanly
                ran = sum(
                    1
                    for k in ("email_parser", "email_auth", "url_analyzer", "attachment_inspector")
                    if (analyzer_avail.get(k) or {}).get("available")
                )
                if ran == 0:
                    ran = sum(
                        1
                        for obj in (parsed_dict, auth_dict, url_dict, att_dict)
                        if obj is not None
                    )
                if ran >= 4 and yara_available:
                    reasons.append(
                        "Zero risk signals corroborated across all static analyzers including native YARA."
                    )
                    return "high", 90.0, reasons
                if ran >= 3:
                    reasons.append(
                        "Zero risk signals across available static analyzers (YARA unavailable or partial coverage)."
                    )
                    return "medium", 70.0, reasons
                reasons.append("Limited analyzer coverage available for benign assessment.")
                return "low", 50.0, reasons

            reasons.append(
                f"Low-weight isolated signal(s) ({contribution_count}) remain below the 20-point Benign threshold."
            )
            return "medium", 60.0, reasons

        # Non-benign confidence driven by independent domain corroboration
        if domain_count >= 3:
            conf_score = min(98.0, 75.0 + 5.0 * (domain_count - 3) + (5.0 if has_composite else 0.0))
            level = "high"
            reasons.append(
                f"{domain_count} independent signal domains corroborate ({', '.join(corroborating_domains)})."
            )
        elif domain_count == 2 or (domain_count >= 1 and has_composite):
            conf_score = 60.0 + (10.0 if has_composite else 0.0) + (5.0 if active_feed_hits > 0 else 0.0)
            level = "medium"
            reasons.append(
                f"Moderate corroboration across {domain_count} domain(s)"
                + (" plus composite rule correlation." if has_composite else ".")
            )
        else:
            conf_score = 35.0
            level = "low"
            reasons.append(
                f"Single uncorroborated signal domain ({', '.join(corroborating_domains) or 'none'})."
            )

        if has_conflicting_evidence:
            conf_score = max(30.0, conf_score - 10.0)
            if level == "high" and domain_count < 4:
                level = "medium"
            reasons.append("Conflicting authentication or threat-feed evidence reduces confidence.")

        if has_malformed_headers:
            conf_score = max(25.0, conf_score - 10.0)
            reasons.append("Missing/malformed RFC 5322 headers reduce evidence completeness.")

        if not yara_available:
            conf_score = max(25.0, conf_score - 5.0)
            reasons.append("Native YARA engine unavailable; confidence reflects static-only coverage.")

        return level, round(conf_score, 1), reasons

    def score_email(
        self,
        raw_email: bytes | str | None = None,
        *,
        parsed_email: ParsedEmail | dict[str, Any] | None = None,
        auth_result: Any | None = None,
        url_result: Any | None = None,
        attachment_result: Any | None = None,
        yara_report: Any | None = None,
        rule_report: Any | None = None,
        ioc_records: list[Any] | None = None,
        ioc_report: Any | None = None,
        feed_matches: dict[str, Any] | None = None,
        yara_engine: YaraEngine | None = None,
        rule_engine: RuleEngine | None = None,
    ) -> RiskAssessment:
        """End-to-end offline risk scoring reusing any precomputed upstream outputs."""
        if raw_email is None and parsed_email is None and rule_report is None:
            raise ScoringValidationError(
                "Provide raw_email, parsed_email, or rule_report to score."
            )

        parsed_obj = parsed_email
        if parsed_obj is None and raw_email is not None:
            parsed_obj = parse_email(raw_email)

        if auth_result is None and parsed_obj is not None:
            auth_result = analyze_email_auth(parsed_obj, enable_dns=False)

        if url_result is None and parsed_obj is not None:
            url_result = analyze_email_urls(parsed_obj)

        if attachment_result is None:
            inspector = AttachmentInspector()
            if raw_email is not None:
                attachment_result = inspector.inspect_raw_email(raw_email)
            elif parsed_obj is not None:
                attachment_result = inspector.inspect_parsed_metadata(parsed_obj)

        if yara_report is None and yara_engine is not None and (raw_email is not None or parsed_obj is not None):
            yara_report = yara_engine.scan_email(raw_email=raw_email, parsed_email=parsed_obj)

        if rule_report is None and parsed_obj is not None:
            r_engine = rule_engine if rule_engine is not None else RuleEngine()
            y_engine = yara_engine if yara_engine is not None else YaraEngine()
            rule_report = r_engine.evaluate_email(
                raw_email=raw_email,
                parsed_email=parsed_obj,
                auth_result=auth_result,
                url_result=url_result,
                attachment_result=attachment_result,
                yara_report=yara_report,
                yara_engine=y_engine if yara_report is None else None,
            )

        if ioc_records is None and ioc_report is None and parsed_obj is not None:
            ioc_report = IOCExtractor().extract_from_email(
                parsed_email=parsed_obj,
                auth_result=auth_result,
                url_result=url_result,
                attachment_result=attachment_result,
                yara_report=yara_report,
                rule_report=rule_report,
            )

        return self.score_from_reports(
            rule_report=rule_report,
            ioc_records=ioc_records,
            ioc_report=ioc_report,
            feed_matches=feed_matches,
            parsed_email=parsed_obj,
            auth_result=auth_result,
            url_result=url_result,
            attachment_result=attachment_result,
            yara_report=yara_report,
        )


def score_email(
    raw_email: bytes | str | None = None,
    **kwargs: Any,
) -> RiskAssessment:
    """Convenience helper invoking RiskScoringEngine().score_email()."""
    return RiskScoringEngine().score_email(raw_email, **kwargs)
