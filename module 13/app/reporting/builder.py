"""Unified 10-domain case report builder for PhishTriage Module 13."""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timezone
from typing import Any

from app.attachments import AttachmentInspector
from app.auth import analyze_email_auth
from app.detection import RuleEngine, YaraEngine
from app.escalation import EscalationNotFoundError, EscalationService
from app.ioc import IOCCorrelator, IOCRepository
from app.ioc.normalizer import defang_email
from app.logger import logger
from app.reporting.exceptions import ReportNotFoundError, ReportValidationError
from app.reporting.models import (
    REPORT_DOMAIN_KEYS,
    REPORT_DOMAINS,
    CaseReport,
)
from app.scoring import CaseAssessmentNotFoundError, ScoringService
from app.storage import (
    ALLOWED_STATUS_TRANSITIONS,
    CaseNotFoundError,
    CaseRepository,
)
from app.urls import analyze_email_urls
from app.urls.defanger import defang_host, defang_text, defang_url

_INLINE_SCHEME_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>'\"\)\]]+")
_BARE_SCHEME_RE = re.compile(r"(?i)\b(https?|ftp)://")
_EMAIL_IN_TEXT_RE = re.compile(r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})")

_URL_KEYS = frozenset(
    {
        "url",
        "raw_url",
        "final_url",
        "normalized_url",
        "canonical_url",
        "defanged_url",
        "href",
    }
)
_HOST_KEYS = frozenset({"domain", "hostname", "registered_domain", "ip", "source_ip"})
_EMAIL_KEYS = frozenset({"sender", "recipient", "reply_to", "return_path", "from_address"})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _defang_string(value: str, key_name: str | None = None) -> str:
    """Ensure strings emitted into reports never contain clickable URLs or live domains."""
    if not value:
        return value

    lower_key = (key_name or "").lower()
    if lower_key in _URL_KEYS:
        if "[.]" in value and not _INLINE_SCHEME_RE.search(value):
            return value
        return defang_url(value)
    if lower_key in _HOST_KEYS:
        return value if "[.]" in value or "[:]" in value else defang_host(value)
    if lower_key in _EMAIL_KEYS and "@" in value and "://" not in value:
        if "[@]" in value:
            return value
        return defang_email(value) if " " not in value and "<" not in value else value

    # Only defang active http/https/ftp URLs so already-defanged hxxps://...[.] tokens are never double-bracketed
    cleaned = _INLINE_SCHEME_RE.sub(
        lambda m: defang_url(m.group(0)),
        value,
    )
    cleaned = _BARE_SCHEME_RE.sub(
        lambda m: "hxxps://"
        if m.group(1).lower() == "https"
        else ("hxxp://" if m.group(1).lower() == "http" else "fxp://"),
        cleaned,
    )
    return cleaned


def _defang_recursive(obj: Any, key_name: str | None = None) -> Any:
    """Recursively defang URLs/schemes across nested report data structures."""
    if isinstance(obj, str):
        return _defang_string(obj, key_name=key_name)
    if isinstance(obj, list):
        return [_defang_recursive(item, key_name=key_name) for item in obj]
    if isinstance(obj, tuple):
        return [_defang_recursive(item, key_name=key_name) for item in obj]
    if isinstance(obj, dict):
        return {str(k): _defang_recursive(v, key_name=str(k)) for k, v in obj.items()}
    return obj


def _extract_snippet(text: str | None, limit: int = 1200) -> str:
    if not text:
        return ""
    snippet = text if len(text) <= limit else text[:limit] + "... [truncated]"
    return _defang_string(snippet)


class ReportBuilder:
    """Aggregates all 10 PhishTriage analysis and workflow domains for a case."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        yara_engine: YaraEngine | None = None,
        rule_engine: RuleEngine | None = None,
        enable_dns: bool = False,
    ) -> None:
        self._conn = conn
        self._repo = CaseRepository(conn)
        self._yara_engine = yara_engine
        self._rule_engine = rule_engine
        self._enable_dns = bool(enable_dns)

    def build_case_report(
        self,
        case_id: int,
        *,
        include_notes: bool = True,
        include_activity: bool = True,
    ) -> CaseReport:
        if not isinstance(case_id, int) or case_id <= 0:
            raise ReportValidationError("case_id must be a positive integer.")

        try:
            record = self._repo.get_case(case_id)
        except CaseNotFoundError as exc:
            raise ReportNotFoundError(str(exc)) from exc

        parsed = dict(record.parsed_email or {})
        findings = self._repo.get_findings(case_id)
        notes = self._repo.get_notes(case_id) if include_notes else []
        activity = self._repo.get_activity(case_id) if include_activity else []
        legacy_iocs = self._repo.get_case_iocs(case_id)

        findings_by_module: dict[str, list[dict[str, Any]]] = {}
        for f in findings:
            findings_by_module.setdefault(f.source_module, []).append(f.to_dict())

        # Domain 1: Email Parser & Headers (M02)
        parser_domain = self._build_parser_domain(parsed)

        # Domain 2: Email Authentication (M05)
        auth_result = None
        try:
            auth_result = analyze_email_auth(parsed, enable_dns=self._enable_dns)
            auth_domain = {
                "status": "OK",
                "degraded": False,
                "authentication": auth_result.to_dict(),
                "persisted_findings": findings_by_module.get("email_auth", []),
            }
        except Exception as exc:  # pragma: no cover - defensive degradation
            logger.warning("Report auth domain degraded for case %s: %s", case_id, type(exc).__name__)
            auth_domain = {
                "status": "DEGRADED",
                "degraded": True,
                "error": type(exc).__name__,
                "authentication": None,
                "persisted_findings": findings_by_module.get("email_auth", []),
            }

        # Domain 3: URL Analysis (M06)
        url_result = None
        try:
            url_result = analyze_email_urls(parsed)
            url_domain = {
                "status": "OK",
                "degraded": False,
                "url_analysis": url_result.to_dict(),
                "persisted_findings": findings_by_module.get("url_analyzer", []),
            }
        except Exception as exc:  # pragma: no cover - defensive degradation
            logger.warning("Report URL domain degraded for case %s: %s", case_id, type(exc).__name__)
            url_domain = {
                "status": "DEGRADED",
                "degraded": True,
                "error": type(exc).__name__,
                "url_analysis": None,
                "persisted_findings": findings_by_module.get("url_analyzer", []),
            }

        # Domain 4: Attachment Inspection (M07)
        att_result = None
        try:
            att_result = AttachmentInspector().inspect_parsed_metadata(parsed)
            att_domain = {
                "status": "OK",
                "degraded": False,
                "attachment_inspection": att_result.to_dict(),
                "persisted_findings": findings_by_module.get("attachment_inspector", []),
            }
        except Exception as exc:  # pragma: no cover - defensive degradation
            logger.warning("Report attachment domain degraded for case %s: %s", case_id, type(exc).__name__)
            att_domain = {
                "status": "DEGRADED",
                "degraded": True,
                "error": type(exc).__name__,
                "attachment_inspection": None,
                "persisted_findings": findings_by_module.get("attachment_inspector", []),
            }

        # Domain 5: YARA Detection (M08)
        yara_report = None
        y_engine = self._yara_engine
        if y_engine is None:
            y_engine = YaraEngine()
        try:
            yara_report = y_engine.scan_email(parsed_email=parsed)
            yara_dict = yara_report.to_dict()
            yara_domain = {
                "status": str(yara_dict.get("status", "OK")),
                "degraded": not bool(yara_dict.get("yara_available", False)),
                "yara_scan": yara_dict,
                "persisted_findings": findings_by_module.get("yara_engine", []),
            }
        except Exception as exc:  # pragma: no cover - defensive degradation
            logger.warning("Report YARA domain degraded for case %s: %s", case_id, type(exc).__name__)
            yara_domain = {
                "status": "DEGRADED",
                "degraded": True,
                "error": type(exc).__name__,
                "yara_scan": None,
                "persisted_findings": findings_by_module.get("yara_engine", []),
            }

        # Domain 6: Detection Rules (M09)
        r_engine = self._rule_engine or RuleEngine()
        try:
            rule_eval = r_engine.evaluate_email(
                parsed_email=parsed,
                auth_result=auth_result,
                url_result=url_result,
                attachment_result=att_result,
                yara_report=yara_report,
                persisted_yara_findings=findings_by_module.get("yara_engine", []),
            )
            rules_domain = {
                "status": "OK",
                "degraded": False,
                "rule_evaluation": rule_eval.to_dict(),
                "persisted_findings": findings_by_module.get("rule_engine", []),
            }
        except Exception as exc:  # pragma: no cover - defensive degradation
            logger.warning("Report rules domain degraded for case %s: %s", case_id, type(exc).__name__)
            rules_domain = {
                "status": "DEGRADED",
                "degraded": True,
                "error": type(exc).__name__,
                "rule_evaluation": None,
                "persisted_findings": findings_by_module.get("rule_engine", []),
            }

        # Domain 7: IOC Intelligence & Correlation (M10)
        iocs_domain = self._build_iocs_domain(case_id, legacy_iocs)

        # Domain 8: Risk Scoring (M11)
        scoring_domain = self._build_scoring_domain(case_id, y_engine=y_engine, r_engine=r_engine)

        # Domain 9: SOC Escalation & Containment (M12)
        escalation_domain = self._build_escalation_domain(case_id, y_engine=y_engine, r_engine=r_engine)

        # Domain 10: Notes & Investigation Workflow (M03)
        workflow_domain = self._build_workflow_domain(
            record=record,
            notes=notes,
            activity=activity,
            findings=findings,
        )

        case_summary = {
            "id": record.id,
            "case_reference": record.case_reference,
            "title": record.title,
            "subject": record.subject,
            "sender": record.sender,
            "recipient": record.recipient,
            "message_id": record.message_id,
            "raw_sha256": record.raw_sha256,
            "status": record.status,
            "priority": record.priority,
            "risk_score": scoring_domain.get("risk_score", record.risk_score),
            "risk_band": scoring_domain.get("risk_band"),
            "threat_class": scoring_domain.get("threat_class", record.threat_class),
            "soc_tier": escalation_domain.get("soc_tier"),
            "soc_tier_label": escalation_domain.get("tier_label"),
            "created_at": record.created_at,
            "updated_at": record.updated_at,
            "archived_at": record.archived_at,
            "is_archived": record.is_archived,
        }

        domains_raw = {
            "parser": parser_domain,
            "auth": auth_domain,
            "urls": url_domain,
            "attachments": att_domain,
            "yara": yara_domain,
            "rules": rules_domain,
            "iocs": iocs_domain,
            "scoring": scoring_domain,
            "escalation": escalation_domain,
            "workflow": workflow_domain,
        }

        # Enforce global URL defanging across every domain and metadata field
        safe_case = _defang_recursive(case_summary)
        safe_domains = _defang_recursive(domains_raw)

        return CaseReport(
            report_version="1.0",
            generated_at=_utc_now_iso(),
            case=safe_case,
            domains_included=list(REPORT_DOMAIN_KEYS),
            domain_catalog=[dict(item) for item in REPORT_DOMAINS],
            security_notices=[
                "Offline static report only: zero outbound network fetches, zero attachment execution.",
                "All URLs and network IOCs are defanged; active hyperlinks are disabled.",
                "User-supplied headers, MIME content, and analyst notes are escaped for safe rendering.",
            ],
            domains=safe_domains,
        )

    def _build_parser_domain(self, parsed: dict[str, Any]) -> dict[str, Any]:
        headers = parsed.get("headers") or {}
        if not isinstance(headers, dict):
            headers = {}

        unfolded = headers.get("unfolded_headers") or {}
        if isinstance(unfolded, dict):
            header_rows = [
                {
                    "name": str(k),
                    "values": [str(item) for item in (v if isinstance(v, list) else [v])],
                }
                for k, v in list(unfolded.items())[:80]
            ]
        else:
            header_rows = []

        body = parsed.get("body") or {}
        plain_text = body.get("plain_text") if isinstance(body, dict) else ""
        html_text = body.get("html") if isinstance(body, dict) else ""

        delivery_path = parsed.get("delivery_path") or {}
        hops = delivery_path.get("hops") if isinstance(delivery_path, dict) else []
        hops = hops if isinstance(hops, list) else []
        anomalies = delivery_path.get("anomalies") if isinstance(delivery_path, dict) else []
        anomalies = anomalies if isinstance(anomalies, list) else []
        attachments = parsed.get("attachments") or []

        sender_obj = headers.get("sender")
        from_addresses = [sender_obj] if isinstance(sender_obj, dict) else []

        return_path_obj = headers.get("return_path")
        if isinstance(return_path_obj, dict):
            return_path_val = return_path_obj.get("address")
        else:
            return_path_val = return_path_obj

        return {
            "status": "OK",
            "degraded": False,
            "subject": headers.get("subject"),
            "date": headers.get("date_utc") or headers.get("date_raw"),
            "message_id": headers.get("message_id"),
            "raw_sha256": parsed.get("raw_sha256"),
            "from_addresses": from_addresses,
            "to_addresses": headers.get("to") or [],
            "cc_addresses": headers.get("cc") or [],
            "reply_to_addresses": headers.get("reply_to") or [],
            "return_path": return_path_val,
            "headers_count": len(unfolded) if isinstance(unfolded, dict) else 0,
            "headers": header_rows,
            "received_hops_count": len(hops),
            "received_hops": [
                {
                    "hop_index": hop.get("hop_index"),
                    "from_host": hop.get("from_host"),
                    "from_ip": hop.get("from_ip"),
                    "by_host": hop.get("by_host"),
                    "protocol": hop.get("protocol"),
                    "timestamp": hop.get("timestamp_utc") or hop.get("timestamp_raw"),
                }
                for hop in hops
                if isinstance(hop, dict)
            ],
            "anomalies": list(anomalies),
            "body_summary": {
                "has_plain_text": bool(plain_text),
                "plain_text_chars": len(plain_text or ""),
                "has_html": bool(html_text),
                "html_chars": len(html_text or ""),
                "plain_text_snippet": _extract_snippet(plain_text, limit=1200),
            },
            "attachments_summary": [
                {
                    "filename": att.get("filename"),
                    "content_type": att.get("content_type"),
                    "disposition": att.get("content_disposition"),
                    "size_bytes": att.get("size"),
                    "sha256": att.get("sha256"),
                    "md5": att.get("md5"),
                }
                for att in attachments
                if isinstance(att, dict)
            ],
        }

    def _build_iocs_domain(
        self,
        case_id: int,
        legacy_iocs: list[Any],
    ) -> dict[str, Any]:
        try:
            ioc_repo = IOCRepository(self._conn)
            extracted = ioc_repo.get_case_iocs(case_id)
            by_type: dict[str, int] = {}
            shared_count = 0
            feed_matched_count = 0
            for rec in extracted:
                by_type[rec.indicator_type] = by_type.get(rec.indicator_type, 0) + 1
                if rec.distinct_case_count >= 2:
                    shared_count += 1
                if rec.feed_match_status in {"matched", "conflicting_match"}:
                    feed_matched_count += 1

            correlator = IOCCorrelator(ioc_repo)
            correlation = correlator.correlate_case(
                case_id,
                include_archived=True,
                include_internal=False,
                include_common=False,
            )
            return {
                "status": "OK",
                "degraded": False,
                "summary": {
                    "total_unique": len(extracted),
                    "shared_across_cases": shared_count,
                    "feed_matched": feed_matched_count,
                    "by_type": by_type,
                    "legacy_associated_count": len(legacy_iocs),
                },
                "extracted_iocs": [r.to_dict() for r in extracted],
                "legacy_iocs": [i.to_dict() for i in legacy_iocs],
                "correlations": correlation,
            }
        except Exception as exc:  # pragma: no cover - defensive degradation
            logger.warning("Report IOC domain degraded for case %s: %s", case_id, type(exc).__name__)
            return {
                "status": "DEGRADED",
                "degraded": True,
                "error": type(exc).__name__,
                "summary": {
                    "total_unique": 0,
                    "shared_across_cases": 0,
                    "feed_matched": 0,
                    "by_type": {},
                    "legacy_associated_count": len(legacy_iocs),
                },
                "extracted_iocs": [],
                "legacy_iocs": [i.to_dict() for i in legacy_iocs],
                "correlations": None,
            }

    def _build_scoring_domain(
        self,
        case_id: int,
        *,
        y_engine: YaraEngine,
        r_engine: RuleEngine,
    ) -> dict[str, Any]:
        try:
            svc = ScoringService(
                self._conn,
                yara_engine=y_engine,
                rule_engine=r_engine,
            )
            try:
                assessment = svc.get_case_assessment(case_id)
            except CaseAssessmentNotFoundError:
                assessment = svc.score_existing_case(case_id, persist=False)
            data = assessment.to_dict()
            return {
                "status": "OK",
                "degraded": False,
                "risk_score": data.get("risk_score"),
                "risk_band": data.get("risk_band"),
                "threat_class": data.get("threat_class"),
                "threat_class_label": data.get("threat_class_label"),
                "confidence_level": data.get("confidence_level"),
                "recommended_case_priority": data.get("recommended_case_priority"),
                "assessment": data,
            }
        except Exception as exc:  # pragma: no cover - defensive degradation
            logger.warning("Report scoring domain degraded for case %s: %s", case_id, type(exc).__name__)
            return {
                "status": "DEGRADED",
                "degraded": True,
                "error": type(exc).__name__,
                "risk_score": None,
                "risk_band": None,
                "threat_class": None,
                "assessment": None,
            }

    def _build_escalation_domain(
        self,
        case_id: int,
        *,
        y_engine: YaraEngine,
        r_engine: RuleEngine,
    ) -> dict[str, Any]:
        try:
            svc = EscalationService(
                self._conn,
                yara_engine=y_engine,
                rule_engine=r_engine,
            )
            try:
                plan = svc.get_case_escalation(case_id)
            except EscalationNotFoundError:
                plan = svc.advise_for_case(case_id, persist=False)
            data = plan.to_dict()
            return {
                "status": "OK",
                "degraded": False,
                "soc_tier": data.get("soc_tier"),
                "tier_label": data.get("soc_tier_label"),
                "plan": data,
            }
        except Exception as exc:  # pragma: no cover - defensive degradation
            logger.warning("Report escalation domain degraded for case %s: %s", case_id, type(exc).__name__)
            return {
                "status": "DEGRADED",
                "degraded": True,
                "error": type(exc).__name__,
                "soc_tier": None,
                "tier_label": None,
                "plan": None,
            }

    def _build_workflow_domain(
        self,
        *,
        record: Any,
        notes: list[Any],
        activity: list[Any],
        findings: list[Any],
    ) -> dict[str, Any]:
        allowed = sorted(ALLOWED_STATUS_TRANSITIONS.get(record.status, frozenset()))
        return {
            "status": "OK",
            "degraded": False,
            "case_status": record.status,
            "case_priority": record.priority,
            "is_archived": record.is_archived,
            "archived_at": record.archived_at,
            "allowed_transitions": allowed,
            "findings_count": len(findings),
            "findings": [f.to_dict() for f in findings],
            "notes_count": len(notes),
            "notes": [n.to_dict() for n in notes],
            "activity_count": len(activity),
            "activity": [a.to_dict() for a in activity],
        }


def build_case_report(
    case_id: int,
    conn: sqlite3.Connection,
    *,
    yara_engine: YaraEngine | None = None,
    rule_engine: RuleEngine | None = None,
    enable_dns: bool = False,
    include_notes: bool = True,
    include_activity: bool = True,
) -> CaseReport:
    """Convenience wrapper building a 10-domain CaseReport."""
    builder = ReportBuilder(
        conn,
        yara_engine=yara_engine,
        rule_engine=rule_engine,
        enable_dns=enable_dns,
    )
    return builder.build_case_report(
        case_id,
        include_notes=include_notes,
        include_activity=include_activity,
    )
