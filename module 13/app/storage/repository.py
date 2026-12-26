"""Repository layer for persistent PhishTriage cases, findings, IOCs, notes, and audit history."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any

from app.attachments import AttachmentInspector
from app.auth import analyze_email_auth
from app.detection import RuleEngine, YaraEngine
from app.logger import logger
from app.parser.models import ParsedEmail
from app.urls import analyze_email_urls
from app.storage.database import transaction
from app.storage.exceptions import (
    CaseNotFoundError,
    ConflictError,
    InvalidStatusTransitionError,
    StorageError,
    ValidationError,
)
from app.storage.models import (
    ALLOWED_STATUS_TRANSITIONS,
    CASE_PRIORITIES,
    CASE_STATUSES,
    FINDING_SEVERITIES,
    IOC_TYPES,
    MAX_AUTHOR_LENGTH,
    MAX_FINDING_DESCRIPTION_LENGTH,
    MAX_FINDING_TITLE_LENGTH,
    MAX_FINDING_TYPE_LENGTH,
    MAX_IOC_SOURCE_LENGTH,
    MAX_IOC_VALUE_LENGTH,
    MAX_METADATA_FIELD_LENGTH,
    MAX_NOTE_LENGTH,
    MAX_SEARCH_LENGTH,
    MAX_SOURCE_MODULE_LENGTH,
    MAX_TITLE_LENGTH,
    SORT_DIRECTIONS,
    SORT_FIELD_MAP,
    ActivityRecord,
    CaseIOCRecord,
    CaseRecord,
    CaseSummary,
    FindingRecord,
    IOCRecord,
    NoteRecord,
    PaginatedCases,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MD5_RE = re.compile(r"^[0-9a-f]{32}$")
_DEFAULT_ACTOR = "local-analyst"


def utc_now_iso() -> str:
    """Return the current UTC timestamp as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def _safe_json_dumps(value: Any) -> str:
    """Serialize a Python structure safely to strict JSON (no NaN/Infinity)."""
    try:
        return json.dumps(value, allow_nan=False, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise ValidationError("Value is not safely JSON-serializable.") from exc


def _safe_json_loads(raw: str | None) -> Any:
    """Deserialize JSON text stored in SQLite safely."""
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise StorageError("Stored JSON payload could not be decoded.") from exc


def _generate_case_reference() -> str:
    """Generate a unique, readable case reference identifier."""
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    token = secrets.token_hex(3).upper()
    return f"PT-{date_part}-{token}"


def _clean_text(
    value: Any,
    *,
    field_name: str,
    max_length: int,
    required: bool = False,
    allow_none: bool = True,
) -> str | None:
    if value is None:
        if required:
            raise ValidationError(f"{field_name} is required.")
        return None if allow_none else ""
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string.")
    if "\x00" in value:
        raise ValidationError(f"{field_name} contains invalid characters.")
    cleaned = value.strip()
    if required and not cleaned:
        raise ValidationError(f"{field_name} cannot be empty.")
    if len(cleaned) > max_length:
        raise ValidationError(f"{field_name} exceeds maximum length of {max_length} characters.")
    if not cleaned and allow_none:
        return None
    return cleaned


def _validate_status(status: Any) -> str:
    if not isinstance(status, str):
        raise ValidationError("status must be a string.")
    normalized = status.strip().upper()
    if normalized not in CASE_STATUSES:
        raise ValidationError(
            f"Invalid status '{normalized}'. Allowed: {', '.join(CASE_STATUSES)}."
        )
    return normalized


def _validate_priority(priority: Any) -> str:
    if not isinstance(priority, str):
        raise ValidationError("priority must be a string.")
    normalized = priority.strip().upper()
    if normalized not in CASE_PRIORITIES:
        raise ValidationError(
            f"Invalid priority '{normalized}'. Allowed: {', '.join(CASE_PRIORITIES)}."
        )
    return normalized


def _validate_severity(severity: Any) -> str:
    if not isinstance(severity, str):
        raise ValidationError("severity must be a string.")
    normalized = severity.strip().upper()
    if normalized not in FINDING_SEVERITIES:
        raise ValidationError(
            f"Invalid severity '{normalized}'. Allowed: {', '.join(FINDING_SEVERITIES)}."
        )
    return normalized


def _validate_sha256(digest: Any) -> str:
    if not isinstance(digest, str):
        raise ValidationError("raw_sha256 must be a string.")
    normalized = digest.strip().lower()
    if not _SHA256_RE.match(normalized):
        raise ValidationError("raw_sha256 must be a 64-character hexadecimal SHA-256 digest.")
    return normalized


def _validate_positive_int(value: Any, *, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValidationError(f"{field_name} must be a positive integer.")
    return value


def _normalize_ioc(indicator_type: Any, indicator_value: Any) -> tuple[str, str, str]:
    if not isinstance(indicator_type, str):
        raise ValidationError("indicator_type must be a string.")
    ioc_type = indicator_type.strip().upper()
    if ioc_type not in IOC_TYPES:
        raise ValidationError(
            f"Invalid indicator_type '{ioc_type}'. Allowed: {', '.join(IOC_TYPES)}."
        )

    cleaned = _clean_text(
        indicator_value,
        field_name="indicator_value",
        max_length=MAX_IOC_VALUE_LENGTH,
        required=True,
        allow_none=False,
    )
    assert cleaned is not None

    if ioc_type == "IP":
        try:
            normalized = str(ipaddress.ip_address(cleaned))
        except ValueError as exc:
            raise ValidationError("Invalid IP address indicator value.") from exc
    elif ioc_type == "DOMAIN":
        normalized = cleaned.lower().rstrip(".")
        if not normalized or " " in normalized:
            raise ValidationError("Invalid domain indicator value.")
    elif ioc_type == "EMAIL":
        normalized = cleaned.lower()
        if "@" not in normalized or " " in normalized:
            raise ValidationError("Invalid email indicator value.")
    elif ioc_type == "URL":
        if " " in cleaned:
            raise ValidationError("Invalid URL indicator value.")
        normalized = cleaned.lower()
    elif ioc_type == "SHA256":
        normalized = cleaned.lower()
        if not _SHA256_RE.match(normalized):
            raise ValidationError("Invalid SHA-256 indicator value.")
    else:  # MD5
        normalized = cleaned.lower()
        if not _MD5_RE.match(normalized):
            raise ValidationError("Invalid MD5 indicator value.")

    return ioc_type, cleaned, normalized


def _format_primary_sender(parsed_dict: dict[str, Any]) -> str | None:
    headers = parsed_dict.get("headers") or {}
    sender = headers.get("sender")
    if isinstance(sender, dict) and sender.get("address"):
        return str(sender["address"])[:MAX_METADATA_FIELD_LENGTH]
    return None


def _format_primary_recipient(parsed_dict: dict[str, Any]) -> str | None:
    headers = parsed_dict.get("headers") or {}
    recipients = headers.get("to") or []
    if isinstance(recipients, list) and recipients:
        first = recipients[0]
        if isinstance(first, dict) and first.get("address"):
            return str(first["address"])[:MAX_METADATA_FIELD_LENGTH]
    return None


def _extract_parser_findings(parsed_dict: dict[str, Any]) -> list[dict[str, Any]]:
    """Build finding records strictly from actual Module 02 parser signals."""
    findings: list[dict[str, Any]] = []
    headers = parsed_dict.get("headers") or {}
    if headers.get("sender_mismatch"):
        reasons = headers.get("mismatch_reasons") or []
        findings.append(
            {
                "source_module": "parser",
                "finding_type": "sender_mismatch",
                "title": "Sender header mismatch detected",
                "description": (
                    "One or more sender-related headers diverge: "
                    + ", ".join(str(r) for r in reasons)
                    if reasons
                    else "Sender-related headers do not align."
                ),
                "severity": "MEDIUM",
                "evidence": {"mismatch_reasons": list(reasons)},
            }
        )

    delivery_path = parsed_dict.get("delivery_path") or {}
    for anomaly in delivery_path.get("anomalies") or []:
        anomaly_str = str(anomaly)
        severity = "MEDIUM" if "negative_delay" in anomaly_str else "LOW"
        findings.append(
            {
                "source_module": "parser",
                "finding_type": "relay_anomaly",
                "title": f"Relay anomaly: {anomaly_str}",
                "description": f"Delivery-path analysis flagged '{anomaly_str}'.",
                "severity": severity,
                "evidence": {
                    "anomaly": anomaly_str,
                    "origin_ip": delivery_path.get("origin_ip"),
                },
            }
        )

    return findings


def _extract_attachment_findings(
    parsed_dict: dict[str, Any],
    *,
    raw_email: bytes | str | None = None,
) -> list[dict[str, Any]]:
    """Build Module 07 attachment inspection findings in memory (no disk writes)."""
    inspector = AttachmentInspector()
    if raw_email is not None:
        report = inspector.inspect_raw_email(raw_email)
    else:
        report = inspector.inspect_parsed_metadata(parsed_dict)

    findings: list[dict[str, Any]] = []
    for signal in report.findings:
        findings.append(
            {
                "source_module": "attachment_inspector",
                "finding_type": signal.finding_type,
                "title": signal.title,
                "description": signal.description,
                "severity": signal.severity,
                "evidence": signal.evidence,
            }
        )
    return findings


def _extract_url_findings(parsed_dict: dict[str, Any]) -> list[dict[str, Any]]:
    """Build Module 06 URL analysis findings (offline, all URLs defanged)."""
    url_result = analyze_email_urls(parsed_dict)
    findings: list[dict[str, Any]] = []
    for signal in url_result.findings:
        findings.append(
            {
                "source_module": "url_analyzer",
                "finding_type": signal.finding_type,
                "title": signal.title,
                "description": signal.description,
                "severity": signal.severity,
                "evidence": signal.evidence,
            }
        )
    return findings


def _extract_attachment_findings(
    parsed_dict: dict[str, Any],
    *,
    raw_email: bytes | str | None = None,
) -> list[dict[str, Any]]:
    """Build Module 07 attachment inspection findings in memory (no disk writes)."""
    inspector = AttachmentInspector()
    if raw_email is not None:
        report = inspector.inspect_raw_email(raw_email)
    else:
        report = inspector.inspect_parsed_metadata(parsed_dict)

    findings: list[dict[str, Any]] = []
    for signal in report.findings:
        findings.append(
            {
                "source_module": "attachment_inspector",
                "finding_type": signal.finding_type,
                "title": signal.title,
                "description": signal.description,
                "severity": signal.severity,
                "evidence": signal.evidence,
            }
        )
    return findings


def _extract_auth_findings(parsed_dict: dict[str, Any]) -> list[dict[str, Any]]:
    """Build Module 05 email authentication findings (offline header/alignment checks)."""
    auth_result = analyze_email_auth(parsed_dict, enable_dns=False)
    findings: list[dict[str, Any]] = []
    for signal in auth_result.findings:
        findings.append(
            {
                "source_module": "email_auth",
                "finding_type": signal.finding_type,
                "title": signal.title,
                "description": signal.description,
                "severity": signal.severity,
                "evidence": signal.evidence,
            }
        )
    return findings


def _extract_attachment_findings(
    parsed_dict: dict[str, Any],
    *,
    raw_email: bytes | str | None = None,
) -> list[dict[str, Any]]:
    """Build Module 07 attachment inspection findings in memory (no disk writes)."""
    inspector = AttachmentInspector()
    if raw_email is not None:
        report = inspector.inspect_raw_email(raw_email)
    else:
        report = inspector.inspect_parsed_metadata(parsed_dict)

    findings: list[dict[str, Any]] = []
    for signal in report.findings:
        findings.append(
            {
                "source_module": "attachment_inspector",
                "finding_type": signal.finding_type,
                "title": signal.title,
                "description": signal.description,
                "severity": signal.severity,
                "evidence": signal.evidence,
            }
        )
    return findings


def _extract_url_findings(parsed_dict: dict[str, Any]) -> list[dict[str, Any]]:
    """Build Module 06 URL analysis findings (offline, all URLs defanged)."""
    url_result = analyze_email_urls(parsed_dict)
    findings: list[dict[str, Any]] = []
    for signal in url_result.findings:
        findings.append(
            {
                "source_module": "url_analyzer",
                "finding_type": signal.finding_type,
                "title": signal.title,
                "description": signal.description,
                "severity": signal.severity,
                "evidence": signal.evidence,
            }
        )
    return findings


def _extract_attachment_findings(
    parsed_dict: dict[str, Any],
    *,
    raw_email: bytes | str | None = None,
) -> list[dict[str, Any]]:
    """Build Module 07 attachment inspection findings in memory (no disk writes)."""
    inspector = AttachmentInspector()
    if raw_email is not None:
        report = inspector.inspect_raw_email(raw_email)
    else:
        report = inspector.inspect_parsed_metadata(parsed_dict)

    findings: list[dict[str, Any]] = []
    for signal in report.findings:
        findings.append(
            {
                "source_module": "attachment_inspector",
                "finding_type": signal.finding_type,
                "title": signal.title,
                "description": signal.description,
                "severity": signal.severity,
                "evidence": signal.evidence,
            }
        )
    return findings


_DEFAULT_YARA_ENGINE: YaraEngine | None = None
_DEFAULT_RULE_ENGINE: RuleEngine | None = None


def _get_default_yara_engine() -> YaraEngine:
    global _DEFAULT_YARA_ENGINE
    if _DEFAULT_YARA_ENGINE is None:
        _DEFAULT_YARA_ENGINE = YaraEngine()
    return _DEFAULT_YARA_ENGINE


def _get_default_rule_engine() -> RuleEngine:
    global _DEFAULT_RULE_ENGINE
    if _DEFAULT_RULE_ENGINE is None:
        _DEFAULT_RULE_ENGINE = RuleEngine()
    return _DEFAULT_RULE_ENGINE


def _extract_yara_findings(
    parsed_dict: dict[str, Any],
    *,
    raw_email: bytes | str | None = None,
    yara_engine: YaraEngine | None = None,
) -> list[dict[str, Any]]:
    """Build Module 08 YARA findings offline and in memory via the existing findings schema."""
    engine = yara_engine if yara_engine is not None else _get_default_yara_engine()
    if not engine.is_available():
        return []
    report = engine.scan_email(raw_email=raw_email, parsed_email=parsed_dict)
    return report.to_finding_signals()


def _extract_rule_findings(
    parsed_dict: dict[str, Any],
    *,
    raw_email: bytes | str | None = None,
    yara_engine: YaraEngine | None = None,
    rule_engine: RuleEngine | None = None,
    precomputed_analysis: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build Module 09 YAML rule findings reusing upstream analyzer outputs."""
    pre = precomputed_analysis or {}
    if pre.get("rule_report") is not None:
        return pre["rule_report"].to_finding_signals()

    engine = rule_engine if rule_engine is not None else _get_default_rule_engine()
    y_engine = yara_engine if yara_engine is not None else _get_default_yara_engine()
    report = engine.evaluate_email(
        raw_email=raw_email,
        parsed_email=parsed_dict,
        auth_result=pre.get("auth_result"),
        url_result=pre.get("url_result"),
        attachment_result=pre.get("attachment_result"),
        yara_report=pre.get("yara_report"),
        yara_engine=y_engine if pre.get("yara_report") is None else None,
    )
    return report.to_finding_signals()


def _escape_like(term: str) -> str:
    """Escape SQLite LIKE wildcard characters for literal substring matching."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _validate_iso_date_bound(value: str | None, *, field_name: str) -> str | None:
    if value is None:
        return None
    cleaned = _clean_text(value, field_name=field_name, max_length=64, required=False)
    if cleaned is None:
        return None
    try:
        parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"{field_name} must be a valid ISO-8601 date or timestamp.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = parsed.astimezone(timezone.utc)
    return parsed.isoformat()


class CaseRepository:
    """Parameterized SQLite repository for PhishTriage case management."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    # ------------------------------------------------------------------
    # Row mappers
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_summary(row: sqlite3.Row) -> CaseSummary:
        return CaseSummary(
            id=int(row["id"]),
            case_reference=row["case_reference"],
            title=row["title"],
            subject=row["subject"],
            sender=row["sender"],
            recipient=row["recipient"],
            message_id=row["message_id"],
            raw_sha256=row["raw_sha256"],
            status=row["status"],
            priority=row["priority"],
            risk_score=row["risk_score"],
            threat_class=row["threat_class"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            archived_at=row["archived_at"],
        )

    @staticmethod
    def _row_to_case(row: sqlite3.Row) -> CaseRecord:
        parsed_data = _safe_json_loads(row["parsed_email_json"])
        if not isinstance(parsed_data, dict):
            raise StorageError("Stored parsed email payload is not a JSON object.")
        return CaseRecord(
            id=int(row["id"]),
            case_reference=row["case_reference"],
            title=row["title"],
            subject=row["subject"],
            sender=row["sender"],
            recipient=row["recipient"],
            message_id=row["message_id"],
            raw_sha256=row["raw_sha256"],
            parsed_email=parsed_data,
            status=row["status"],
            priority=row["priority"],
            risk_score=row["risk_score"],
            threat_class=row["threat_class"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            archived_at=row["archived_at"],
        )

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> FindingRecord:
        return FindingRecord(
            id=int(row["id"]),
            case_id=int(row["case_id"]),
            source_module=row["source_module"],
            finding_type=row["finding_type"],
            title=row["title"],
            description=row["description"],
            severity=row["severity"],
            evidence=_safe_json_loads(row["evidence_json"]),
            created_at=row["created_at"],
        )

    @staticmethod
    def _row_to_ioc(row: sqlite3.Row) -> IOCRecord:
        return IOCRecord(
            id=int(row["id"]),
            indicator_type=row["indicator_type"],
            indicator_value=row["indicator_value"],
            normalized_value=row["normalized_value"],
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
        )

    @staticmethod
    def _row_to_case_ioc(row: sqlite3.Row) -> CaseIOCRecord:
        return CaseIOCRecord(
            id=int(row["id"]),
            case_id=int(row["case_id"]),
            indicator_type=row["indicator_type"],
            indicator_value=row["indicator_value"],
            normalized_value=row["normalized_value"],
            source=row["source"],
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
            linked_at=row["created_at"],
        )

    @staticmethod
    def _row_to_note(row: sqlite3.Row) -> NoteRecord:
        return NoteRecord(
            id=int(row["id"]),
            case_id=int(row["case_id"]),
            author=row["author"],
            note=row["note"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    @staticmethod
    def _row_to_activity(row: sqlite3.Row) -> ActivityRecord:
        return ActivityRecord(
            id=int(row["id"]),
            case_id=int(row["case_id"]),
            action=row["action"],
            previous_value=row["previous_value"],
            new_value=row["new_value"],
            actor=row["actor"],
            created_at=row["created_at"],
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _require_case_row(self, case_id: int) -> sqlite3.Row:
        valid_id = _validate_positive_int(case_id, field_name="case_id")
        row = self._conn.execute(
            "SELECT * FROM cases WHERE id = ?",
            (valid_id,),
        ).fetchone()
        if row is None:
            raise CaseNotFoundError(f"Case {valid_id} not found.")
        return row

    def _record_activity(
        self,
        *,
        case_id: int,
        action: str,
        previous_value: str | None,
        new_value: str | None,
        actor: str,
        timestamp: str,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO case_activity (case_id, action, previous_value, new_value, actor, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (case_id, action, previous_value, new_value, actor, timestamp),
        )

    # ------------------------------------------------------------------
    # Case CRUD & Lifecycle
    # ------------------------------------------------------------------

    def create_case(
        self,
        parsed_email: ParsedEmail | dict[str, Any],
        *,
        raw_sha256: str | None = None,
        title: str | None = None,
        priority: str = "MEDIUM",
        actor: str | None = None,
        record_parser_findings: bool = True,
        record_auth_findings: bool | None = None,
        record_url_findings: bool | None = None,
        record_attachment_findings: bool | None = None,
        record_yara_findings: bool | None = None,
        record_rule_findings: bool | None = None,
        record_iocs: bool | None = None,
        record_risk_score: bool | None = None,
        record_escalation: bool | None = None,
        yara_engine: YaraEngine | None = None,
        rule_engine: RuleEngine | None = None,
        precomputed_analysis: dict[str, Any] | None = None,
        raw_email: bytes | str | None = None,
    ) -> CaseRecord:
        """Persist a parsed email as a new investigation case."""
        if isinstance(parsed_email, ParsedEmail):
            parsed_dict = parsed_email.to_dict()
            fingerprint = raw_sha256 or parsed_email.raw_sha256
        elif isinstance(parsed_email, dict):
            parsed_dict = parsed_email
            fingerprint = raw_sha256 or parsed_email.get("raw_sha256")
        else:
            raise ValidationError("parsed_email must be a ParsedEmail or dict.")

        validated_sha256 = _validate_sha256(fingerprint)
        validated_priority = _validate_priority(priority)
        actor_label = (
            _clean_text(actor, field_name="actor", max_length=MAX_AUTHOR_LENGTH)
            or _DEFAULT_ACTOR
        )

        headers = parsed_dict.get("headers") or {}
        raw_subject = headers.get("subject")
        subject = (
            str(raw_subject).strip()[:MAX_METADATA_FIELD_LENGTH]
            if isinstance(raw_subject, str) and raw_subject.strip()
            else None
        )
        sender = _format_primary_sender(parsed_dict)
        recipient = _format_primary_recipient(parsed_dict)
        raw_msg_id = headers.get("message_id")
        message_id = (
            str(raw_msg_id).strip()[:MAX_METADATA_FIELD_LENGTH]
            if isinstance(raw_msg_id, str) and raw_msg_id.strip()
            else None
        )

        resolved_title = _clean_text(
            title,
            field_name="title",
            max_length=MAX_TITLE_LENGTH,
        ) or (subject[:MAX_TITLE_LENGTH] if subject else "Untitled Email Investigation")

        parsed_json = _safe_json_dumps(parsed_dict)
        now = utc_now_iso()

        should_record_risk = (
            record_parser_findings if record_risk_score is None else record_risk_score
        )
        should_record_escalation = (
            should_record_risk if record_escalation is None else record_escalation
        )
        if should_record_risk:
            from app.scoring.schema import apply_scoring_migrations

            apply_scoring_migrations(self._conn)
        if should_record_escalation:
            from app.escalation.schema import apply_escalation_migrations

            apply_escalation_migrations(self._conn)

        # Retry rare case_reference collisions deterministically
        try:
            with transaction(self._conn):
                case_id: int | None = None
                case_ref = ""
                for _attempt in range(5):
                    candidate_ref = _generate_case_reference()
                    try:
                        cursor = self._conn.execute(
                            """
                            INSERT INTO cases (
                                case_reference, title, subject, sender, recipient,
                                message_id, raw_sha256, parsed_email_json,
                                status, priority, risk_score, threat_class,
                                created_at, updated_at, archived_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'NEW', ?, NULL, NULL, ?, ?, NULL)
                            """,
                            (
                                candidate_ref,
                                resolved_title,
                                subject,
                                sender,
                                recipient,
                                message_id,
                                validated_sha256,
                                parsed_json,
                                validated_priority,
                                now,
                                now,
                            ),
                        )
                        case_id = int(cursor.lastrowid)
                        case_ref = candidate_ref
                        break
                    except sqlite3.IntegrityError:
                        continue

                if case_id is None:
                    raise StorageError("Unable to generate a unique case reference.")

                self._record_activity(
                    case_id=case_id,
                    action="CASE_CREATED",
                    previous_value=None,
                    new_value=f"reference={case_ref}; status=NEW; priority={validated_priority}",
                    actor=actor_label,
                    timestamp=now,
                )

                pre = precomputed_analysis or {}
                initial_findings: list[dict[str, Any]] = []
                if record_parser_findings:
                    initial_findings.extend(_extract_parser_findings(parsed_dict))
                should_record_auth = (
                    record_parser_findings
                    if record_auth_findings is None
                    else record_auth_findings
                )
                auth_obj = pre.get("auth_result")
                if should_record_auth:
                    if auth_obj is None:
                        auth_obj = analyze_email_auth(parsed_dict, enable_dns=False)
                    initial_findings.extend(
                        {
                            "source_module": "email_auth",
                            "finding_type": s.finding_type,
                            "title": s.title,
                            "description": s.description,
                            "severity": s.severity,
                            "evidence": s.evidence,
                        }
                        for s in auth_obj.findings
                    )
                should_record_urls = (
                    record_parser_findings
                    if record_url_findings is None
                    else record_url_findings
                )
                url_obj = pre.get("url_result")
                if should_record_urls:
                    if url_obj is None:
                        url_obj = analyze_email_urls(parsed_dict)
                    initial_findings.extend(
                        {
                            "source_module": "url_analyzer",
                            "finding_type": s.finding_type,
                            "title": s.title,
                            "description": s.description,
                            "severity": s.severity,
                            "evidence": s.evidence,
                        }
                        for s in url_obj.findings
                    )
                should_record_attachments = (
                    record_parser_findings
                    if record_attachment_findings is None
                    else record_attachment_findings
                )
                att_obj = pre.get("attachment_result")
                if should_record_attachments:
                    if att_obj is None:
                        _inspector = AttachmentInspector()
                        att_obj = (
                            _inspector.inspect_raw_email(raw_email)
                            if raw_email is not None
                            else _inspector.inspect_parsed_metadata(parsed_dict)
                        )
                    initial_findings.extend(
                        {
                            "source_module": "attachment_inspector",
                            "finding_type": s.finding_type,
                            "title": s.title,
                            "description": s.description,
                            "severity": s.severity,
                            "evidence": s.evidence,
                        }
                        for s in att_obj.findings
                    )
                should_record_yara = (
                    record_parser_findings
                    if record_yara_findings is None
                    else record_yara_findings
                )
                yara_rep = pre.get("yara_report")
                if should_record_yara:
                    if yara_rep is None:
                        _y_engine = yara_engine if yara_engine is not None else _get_default_yara_engine()
                        if _y_engine.is_available():
                            yara_rep = _y_engine.scan_email(raw_email=raw_email, parsed_email=parsed_dict)
                    if yara_rep is not None:
                        initial_findings.extend(yara_rep.to_finding_signals())
                should_record_rules = (
                    record_parser_findings
                    if record_rule_findings is None
                    else record_rule_findings
                )
                rule_rep = pre.get("rule_report")
                if should_record_rules:
                    if rule_rep is None:
                        _r_engine = rule_engine if rule_engine is not None else _get_default_rule_engine()
                        _y_engine_r = yara_engine if yara_engine is not None else _get_default_yara_engine()
                        rule_rep = _r_engine.evaluate_email(
                            raw_email=raw_email,
                            parsed_email=parsed_dict,
                            auth_result=auth_obj,
                            url_result=url_obj,
                            attachment_result=att_obj,
                            yara_report=yara_rep,
                            yara_engine=_y_engine_r if yara_rep is None else None,
                        )
                    initial_findings.extend(rule_rep.to_finding_signals())

                for item in initial_findings:
                    ev_json = _safe_json_dumps(item["evidence"])
                    cur_f = self._conn.execute(
                        """
                        INSERT INTO findings (
                            case_id, source_module, finding_type, title,
                            description, severity, evidence_json, created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            case_id,
                            item["source_module"],
                            item["finding_type"],
                            item["title"],
                            item["description"],
                            item["severity"],
                            ev_json,
                            now,
                        ),
                    )
                    if (
                        item.get("source_module") == "rule_engine"
                        and isinstance(item.get("evidence"), dict)
                        and item["evidence"].get("finding_id")
                    ):
                        self._conn.execute(
                            """
                            INSERT OR IGNORE INTO finding_identities (
                                case_id, source_module, external_finding_id, finding_row_id, created_at
                            )
                            VALUES (?, 'rule_engine', ?, ?, ?)
                            """,
                            (
                                case_id,
                                str(item["evidence"]["finding_id"]),
                                int(cur_f.lastrowid),
                                now,
                            ),
                        )

                # Index Module 10 IOC observations reusing precomputed outputs (zero repeat scans)
                should_record_iocs = (
                    record_parser_findings if record_iocs is None else record_iocs
                )
                if should_record_iocs:
                    from app.ioc.extractor import IOCExtractor
                    from app.ioc.repository import IOCRepository

                    persisted_yara_list = [
                        f for f in initial_findings if f.get("source_module") == "yara_engine"
                    ]
                    persisted_rule_list = [
                        f for f in initial_findings if f.get("source_module") == "rule_engine"
                    ]
                    ioc_report = IOCExtractor().extract_from_email(
                        parsed_email=parsed_dict,
                        auth_result=auth_obj,
                        url_result=url_obj,
                        attachment_result=att_obj,
                        yara_report=yara_rep,
                        rule_report=rule_rep,
                        persisted_yara_findings=(
                            persisted_yara_list if yara_rep is None else None
                        ),
                        persisted_rule_findings=(
                            persisted_rule_list if rule_rep is None else None
                        ),
                        case_id=case_id,
                        provenance="live_extraction" if raw_email is not None else "case_creation",
                        observed_at=now,
                    )
                    IOCRepository(self._conn).record_observations(
                        ioc_report.observations, case_id=case_id
                    )

                if should_record_risk and (rule_rep is not None or yara_rep is not None):
                    from app.ioc.repository import IOCRepository
                    from app.scoring.engine import RiskScoringEngine
                    from app.scoring.service import ScoringService

                    case_iocs = (
                        IOCRepository(self._conn).get_case_iocs(case_id)
                        if should_record_iocs
                        else []
                    )
                    assessment = RiskScoringEngine().score_from_reports(
                        rule_report=rule_rep,
                        ioc_records=case_iocs,
                        parsed_email=parsed_dict,
                        auth_result=auth_obj,
                        url_result=url_obj,
                        attachment_result=att_obj,
                        yara_report=yara_rep,
                    )
                    ScoringService(self._conn).save_case_assessment(
                        case_id,
                        assessment,
                        case_reference=case_ref,
                        record_activity=False,
                    )

                    if should_record_escalation:
                        from app.escalation.advisor import EscalationAdvisor
                        from app.escalation.service import EscalationService

                        esc_plan = EscalationAdvisor().advise(
                            assessment=assessment,
                            ioc_records=case_iocs,
                            subject=subject,
                            sender=sender,
                            recipient=recipient,
                            case_id=case_id,
                            case_reference=case_ref,
                        )
                        EscalationService(self._conn).save_case_escalation(
                            case_id,
                            esc_plan,
                            case_reference=case_ref,
                            apply_recommendation=False,
                            record_activity=False,
                        )
        except sqlite3.Error as exc:
            logger.error("Failed to create case: %s", type(exc).__name__)
            raise StorageError("Database error while creating case.") from exc

        logger.info("Created case id=%d ref=%s priority=%s", case_id, case_ref, validated_priority)
        return self.get_case(case_id)

    def get_case(self, case_id: int) -> CaseRecord:
        """Retrieve a full investigation case by numeric ID."""
        row = self._require_case_row(case_id)
        return self._row_to_case(row)

    def find_case_references_by_sha256(self, raw_sha256: str) -> list[str]:
        """Return case references matching an exact raw email SHA-256 fingerprint."""
        validated = _validate_sha256(raw_sha256)
        rows = self._conn.execute(
            "SELECT case_reference FROM cases WHERE raw_sha256 = ? ORDER BY id ASC",
            (validated,),
        ).fetchall()
        return [str(row["case_reference"]) for row in rows]

    def list_cases(
        self,
        *,
        search: str | None = None,
        status: str | None = None,
        priority: str | None = None,
        created_from: str | None = None,
        created_to: str | None = None,
        archived: bool | None = False,
        sort_by: str = "created_at",
        sort_dir: str = "desc",
        page: int = 1,
        page_size: int = 20,
        max_page_size: int = 100,
    ) -> PaginatedCases:
        """List cases with parameterized search, filtering, allowlisted sorting, and pagination."""
        valid_page = _validate_positive_int(page, field_name="page")
        valid_page_size = _validate_positive_int(page_size, field_name="page_size")
        if valid_page_size > max_page_size:
            raise ValidationError(f"page_size cannot exceed {max_page_size}.")

        if sort_by not in SORT_FIELD_MAP:
            raise ValidationError(
                f"Invalid sort_by '{sort_by}'. Allowed: {', '.join(sorted(SORT_FIELD_MAP))}."
            )
        normalized_dir = sort_dir.strip().lower() if isinstance(sort_dir, str) else ""
        if normalized_dir not in SORT_DIRECTIONS:
            raise ValidationError("Invalid sort_dir. Allowed: asc, desc.")

        clauses: list[str] = []
        params: list[Any] = []

        cleaned_search = _clean_text(
            search, field_name="search", max_length=MAX_SEARCH_LENGTH
        )
        if cleaned_search:
            pattern = f"%{_escape_like(cleaned_search)}%"
            clauses.append(
                "("
                "case_reference LIKE ? ESCAPE '\\' OR "
                "COALESCE(subject, '') LIKE ? ESCAPE '\\' OR "
                "COALESCE(sender, '') LIKE ? ESCAPE '\\' OR "
                "COALESCE(recipient, '') LIKE ? ESCAPE '\\' OR "
                "COALESCE(message_id, '') LIKE ? ESCAPE '\\' OR "
                "raw_sha256 LIKE ? ESCAPE '\\'"
                ")"
            )
            params.extend([pattern] * 6)

        if status is not None and str(status).strip() != "":
            clauses.append("status = ?")
            params.append(_validate_status(status))

        if priority is not None and str(priority).strip() != "":
            clauses.append("priority = ?")
            params.append(_validate_priority(priority))

        from_bound = _validate_iso_date_bound(created_from, field_name="created_from")
        if from_bound is not None:
            clauses.append("created_at >= ?")
            params.append(from_bound)

        to_bound = _validate_iso_date_bound(created_to, field_name="created_to")
        if to_bound is not None:
            clauses.append("created_at <= ?")
            params.append(to_bound)

        if archived is True:
            clauses.append("archived_at IS NOT NULL")
        elif archived is False:
            clauses.append("archived_at IS NULL")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order_expr = SORT_FIELD_MAP[sort_by]
        order_dir = "ASC" if normalized_dir == "asc" else "DESC"
        offset = (valid_page - 1) * valid_page_size

        try:
            total_row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM cases {where_sql}",
                tuple(params),
            ).fetchone()
            total = int(total_row["cnt"]) if total_row else 0

            rows = self._conn.execute(
                f"""
                SELECT
                    id, case_reference, title, subject, sender, recipient,
                    message_id, raw_sha256, status, priority, risk_score,
                    threat_class, created_at, updated_at, archived_at
                FROM cases
                {where_sql}
                ORDER BY {order_expr} {order_dir}, id {order_dir}
                LIMIT ? OFFSET ?
                """,
                (*params, valid_page_size, offset),
            ).fetchall()
        except sqlite3.Error as exc:
            logger.error("Failed to list cases: %s", type(exc).__name__)
            raise StorageError("Database error while listing cases.") from exc

        total_pages = math.ceil(total / valid_page_size) if total > 0 else 0
        return PaginatedCases(
            items=[self._row_to_summary(row) for row in rows],
            total=total,
            page=valid_page,
            page_size=valid_page_size,
            total_pages=total_pages,
        )

    def update_case(
        self,
        case_id: int,
        *,
        title: str | None = None,
        priority: str | None = None,
        actor: str | None = None,
    ) -> CaseRecord:
        """Update mutable case metadata (title and/or priority)."""
        row = self._require_case_row(case_id)
        actor_label = (
            _clean_text(actor, field_name="actor", max_length=MAX_AUTHOR_LENGTH)
            or _DEFAULT_ACTOR
        )

        updates: dict[str, Any] = {}
        activity_entries: list[tuple[str, str | None, str | None]] = []

        if title is not None:
            new_title = _clean_text(
                title,
                field_name="title",
                max_length=MAX_TITLE_LENGTH,
                required=True,
                allow_none=False,
            )
            if new_title != row["title"]:
                updates["title"] = new_title
                activity_entries.append(("TITLE_UPDATED", row["title"], new_title))

        if priority is not None:
            new_priority = _validate_priority(priority)
            if new_priority != row["priority"]:
                updates["priority"] = new_priority
                activity_entries.append(("PRIORITY_CHANGED", row["priority"], new_priority))

        if not updates:
            return self._row_to_case(row)

        now = utc_now_iso()
        updates["updated_at"] = now
        set_clause = ", ".join(f"{col} = ?" for col in updates)
        params = (*updates.values(), int(row["id"]))

        try:
            with transaction(self._conn):
                self._conn.execute(f"UPDATE cases SET {set_clause} WHERE id = ?", params)
                for action, prev_val, new_val in activity_entries:
                    self._record_activity(
                        case_id=int(row["id"]),
                        action=action,
                        previous_value=prev_val,
                        new_value=new_val,
                        actor=actor_label,
                        timestamp=now,
                    )
        except sqlite3.Error as exc:
            logger.error("Failed to update case id=%s: %s", case_id, type(exc).__name__)
            raise StorageError("Database error while updating case.") from exc

        return self.get_case(int(row["id"]))

    def change_status(
        self,
        case_id: int,
        new_status: str,
        *,
        actor: str | None = None,
    ) -> CaseRecord:
        """Transition a case to a new workflow status if permitted."""
        row = self._require_case_row(case_id)
        target_status = _validate_status(new_status)
        current_status = str(row["status"])
        actor_label = (
            _clean_text(actor, field_name="actor", max_length=MAX_AUTHOR_LENGTH)
            or _DEFAULT_ACTOR
        )

        allowed_targets = ALLOWED_STATUS_TRANSITIONS.get(current_status, frozenset())
        if target_status not in allowed_targets:
            raise InvalidStatusTransitionError(
                f"Cannot transition case status from {current_status} to {target_status}."
            )

        now = utc_now_iso()
        try:
            with transaction(self._conn):
                self._conn.execute(
                    "UPDATE cases SET status = ?, updated_at = ? WHERE id = ?",
                    (target_status, now, int(row["id"])),
                )
                self._record_activity(
                    case_id=int(row["id"]),
                    action="STATUS_CHANGED",
                    previous_value=current_status,
                    new_value=target_status,
                    actor=actor_label,
                    timestamp=now,
                )
        except sqlite3.Error as exc:
            logger.error("Failed to change case status id=%s: %s", case_id, type(exc).__name__)
            raise StorageError("Database error while changing case status.") from exc

        logger.info(
            "Case id=%d status changed %s -> %s",
            int(row["id"]),
            current_status,
            target_status,
        )
        return self.get_case(int(row["id"]))

    def archive_case(self, case_id: int, *, actor: str | None = None) -> CaseRecord:
        """Soft-delete/archive a case while preserving status and all evidence."""
        row = self._require_case_row(case_id)
        if row["archived_at"] is not None:
            raise ConflictError(f"Case {int(row['id'])} is already archived.")

        actor_label = (
            _clean_text(actor, field_name="actor", max_length=MAX_AUTHOR_LENGTH)
            or _DEFAULT_ACTOR
        )
        now = utc_now_iso()
        try:
            with transaction(self._conn):
                self._conn.execute(
                    "UPDATE cases SET archived_at = ?, updated_at = ? WHERE id = ?",
                    (now, now, int(row["id"])),
                )
                self._record_activity(
                    case_id=int(row["id"]),
                    action="CASE_ARCHIVED",
                    previous_value=f"status={row['status']}; archived=false",
                    new_value=f"status={row['status']}; archived=true",
                    actor=actor_label,
                    timestamp=now,
                )
        except sqlite3.Error as exc:
            logger.error("Failed to archive case id=%s: %s", case_id, type(exc).__name__)
            raise StorageError("Database error while archiving case.") from exc

        logger.info("Archived case id=%d", int(row["id"]))
        return self.get_case(int(row["id"]))

    def restore_case(self, case_id: int, *, actor: str | None = None) -> CaseRecord:
        """Restore a previously archived case without altering its investigation status."""
        row = self._require_case_row(case_id)
        if row["archived_at"] is None:
            raise ConflictError(f"Case {int(row['id'])} is not archived.")

        actor_label = (
            _clean_text(actor, field_name="actor", max_length=MAX_AUTHOR_LENGTH)
            or _DEFAULT_ACTOR
        )
        now = utc_now_iso()
        try:
            with transaction(self._conn):
                self._conn.execute(
                    "UPDATE cases SET archived_at = NULL, updated_at = ? WHERE id = ?",
                    (now, int(row["id"])),
                )
                self._record_activity(
                    case_id=int(row["id"]),
                    action="CASE_RESTORED",
                    previous_value=f"status={row['status']}; archived=true",
                    new_value=f"status={row['status']}; archived=false",
                    actor=actor_label,
                    timestamp=now,
                )
        except sqlite3.Error as exc:
            logger.error("Failed to restore case id=%s: %s", case_id, type(exc).__name__)
            raise StorageError("Database error while restoring case.") from exc

        logger.info("Restored case id=%d", int(row["id"]))
        return self.get_case(int(row["id"]))

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    def add_finding(
        self,
        case_id: int,
        *,
        source_module: str,
        finding_type: str,
        title: str,
        description: str | None = None,
        severity: str = "INFO",
        evidence: dict[str, Any] | list[Any] | None = None,
    ) -> FindingRecord:
        """Attach an analysis finding to an existing case."""
        row = self._require_case_row(case_id)
        clean_source = _clean_text(
            source_module,
            field_name="source_module",
            max_length=MAX_SOURCE_MODULE_LENGTH,
            required=True,
            allow_none=False,
        )
        clean_type = _clean_text(
            finding_type,
            field_name="finding_type",
            max_length=MAX_FINDING_TYPE_LENGTH,
            required=True,
            allow_none=False,
        )
        clean_title = _clean_text(
            title,
            field_name="title",
            max_length=MAX_FINDING_TITLE_LENGTH,
            required=True,
            allow_none=False,
        )
        clean_desc = _clean_text(
            description,
            field_name="description",
            max_length=MAX_FINDING_DESCRIPTION_LENGTH,
        )
        valid_severity = _validate_severity(severity)
        evidence_json = _safe_json_dumps(evidence) if evidence is not None else None
        now = utc_now_iso()

        try:
            with transaction(self._conn):
                cursor = self._conn.execute(
                    """
                    INSERT INTO findings (
                        case_id, source_module, finding_type, title,
                        description, severity, evidence_json, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        int(row["id"]),
                        clean_source,
                        clean_type,
                        clean_title,
                        clean_desc,
                        valid_severity,
                        evidence_json,
                        now,
                    ),
                )
                finding_id = int(cursor.lastrowid)
                self._conn.execute(
                    "UPDATE cases SET updated_at = ? WHERE id = ?",
                    (now, int(row["id"])),
                )
        except sqlite3.Error as exc:
            logger.error("Failed to add finding to case id=%s: %s", case_id, type(exc).__name__)
            raise StorageError("Database error while adding finding.") from exc

        created = self._conn.execute(
            "SELECT * FROM findings WHERE id = ?",
            (finding_id,),
        ).fetchone()
        return self._row_to_finding(created)

    def get_findings(self, case_id: int) -> list[FindingRecord]:
        """Retrieve all findings associated with a case."""
        row = self._require_case_row(case_id)
        rows = self._conn.execute(
            "SELECT * FROM findings WHERE case_id = ? ORDER BY created_at ASC, id ASC",
            (int(row["id"]),),
        ).fetchall()
        return [self._row_to_finding(r) for r in rows]

    def save_rule_findings(
        self,
        case_id: int,
        finding_signals: list[dict[str, Any]],
    ) -> tuple[list[FindingRecord], int]:
        """Concurrency-safely persist Module 09 rule_engine findings without duplicates.

        Moves deduplication checks strictly inside ``BEGIN IMMEDIATE`` and enforces
        database-level uniqueness via ``finding_identities`` (preserving legacy rows).
        Includes bounded retry on transient SQLite lock contention.

        Returns (newly_inserted_records, skipped_duplicate_count).
        """
        from app.ioc.schema import apply_ioc_migrations

        case_row = self._require_case_row(case_id)
        cid = int(case_row["id"])
        apply_ioc_migrations(self._conn)

        inserted_ids: list[int] = []
        skipped_dupes = 0
        now = utc_now_iso()

        max_attempts = 5
        for attempt in range(max_attempts):
            inserted_ids = []
            skipped_dupes = 0
            try:
                with transaction(self._conn):
                    # Check legacy findings inside the write transaction as well
                    existing_rows = self._conn.execute(
                        "SELECT evidence_json FROM findings WHERE case_id = ? AND source_module = 'rule_engine'",
                        (cid,),
                    ).fetchall()
                    existing_ids: set[str] = set()
                    for r in existing_rows:
                        ev = _safe_json_loads(r["evidence_json"])
                        if isinstance(ev, dict) and ev.get("finding_id"):
                            existing_ids.add(str(ev["finding_id"]))

                    id_rows = self._conn.execute(
                        "SELECT external_finding_id FROM finding_identities "
                        "WHERE case_id = ? AND source_module = 'rule_engine'",
                        (cid,),
                    ).fetchall()
                    for r in id_rows:
                        existing_ids.add(str(r["external_finding_id"]))

                    for item in finding_signals:
                        ev_payload = item.get("evidence")
                        fid = (
                            str(ev_payload["finding_id"])
                            if isinstance(ev_payload, dict) and ev_payload.get("finding_id")
                            else None
                        )
                        if fid and fid in existing_ids:
                            skipped_dupes += 1
                            continue

                        if fid:
                            claim = self._conn.execute(
                                """
                                INSERT OR IGNORE INTO finding_identities (
                                    case_id, source_module, external_finding_id, finding_row_id, created_at
                                )
                                VALUES (?, 'rule_engine', ?, NULL, ?)
                                """,
                                (cid, fid, now),
                            )
                            if claim.rowcount == 0:
                                skipped_dupes += 1
                                existing_ids.add(fid)
                                continue
                            existing_ids.add(fid)

                        clean_title = _clean_text(
                            item.get("title"),
                            field_name="title",
                            max_length=MAX_FINDING_TITLE_LENGTH,
                            required=True,
                            allow_none=False,
                        )
                        clean_desc = _clean_text(
                            item.get("description"),
                            field_name="description",
                            max_length=MAX_FINDING_DESCRIPTION_LENGTH,
                        )
                        valid_severity = _validate_severity(item.get("severity", "INFO"))
                        evidence_json = _safe_json_dumps(ev_payload) if ev_payload is not None else None
                        cursor = self._conn.execute(
                            """
                            INSERT INTO findings (
                                case_id, source_module, finding_type, title,
                                description, severity, evidence_json, created_at
                            )
                            VALUES (?, 'rule_engine', 'rule_match', ?, ?, ?, ?, ?)
                            """,
                            (cid, clean_title, clean_desc, valid_severity, evidence_json, now),
                        )
                        new_row_id = int(cursor.lastrowid)
                        inserted_ids.append(new_row_id)
                        if fid:
                            self._conn.execute(
                                """
                                UPDATE finding_identities
                                SET finding_row_id = ?
                                WHERE case_id = ? AND source_module = 'rule_engine' AND external_finding_id = ?
                                """,
                                (new_row_id, cid, fid),
                            )

                    if inserted_ids:
                        self._conn.execute(
                            "UPDATE cases SET updated_at = ? WHERE id = ?",
                            (now, cid),
                        )
                break
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt < max_attempts - 1:
                    time.sleep(0.02 * (2**attempt))
                    continue
                logger.error("Failed to persist rule findings for case id=%s: %s", case_id, type(exc).__name__)
                raise StorageError("Database error while saving rule findings.") from exc
            except sqlite3.Error as exc:
                logger.error("Failed to persist rule findings for case id=%s: %s", case_id, type(exc).__name__)
                raise StorageError("Database error while saving rule findings.") from exc

        inserted_records: list[FindingRecord] = []
        if inserted_ids:
            placeholders = ",".join("?" for _ in inserted_ids)
            rows = self._conn.execute(
                f"SELECT * FROM findings WHERE id IN ({placeholders}) ORDER BY id ASC",
                tuple(inserted_ids),
            ).fetchall()
            inserted_records = [self._row_to_finding(r) for r in rows]
        return inserted_records, skipped_dupes

    # ------------------------------------------------------------------
    # Indicators of Compromise (IOC) & Case-IOC associations
    # ------------------------------------------------------------------

    def upsert_ioc(self, indicator_type: str, indicator_value: str) -> IOCRecord:
        """Create a normalized IOC or update its last_seen_at timestamp if it exists."""
        ioc_type, display_val, normalized_val = _normalize_ioc(indicator_type, indicator_value)
        now = utc_now_iso()
        try:
            with transaction(self._conn):
                self._conn.execute(
                    """
                    INSERT INTO iocs (
                        indicator_type, indicator_value, normalized_value,
                        first_seen_at, last_seen_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(indicator_type, normalized_value)
                    DO UPDATE SET last_seen_at = excluded.last_seen_at
                    """,
                    (ioc_type, display_val, normalized_val, now, now),
                )
        except sqlite3.Error as exc:
            logger.error("Failed to upsert IOC: %s", type(exc).__name__)
            raise StorageError("Database error while persisting IOC.") from exc

        row = self._conn.execute(
            "SELECT * FROM iocs WHERE indicator_type = ? AND normalized_value = ?",
            (ioc_type, normalized_val),
        ).fetchone()
        return self._row_to_ioc(row)

    def associate_ioc(
        self,
        case_id: int,
        indicator_type: str,
        indicator_value: str,
        *,
        source: str,
    ) -> CaseIOCRecord:
        """Upsert an IOC and link it to a case without creating duplicate associations."""
        case_row = self._require_case_row(case_id)
        ioc_type, display_val, normalized_val = _normalize_ioc(indicator_type, indicator_value)
        clean_source = _clean_text(
            source,
            field_name="source",
            max_length=MAX_IOC_SOURCE_LENGTH,
            required=True,
            allow_none=False,
        )
        now = utc_now_iso()

        try:
            with transaction(self._conn):
                self._conn.execute(
                    """
                    INSERT INTO iocs (
                        indicator_type, indicator_value, normalized_value,
                        first_seen_at, last_seen_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(indicator_type, normalized_value)
                    DO UPDATE SET last_seen_at = excluded.last_seen_at
                    """,
                    (ioc_type, display_val, normalized_val, now, now),
                )
                ioc_row = self._conn.execute(
                    "SELECT id FROM iocs WHERE indicator_type = ? AND normalized_value = ?",
                    (ioc_type, normalized_val),
                ).fetchone()
                ioc_id = int(ioc_row["id"])

                self._conn.execute(
                    """
                    INSERT INTO case_iocs (case_id, ioc_id, source, created_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(case_id, ioc_id) DO NOTHING
                    """,
                    (int(case_row["id"]), ioc_id, clean_source, now),
                )
        except sqlite3.Error as exc:
            logger.error("Failed to associate IOC with case id=%s: %s", case_id, type(exc).__name__)
            raise StorageError("Database error while associating IOC.") from exc

        joined = self._conn.execute(
            """
            SELECT
                i.id, ci.case_id, i.indicator_type, i.indicator_value,
                i.normalized_value, ci.source, i.first_seen_at,
                i.last_seen_at, ci.created_at
            FROM case_iocs ci
            JOIN iocs i ON i.id = ci.ioc_id
            WHERE ci.case_id = ? AND ci.ioc_id = ?
            """,
            (int(case_row["id"]), ioc_id),
        ).fetchone()
        return self._row_to_case_ioc(joined)

    def get_case_iocs(self, case_id: int) -> list[CaseIOCRecord]:
        """Retrieve all IOCs associated with a case."""
        case_row = self._require_case_row(case_id)
        rows = self._conn.execute(
            """
            SELECT
                i.id, ci.case_id, i.indicator_type, i.indicator_value,
                i.normalized_value, ci.source, i.first_seen_at,
                i.last_seen_at, ci.created_at
            FROM case_iocs ci
            JOIN iocs i ON i.id = ci.ioc_id
            WHERE ci.case_id = ?
            ORDER BY ci.created_at ASC, i.id ASC
            """,
            (int(case_row["id"]),),
        ).fetchall()
        return [self._row_to_case_ioc(r) for r in rows]

    # ------------------------------------------------------------------
    # Analyst Notes
    # ------------------------------------------------------------------

    def add_note(
        self,
        case_id: int,
        note: str,
        *,
        author: str | None = None,
    ) -> NoteRecord:
        """Add an analyst note to a case and record an activity entry."""
        case_row = self._require_case_row(case_id)
        clean_note = _clean_text(
            note,
            field_name="note",
            max_length=MAX_NOTE_LENGTH,
            required=True,
            allow_none=False,
        )
        author_label = (
            _clean_text(author, field_name="author", max_length=MAX_AUTHOR_LENGTH)
            or _DEFAULT_ACTOR
        )
        assert clean_note is not None
        now = utc_now_iso()

        try:
            with transaction(self._conn):
                cursor = self._conn.execute(
                    """
                    INSERT INTO analyst_notes (case_id, author, note, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (int(case_row["id"]), author_label, clean_note, now, now),
                )
                note_id = int(cursor.lastrowid)
                self._conn.execute(
                    "UPDATE cases SET updated_at = ? WHERE id = ?",
                    (now, int(case_row["id"])),
                )
                self._record_activity(
                    case_id=int(case_row["id"]),
                    action="NOTE_ADDED",
                    previous_value=None,
                    new_value=f"note_id={note_id}; length={len(clean_note)}",
                    actor=author_label,
                    timestamp=now,
                )
        except sqlite3.Error as exc:
            logger.error("Failed to add note to case id=%s: %s", case_id, type(exc).__name__)
            raise StorageError("Database error while adding note.") from exc

        row = self._conn.execute(
            "SELECT * FROM analyst_notes WHERE id = ?",
            (note_id,),
        ).fetchone()
        return self._row_to_note(row)

    def update_note(
        self,
        case_id: int,
        note_id: int,
        note: str,
        *,
        actor: str | None = None,
    ) -> NoteRecord:
        """Edit an existing analyst note and record an activity entry."""
        case_row = self._require_case_row(case_id)
        valid_note_id = _validate_positive_int(note_id, field_name="note_id")
        clean_note = _clean_text(
            note,
            field_name="note",
            max_length=MAX_NOTE_LENGTH,
            required=True,
            allow_none=False,
        )
        actor_label = (
            _clean_text(actor, field_name="actor", max_length=MAX_AUTHOR_LENGTH)
            or _DEFAULT_ACTOR
        )
        assert clean_note is not None

        existing = self._conn.execute(
            "SELECT * FROM analyst_notes WHERE id = ? AND case_id = ?",
            (valid_note_id, int(case_row["id"])),
        ).fetchone()
        if existing is None:
            raise CaseNotFoundError(f"Note {valid_note_id} not found for case {int(case_row['id'])}.")

        now = utc_now_iso()
        try:
            with transaction(self._conn):
                self._conn.execute(
                    "UPDATE analyst_notes SET note = ?, updated_at = ? WHERE id = ?",
                    (clean_note, now, valid_note_id),
                )
                self._conn.execute(
                    "UPDATE cases SET updated_at = ? WHERE id = ?",
                    (now, int(case_row["id"])),
                )
                self._record_activity(
                    case_id=int(case_row["id"]),
                    action="NOTE_UPDATED",
                    previous_value=f"note_id={valid_note_id}; length={len(existing['note'])}",
                    new_value=f"note_id={valid_note_id}; length={len(clean_note)}",
                    actor=actor_label,
                    timestamp=now,
                )
        except sqlite3.Error as exc:
            logger.error("Failed to update note id=%s: %s", note_id, type(exc).__name__)
            raise StorageError("Database error while updating note.") from exc

        updated = self._conn.execute(
            "SELECT * FROM analyst_notes WHERE id = ?",
            (valid_note_id,),
        ).fetchone()
        return self._row_to_note(updated)

    def get_notes(self, case_id: int) -> list[NoteRecord]:
        """Retrieve all analyst notes for a case in chronological order."""
        case_row = self._require_case_row(case_id)
        rows = self._conn.execute(
            "SELECT * FROM analyst_notes WHERE case_id = ? ORDER BY created_at ASC, id ASC",
            (int(case_row["id"]),),
        ).fetchall()
        return [self._row_to_note(r) for r in rows]

    # ------------------------------------------------------------------
    # Activity History
    # ------------------------------------------------------------------

    def get_activity(self, case_id: int) -> list[ActivityRecord]:
        """Retrieve the investigation activity history for a case."""
        case_row = self._require_case_row(case_id)
        rows = self._conn.execute(
            "SELECT * FROM case_activity WHERE case_id = ? ORDER BY created_at ASC, id ASC",
            (int(case_row["id"]),),
        ).fetchall()
        return [self._row_to_activity(r) for r in rows]
