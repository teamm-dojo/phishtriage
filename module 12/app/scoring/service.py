"""Persistence and orchestration service for PhishTriage Module 11 (Risk Scoring)."""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any

from app.attachments import AttachmentInspector
from app.auth import analyze_email_auth
from app.detection import RuleEngine, YaraEngine
from app.ioc import IOCRepository
from app.logger import logger
from app.scoring.engine import RiskScoringEngine
from app.scoring.exceptions import CaseAssessmentNotFoundError
from app.scoring.models import (
    CONFIDENCE_LEVELS,
    RISK_BANDS,
    THREAT_CLASSES,
    CategoryScore,
    RiskAssessment,
    ScoringConfig,
    ScoringContribution,
)
from app.ioc.normalizer import defang_email
from app.scoring.schema import apply_scoring_migrations
from app.storage.exceptions import CaseNotFoundError, StorageError
from app.urls import analyze_email_urls
from app.urls.defanger import defang_text

_LOCK_RETRY_ATTEMPTS = 5
_LOCK_RETRY_BASE_SLEEP = 0.02


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _assessment_from_row(row: sqlite3.Row, case_row: sqlite3.Row | None = None) -> RiskAssessment:
    raw_json = row["assessment_json"]
    try:
        data = json.loads(raw_json)
    except (TypeError, ValueError) as exc:
        raise StorageError("Stored risk assessment JSON is corrupted.") from exc

    cat_breakdown: dict[str, CategoryScore] = {}
    for cat_key, cat_val in (data.get("category_breakdown") or {}).items():
        if isinstance(cat_val, dict):
            cat_breakdown[cat_key] = CategoryScore(
                category=str(cat_val.get("category", cat_key)),
                cap=float(cat_val.get("cap", 0.0)),
                raw_score=float(cat_val.get("raw_score", 0.0)),
                capped_score=float(cat_val.get("capped_score", 0.0)),
                cap_applied=bool(cat_val.get("cap_applied", False)),
                signal_count=int(cat_val.get("signal_count", 0)),
                deduplicated_count=int(cat_val.get("deduplicated_count", 0)),
                signal_ids=list(cat_val.get("signal_ids") or []),
            )

    contributions: list[ScoringContribution] = []
    for item in data.get("contributions") or []:
        if isinstance(item, dict):
            contributions.append(
                ScoringContribution(
                    signal_id=str(item.get("signal_id", "")),
                    source_module=str(item.get("source_module", "")),
                    category=str(item.get("category", "")),
                    title=str(item.get("title", "")),
                    severity=str(item.get("severity", "INFO")),
                    raw_weight=float(item.get("raw_weight", 0.0)),
                    effective_weight=float(item.get("effective_weight", 0.0)),
                    affected_target=str(item.get("affected_target", "")),
                    reason=str(item.get("reason", "")),
                    mitre_attack=list(item.get("mitre_attack") or []),
                    overlap_note=item.get("overlap_note"),
                    deduplicated=bool(item.get("deduplicated", False)),
                )
            )

    return RiskAssessment(
        risk_score=float(row["risk_score"]),
        risk_band=str(row["risk_band"]),
        threat_class=str(row["threat_class"]),
        threat_class_label=str(row["threat_class_label"]),
        confidence_level=str(row["confidence_level"]),
        confidence_score=float(row["confidence_score"]),
        uncapped_total=float(data.get("uncapped_total", row["risk_score"])),
        total_capped_sum=float(data.get("total_capped_sum", row["risk_score"])),
        overall_cap_applied=bool(data.get("overall_cap_applied", False)),
        category_breakdown=cat_breakdown,
        contributions=contributions,
        corroborating_domains=list(data.get("corroborating_domains") or []),
        corroboration_count=int(data.get("corroboration_count", 0)),
        confidence_reasons=list(data.get("confidence_reasons") or []),
        threat_class_scores=dict(data.get("threat_class_scores") or {}),
        threat_class_reasons=list(data.get("threat_class_reasons") or []),
        analyzer_coverage=dict(data.get("analyzer_coverage") or {}),
        warnings=list(data.get("warnings") or []),
        engine_version=str(row["engine_version"]),
        catalog_version=row["catalog_version"],
        scoring_mode=str(data.get("scoring_mode", "offline")),
        scored_at=str(row["scored_at"]),
        case_id=int(row["case_id"]),
        case_reference=str(case_row["case_reference"]) if case_row else data.get("case_reference"),
        persisted=True,
    )


class ScoringService:
    """Orchestrates email & case risk scoring, SQLite persistence, and summary statistics."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        config: ScoringConfig | None = None,
        yara_engine: YaraEngine | None = None,
        rule_engine: RuleEngine | None = None,
    ) -> None:
        self._conn = conn
        apply_scoring_migrations(conn)
        self.engine = RiskScoringEngine(config=config)
        self._yara_engine = yara_engine
        self._rule_engine = rule_engine

    def _run_write(self, fn: Any) -> Any:
        for attempt in range(_LOCK_RETRY_ATTEMPTS):
            already_in_tx = self._conn.in_transaction
            try:
                if not already_in_tx:
                    self._conn.execute("BEGIN IMMEDIATE")
                result = fn()
                if not already_in_tx:
                    self._conn.execute("COMMIT")
                return result
            except sqlite3.OperationalError as exc:
                if not already_in_tx and self._conn.in_transaction:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt < _LOCK_RETRY_ATTEMPTS - 1:
                    time.sleep(_LOCK_RETRY_BASE_SLEEP * (2**attempt))
                    continue
                logger.error("Scoring SQLite operational error: %s", type(exc).__name__)
                raise StorageError("Database error while saving risk assessment.") from exc
            except Exception:
                if not already_in_tx and self._conn.in_transaction:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise

    def save_case_assessment(
        self,
        case_id: int,
        assessment: RiskAssessment,
        *,
        case_reference: str | None = None,
        record_activity: bool = False,
        actor: str | None = None,
    ) -> RiskAssessment:
        """Persist RiskAssessment into case_assessments and update cases.risk_score / threat_class."""
        now = _utc_now_iso()
        assessment.case_id = case_id
        if case_reference:
            assessment.case_reference = case_reference
        assessment.persisted = True
        if not assessment.scored_at:
            assessment.scored_at = now

        payload_json = json.dumps(assessment.to_dict(), allow_nan=False, ensure_ascii=False)

        def _tx() -> None:
            case_row = self._conn.execute(
                "SELECT id, case_reference, risk_score, threat_class FROM cases WHERE id = ?",
                (case_id,),
            ).fetchone()
            if case_row is None:
                raise CaseNotFoundError(f"Case {case_id} not found.")
            if not assessment.case_reference:
                assessment.case_reference = str(case_row["case_reference"])

            self._conn.execute(
                """
                INSERT INTO case_assessments (
                    case_id, risk_score, risk_band, threat_class, threat_class_label,
                    confidence_level, confidence_score, engine_version, catalog_version,
                    assessment_json, scored_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    risk_score = excluded.risk_score,
                    risk_band = excluded.risk_band,
                    threat_class = excluded.threat_class,
                    threat_class_label = excluded.threat_class_label,
                    confidence_level = excluded.confidence_level,
                    confidence_score = excluded.confidence_score,
                    engine_version = excluded.engine_version,
                    catalog_version = excluded.catalog_version,
                    assessment_json = excluded.assessment_json,
                    scored_at = excluded.scored_at,
                    updated_at = excluded.updated_at
                """,
                (
                    case_id,
                    assessment.risk_score,
                    assessment.risk_band,
                    assessment.threat_class,
                    assessment.threat_class_label,
                    assessment.confidence_level,
                    assessment.confidence_score,
                    assessment.engine_version,
                    assessment.catalog_version,
                    payload_json,
                    assessment.scored_at,
                    now,
                ),
            )
            self._conn.execute(
                "UPDATE cases SET risk_score = ?, threat_class = ?, updated_at = ? WHERE id = ?",
                (assessment.risk_score, assessment.threat_class, now, case_id),
            )
            if record_activity:
                prev_val = (
                    f"score={case_row['risk_score']}; class={case_row['threat_class']}"
                    if case_row["risk_score"] is not None
                    else "unscored"
                )
                new_val = (
                    f"score={assessment.risk_score}; band={assessment.risk_band}; "
                    f"class={assessment.threat_class}; confidence={assessment.confidence_level}"
                )
                self._conn.execute(
                    """
                    INSERT INTO case_activity (
                        case_id, action, previous_value, new_value, actor, created_at
                    )
                    VALUES (?, 'RISK_SCORED', ?, ?, ?, ?)
                    """,
                    (case_id, prev_val, new_val, actor or "local-analyst", now),
                )

        self._run_write(_tx)
        return assessment

    def get_case_assessment(self, case_id: int) -> RiskAssessment:
        """Retrieve a persisted case assessment, or raise CaseAssessmentNotFoundError."""
        case_row = self._conn.execute(
            "SELECT id, case_reference FROM cases WHERE id = ?",
            (case_id,),
        ).fetchone()
        if case_row is None:
            raise CaseNotFoundError(f"Case {case_id} not found.")

        row = self._conn.execute(
            "SELECT * FROM case_assessments WHERE case_id = ?",
            (case_id,),
        ).fetchone()
        if row is None:
            raise CaseAssessmentNotFoundError(f"Case {case_id} has not been scored yet.")
        return _assessment_from_row(row, case_row)

    def score_existing_case(
        self,
        case_id: int,
        *,
        persist: bool = True,
        record_activity: bool = False,
        actor: str | None = None,
    ) -> RiskAssessment:
        """Evaluate risk score for an existing case reusing stored email, findings, and IOCs."""
        case_row = self._conn.execute(
            "SELECT id, case_reference, parsed_email_json FROM cases WHERE id = ?",
            (case_id,),
        ).fetchone()
        if case_row is None:
            raise CaseNotFoundError(f"Case {case_id} not found.")

        parsed_dict = json.loads(case_row["parsed_email_json"])
        finding_rows = self._conn.execute(
            "SELECT source_module, finding_type, title, description, severity, evidence_json "
            "FROM findings WHERE case_id = ? ORDER BY id ASC",
            (case_id,),
        ).fetchall()

        persisted_yara: list[dict[str, Any]] = []
        for fr in finding_rows:
            if fr["source_module"] == "yara_engine":
                ev = json.loads(fr["evidence_json"]) if fr["evidence_json"] else None
                persisted_yara.append(
                    {
                        "source_module": str(fr["source_module"]),
                        "finding_type": str(fr["finding_type"]),
                        "title": str(fr["title"]),
                        "description": fr["description"],
                        "severity": str(fr["severity"]),
                        "evidence": ev,
                    }
                )

        auth_obj = analyze_email_auth(parsed_dict, enable_dns=False)
        url_obj = analyze_email_urls(parsed_dict)
        att_obj = AttachmentInspector().inspect_parsed_metadata(parsed_dict)

        y_engine = self._yara_engine if self._yara_engine is not None else YaraEngine()
        yara_report = y_engine.scan_email(parsed_email=parsed_dict)
        r_engine = self._rule_engine if self._rule_engine is not None else RuleEngine()
        rule_report = r_engine.evaluate_email(
            parsed_email=parsed_dict,
            auth_result=auth_obj,
            url_result=url_obj,
            attachment_result=att_obj,
            yara_report=yara_report,
            persisted_yara_findings=persisted_yara,
        )

        ioc_repo = IOCRepository(self._conn)
        case_iocs = ioc_repo.get_case_iocs(case_id)

        assessment = self.engine.score_from_reports(
            rule_report=rule_report,
            ioc_records=case_iocs,
            parsed_email=parsed_dict,
            auth_result=auth_obj,
            url_result=url_obj,
            attachment_result=att_obj,
            yara_report=yara_report,
        )
        assessment.case_id = int(case_row["id"])
        assessment.case_reference = str(case_row["case_reference"])

        if persist:
            return self.save_case_assessment(
                int(case_row["id"]),
                assessment,
                case_reference=str(case_row["case_reference"]),
                record_activity=record_activity,
                actor=actor,
            )
        return assessment

    def score_all_cases(self, *, limit: int = 500) -> dict[str, Any]:
        """Idempotently compute and persist risk assessments across stored cases."""
        bounded = max(1, min(int(limit), 5000))
        rows = self._conn.execute(
            "SELECT id FROM cases ORDER BY id ASC LIMIT ?",
            (bounded,),
        ).fetchall()
        scored = 0
        band_counts = {b: 0 for b in RISK_BANDS}
        for r in rows:
            res = self.score_existing_case(int(r["id"]), persist=True)
            scored += 1
            band_counts[res.risk_band] = band_counts.get(res.risk_band, 0) + 1
        return {
            "cases_scored": scored,
            "by_band": band_counts,
        }

    def get_summary_stats(self) -> dict[str, Any]:
        """Return aggregate scoring statistics across persisted case assessments."""
        total_cases_row = self._conn.execute("SELECT COUNT(*) AS cnt FROM cases").fetchone()
        total_cases = int(total_cases_row["cnt"]) if total_cases_row else 0

        stats_row = self._conn.execute(
            "SELECT COUNT(*) AS cnt, AVG(risk_score) AS avg_score, MAX(risk_score) AS max_score "
            "FROM case_assessments"
        ).fetchone()
        scored_count = int(stats_row["cnt"]) if stats_row else 0
        avg_score = round(float(stats_row["avg_score"]), 2) if stats_row and stats_row["avg_score"] is not None else 0.0
        max_score = round(float(stats_row["max_score"]), 2) if stats_row and stats_row["max_score"] is not None else 0.0

        by_band = {b: 0 for b in RISK_BANDS}
        for row in self._conn.execute(
            "SELECT risk_band, COUNT(*) AS cnt FROM case_assessments GROUP BY risk_band"
        ).fetchall():
            by_band[str(row["risk_band"])] = int(row["cnt"])

        by_class = {c: 0 for c in THREAT_CLASSES}
        for row in self._conn.execute(
            "SELECT threat_class, COUNT(*) AS cnt FROM case_assessments GROUP BY threat_class"
        ).fetchall():
            by_class[str(row["threat_class"])] = int(row["cnt"])

        by_confidence = {c: 0 for c in CONFIDENCE_LEVELS}
        for row in self._conn.execute(
            "SELECT confidence_level, COUNT(*) AS cnt FROM case_assessments GROUP BY confidence_level"
        ).fetchall():
            by_confidence[str(row["confidence_level"])] = int(row["cnt"])

        recent_rows = self._conn.execute(
            """
            SELECT a.case_id, c.case_reference, c.subject, c.sender,
                   a.risk_score, a.risk_band, a.threat_class, a.threat_class_label,
                   a.confidence_level, a.scored_at
            FROM case_assessments a
            JOIN cases c ON c.id = a.case_id
            ORDER BY a.risk_score DESC, a.scored_at DESC
            LIMIT 10
            """
        ).fetchall()
        top_cases = [
            {
                "case_id": int(r["case_id"]),
                "case_reference": str(r["case_reference"]),
                "subject": r["subject"],
                "sender": r["sender"],
                "risk_score": float(r["risk_score"]),
                "risk_band": str(r["risk_band"]),
                "threat_class": str(r["threat_class"]),
                "threat_class_label": str(r["threat_class_label"]),
                "confidence_level": str(r["confidence_level"]),
                "scored_at": str(r["scored_at"]),
            }
            for r in recent_rows
        ]

        return {
            "total_cases": total_cases,
            "scored_cases": scored_count,
            "unscored_cases": max(0, total_cases - scored_count),
            "average_score": avg_score,
            "highest_score": max_score,
            "by_band": by_band,
            "by_threat_class": by_class,
            "by_confidence": by_confidence,
            "top_scored_cases": top_cases,
        }

    def get_recent_alerts(
        self,
        *,
        min_score: float = 40.0,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Return recent non-archived detected phishing/threat alerts for SourceStack notifications."""
        bounded_min = max(0.0, min(float(min_score), 100.0))
        bounded_limit = max(1, min(int(limit), 25))
        rows = self._conn.execute(
            """
            SELECT a.case_id, c.case_reference, c.subject, c.sender,
                   a.risk_score, a.risk_band, a.threat_class, a.threat_class_label,
                   a.confidence_level, a.confidence_score, a.scored_at
            FROM case_assessments a
            JOIN cases c ON c.id = a.case_id
            WHERE c.archived_at IS NULL
              AND a.risk_score >= ?
              AND a.threat_class != 'benign'
            ORDER BY a.scored_at DESC, a.case_id DESC
            LIMIT ?
            """,
            (bounded_min, bounded_limit),
        ).fetchall()

        alerts = []
        for r in rows:
            sender_raw = r["sender"]
            if sender_raw:
                sender_str = str(sender_raw)
                sender_safe = defang_email(sender_str) if "@" in sender_str else defang_text(sender_str)
            else:
                sender_safe = "Unknown sender"
            subject_safe = str(r["subject"] or "Untitled Phishing Alert")
            alerts.append(
                {
                    "id": f"case-{int(r['case_id'])}-{str(r['scored_at'])}",
                    "case_id": int(r["case_id"]),
                    "case_reference": str(r["case_reference"]),
                    "subject": subject_safe,
                    "sender": sender_safe,
                    "risk_score": float(r["risk_score"]),
                    "risk_band": str(r["risk_band"]),
                    "threat_class": str(r["threat_class"]),
                    "threat_class_label": str(r["threat_class_label"]),
                    "confidence_level": str(r["confidence_level"]),
                    "confidence_score": float(r["confidence_score"]),
                    "scored_at": str(r["scored_at"]),
                    "href": f"/cases?case_id={int(r['case_id'])}",
                }
            )

        return {
            "count": len(alerts),
            "min_score": bounded_min,
            "alerts": alerts,
        }
