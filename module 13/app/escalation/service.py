"""Persistence and orchestration service for PhishTriage Module 12 (SOC Escalation)."""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any

from app.detection import RuleEngine, YaraEngine
from app.escalation.advisor import EscalationAdvisor
from app.escalation.exceptions import EscalationNotFoundError
from app.escalation.models import (
    SOC_TIERS,
    ContainmentAction,
    EscalationPlan,
    ExcludedIndicatorNote,
    IOCContainmentTarget,
    UserAdvisoryDraft,
)
from app.escalation.schema import apply_escalation_migrations
from app.ioc import IOCCorrelator, IOCRepository
from app.logger import logger
from app.scoring import CaseAssessmentNotFoundError, ScoringService
from app.storage.exceptions import CaseNotFoundError, StorageError
from app.storage.models import ALLOWED_STATUS_TRANSITIONS

_LOCK_RETRY_ATTEMPTS = 5
_LOCK_RETRY_BASE_SLEEP = 0.02


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _plan_from_row(row: sqlite3.Row, case_row: sqlite3.Row | None = None) -> EscalationPlan:
    try:
        data = json.loads(row["plan_json"])
    except (TypeError, ValueError) as exc:
        raise StorageError("Stored escalation plan JSON is corrupted.") from exc

    actions = [
        ContainmentAction(
            action_id=str(a.get("action_id", "")),
            priority=str(a.get("priority", "P3")),
            control_plane=str(a.get("control_plane", "soc")),
            control_plane_label=str(a.get("control_plane_label", "SOC Operations")),
            title=str(a.get("title", "")),
            instruction=str(a.get("instruction", "")),
            target_iocs=list(a.get("target_iocs") or []),
            rationale=str(a.get("rationale", "")),
            automated_safe=bool(a.get("automated_safe", False)),
        )
        for a in (data.get("action_items") or [])
        if isinstance(a, dict)
    ]
    targets = [
        IOCContainmentTarget(
            ioc_id=str(t.get("ioc_id", "")),
            indicator_type=str(t.get("indicator_type", "")),
            defanged_value=str(t.get("defanged_value", "")),
            control_plane=str(t.get("control_plane", "soc")),
            control_plane_label=str(t.get("control_plane_label", "SOC Operations")),
            priority=str(t.get("priority", "P2")),
            recommended_action=str(t.get("recommended_action", "")),
            feed_match_status=str(t.get("feed_match_status", "no_match")),
            distinct_case_count=int(t.get("distinct_case_count", 1)),
            significance=str(t.get("significance", "informational")),
            reason=str(t.get("reason", "")),
        )
        for t in (data.get("containment_targets") or [])
        if isinstance(t, dict)
    ]
    excluded = [
        ExcludedIndicatorNote(
            ioc_id=str(e.get("ioc_id", "")),
            indicator_type=str(e.get("indicator_type", "")),
            defanged_value=str(e.get("defanged_value", "")),
            reason=str(e.get("reason", "")),
        )
        for e in (data.get("excluded_iocs") or [])
        if isinstance(e, dict)
    ]
    adv_raw = data.get("user_advisory") or {}
    advisory = UserAdvisoryDraft(
        audience=str(adv_raw.get("audience", "Targeted Recipient")),
        send_recommended=bool(adv_raw.get("send_recommended", False)),
        subject=str(adv_raw.get("subject", "")),
        body=str(adv_raw.get("body", "")),
        safety_reminders=list(adv_raw.get("safety_reminders") or []),
        defanged_indicators=list(adv_raw.get("defanged_indicators") or []),
    )

    return EscalationPlan(
        soc_tier=str(row["soc_tier"]),
        soc_tier_label=str(row["soc_tier_label"]),
        sla_target=str(data.get("sla_target", "")),
        recommended_case_status=str(row["recommended_case_status"]),
        recommended_case_priority=str(row["recommended_case_priority"]),
        risk_score=float(data.get("risk_score", 0.0)),
        risk_band=str(data.get("risk_band", "Benign")),
        threat_class=str(data.get("threat_class", "benign")),
        threat_class_label=str(data.get("threat_class_label", "Benign")),
        confidence_level=str(data.get("confidence_level", "low")),
        escalation_reasons=list(data.get("escalation_reasons") or []),
        action_items=actions,
        containment_targets=targets,
        excluded_iocs=excluded,
        actions_by_priority=dict(data.get("actions_by_priority") or {}),
        actions_by_control_plane=dict(data.get("actions_by_control_plane") or {}),
        user_advisory=advisory,
        all_iocs_defanged=bool(data.get("all_iocs_defanged", True)),
        advisor_mode=str(data.get("advisor_mode", "offline")),
        advisor_version=str(row["advisor_version"]),
        generated_at=str(row["generated_at"]),
        case_id=int(row["case_id"]),
        case_reference=str(case_row["case_reference"]) if case_row else data.get("case_reference"),
        persisted=True,
    )


class EscalationService:
    """Orchestrates SOC escalation playbooks, SQLite persistence, and tier statistics."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        yara_engine: YaraEngine | None = None,
        rule_engine: RuleEngine | None = None,
    ) -> None:
        self._conn = conn
        apply_escalation_migrations(conn)
        self.advisor = EscalationAdvisor()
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
                logger.error("Escalation SQLite operational error: %s", type(exc).__name__)
                raise StorageError("Database error while saving escalation plan.") from exc
            except Exception:
                if not already_in_tx and self._conn.in_transaction:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise

    def save_case_escalation(
        self,
        case_id: int,
        plan: EscalationPlan,
        *,
        case_reference: str | None = None,
        apply_recommendation: bool = False,
        record_activity: bool = False,
        actor: str | None = None,
    ) -> EscalationPlan:
        """Persist EscalationPlan into case_escalations and optionally apply recommended status/priority."""
        now = _utc_now_iso()
        plan.case_id = case_id
        if case_reference:
            plan.case_reference = case_reference
        plan.persisted = True
        if not plan.generated_at:
            plan.generated_at = now

        payload_json = json.dumps(plan.to_dict(), allow_nan=False, ensure_ascii=False)

        def _tx() -> None:
            case_row = self._conn.execute(
                "SELECT id, case_reference, status, priority FROM cases WHERE id = ?",
                (case_id,),
            ).fetchone()
            if case_row is None:
                raise CaseNotFoundError(f"Case {case_id} not found.")
            if not plan.case_reference:
                plan.case_reference = str(case_row["case_reference"])

            self._conn.execute(
                """
                INSERT INTO case_escalations (
                    case_id, soc_tier, soc_tier_label, recommended_case_status,
                    recommended_case_priority, p1_count, p2_count, p3_count,
                    containment_target_count, advisor_version, plan_json,
                    generated_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    soc_tier = excluded.soc_tier,
                    soc_tier_label = excluded.soc_tier_label,
                    recommended_case_status = excluded.recommended_case_status,
                    recommended_case_priority = excluded.recommended_case_priority,
                    p1_count = excluded.p1_count,
                    p2_count = excluded.p2_count,
                    p3_count = excluded.p3_count,
                    containment_target_count = excluded.containment_target_count,
                    advisor_version = excluded.advisor_version,
                    plan_json = excluded.plan_json,
                    generated_at = excluded.generated_at,
                    updated_at = excluded.updated_at
                """,
                (
                    case_id,
                    plan.soc_tier,
                    plan.soc_tier_label,
                    plan.recommended_case_status,
                    plan.recommended_case_priority,
                    int(plan.actions_by_priority.get("P1", 0)),
                    int(plan.actions_by_priority.get("P2", 0)),
                    int(plan.actions_by_priority.get("P3", 0)),
                    len(plan.containment_targets),
                    plan.advisor_version,
                    payload_json,
                    plan.generated_at,
                    now,
                ),
            )

            actor_label = actor or "local-analyst"
            if apply_recommendation:
                cur_status = str(case_row["status"])
                target_status = plan.recommended_case_status
                if target_status != cur_status and target_status in ALLOWED_STATUS_TRANSITIONS.get(cur_status, frozenset()):
                    self._conn.execute(
                        "UPDATE cases SET status = ?, updated_at = ? WHERE id = ?",
                        (target_status, now, case_id),
                    )
                    self._conn.execute(
                        "INSERT INTO case_activity (case_id, action, previous_value, new_value, actor, created_at) "
                        "VALUES (?, 'STATUS_CHANGED', ?, ?, ?, ?)",
                        (case_id, cur_status, target_status, actor_label, now),
                    )
                cur_prio = str(case_row["priority"])
                target_prio = plan.recommended_case_priority
                if target_prio != cur_prio:
                    self._conn.execute(
                        "UPDATE cases SET priority = ?, updated_at = ? WHERE id = ?",
                        (target_prio, now, case_id),
                    )
                    self._conn.execute(
                        "INSERT INTO case_activity (case_id, action, previous_value, new_value, actor, created_at) "
                        "VALUES (?, 'PRIORITY_CHANGED', ?, ?, ?, ?)",
                        (case_id, cur_prio, target_prio, actor_label, now),
                    )

            if record_activity:
                self._conn.execute(
                    "INSERT INTO case_activity (case_id, action, previous_value, new_value, actor, created_at) "
                    "VALUES (?, 'ESCALATION_ADVISED', NULL, ?, ?, ?)",
                    (
                        case_id,
                        f"tier={plan.soc_tier}; p1={plan.actions_by_priority.get('P1', 0)}; targets={len(plan.containment_targets)}",
                        actor_label,
                        now,
                    ),
                )

        self._run_write(_tx)
        return plan

    def get_case_escalation(self, case_id: int) -> EscalationPlan:
        """Retrieve a persisted case escalation plan, or raise EscalationNotFoundError."""
        case_row = self._conn.execute(
            "SELECT id, case_reference FROM cases WHERE id = ?",
            (case_id,),
        ).fetchone()
        if case_row is None:
            raise CaseNotFoundError(f"Case {case_id} not found.")

        row = self._conn.execute(
            "SELECT * FROM case_escalations WHERE case_id = ?",
            (case_id,),
        ).fetchone()
        if row is None:
            raise EscalationNotFoundError(f"Case {case_id} has no persisted escalation plan yet.")
        return _plan_from_row(row, case_row)

    def advise_for_case(
        self,
        case_id: int,
        *,
        persist: bool = True,
        apply_recommendation: bool = False,
        record_activity: bool = False,
        actor: str | None = None,
    ) -> EscalationPlan:
        """Generate (and optionally persist) a SOC escalation plan for an existing case."""
        case_row = self._conn.execute(
            "SELECT id, case_reference, subject, sender, recipient FROM cases WHERE id = ?",
            (case_id,),
        ).fetchone()
        if case_row is None:
            raise CaseNotFoundError(f"Case {case_id} not found.")

        scoring_svc = ScoringService(
            self._conn,
            yara_engine=self._yara_engine,
            rule_engine=self._rule_engine,
        )
        try:
            assessment = scoring_svc.get_case_assessment(case_id)
        except CaseAssessmentNotFoundError:
            assessment = scoring_svc.score_existing_case(case_id, persist=persist)

        ioc_repo = IOCRepository(self._conn)
        case_iocs = ioc_repo.get_case_iocs(case_id)
        correlations = IOCCorrelator(ioc_repo).correlate_case(case_id)

        plan = self.advisor.advise(
            assessment=assessment,
            ioc_records=case_iocs,
            correlations=correlations,
            subject=case_row["subject"],
            sender=case_row["sender"],
            recipient=case_row["recipient"],
            case_id=int(case_row["id"]),
            case_reference=str(case_row["case_reference"]),
        )
        if persist:
            return self.save_case_escalation(
                int(case_row["id"]),
                plan,
                case_reference=str(case_row["case_reference"]),
                apply_recommendation=apply_recommendation,
                record_activity=record_activity,
                actor=actor,
            )
        return plan

    def escalate_all_cases(self, *, limit: int = 500) -> dict[str, Any]:
        """Idempotently compute and persist escalation plans for stored cases."""
        bounded = max(1, min(int(limit), 5000))
        rows = self._conn.execute(
            "SELECT id FROM cases ORDER BY id ASC LIMIT ?",
            (bounded,),
        ).fetchall()
        processed = 0
        by_tier = {t: 0 for t in SOC_TIERS}
        for r in rows:
            plan = self.advise_for_case(int(r["id"]), persist=True)
            processed += 1
            by_tier[plan.soc_tier] = by_tier.get(plan.soc_tier, 0) + 1
        return {
            "cases_escalated": processed,
            "by_tier": by_tier,
        }

    def get_summary_stats(self) -> dict[str, Any]:
        """Return aggregate SOC escalation statistics and Tier 3/2 queue."""
        total_cases_row = self._conn.execute("SELECT COUNT(*) AS cnt FROM cases").fetchone()
        total_cases = int(total_cases_row["cnt"]) if total_cases_row else 0

        agg = self._conn.execute(
            "SELECT COUNT(*) AS cnt, COALESCE(SUM(p1_count), 0) AS p1_sum, "
            "COALESCE(SUM(containment_target_count), 0) AS target_sum FROM case_escalations"
        ).fetchone()
        escalated_count = int(agg["cnt"]) if agg else 0
        total_p1 = int(agg["p1_sum"]) if agg else 0
        total_targets = int(agg["target_sum"]) if agg else 0

        by_tier = {t: 0 for t in SOC_TIERS}
        for row in self._conn.execute(
            "SELECT soc_tier, COUNT(*) AS cnt FROM case_escalations GROUP BY soc_tier"
        ).fetchall():
            by_tier[str(row["soc_tier"])] = int(row["cnt"])

        queue_rows = self._conn.execute(
            """
            SELECT e.case_id, c.case_reference, c.subject, c.risk_score, c.threat_class,
                   e.soc_tier, e.soc_tier_label, e.p1_count, e.containment_target_count,
                   e.generated_at
            FROM case_escalations e
            JOIN cases c ON c.id = e.case_id
            WHERE c.archived_at IS NULL
            ORDER BY
                CASE e.soc_tier
                    WHEN 'TIER_3_CSIRT' THEN 1
                    WHEN 'TIER_2_IR' THEN 2
                    WHEN 'TIER_1_MONITOR' THEN 3
                    ELSE 4
                END ASC,
                COALESCE(c.risk_score, 0) DESC,
                e.generated_at DESC
            LIMIT 12
            """
        ).fetchall()
        queue = [
            {
                "case_id": int(r["case_id"]),
                "case_reference": str(r["case_reference"]),
                "subject": r["subject"],
                "risk_score": float(r["risk_score"]) if r["risk_score"] is not None else 0.0,
                "threat_class": r["threat_class"],
                "soc_tier": str(r["soc_tier"]),
                "soc_tier_label": str(r["soc_tier_label"]),
                "p1_count": int(r["p1_count"]),
                "containment_target_count": int(r["containment_target_count"]),
                "generated_at": str(r["generated_at"]),
            }
            for r in queue_rows
        ]

        return {
            "total_cases": total_cases,
            "escalated_cases": escalated_count,
            "by_tier": by_tier,
            "total_p1_actions": total_p1,
            "total_containment_targets": total_targets,
            "escalation_queue": queue,
        }
