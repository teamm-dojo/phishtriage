"""Versioned SQLite schema & migrations for PhishTriage Module 12 (SOC Escalation).

Uses a dedicated ``escalation_schema_migrations`` table so Modules 03, 10, and 11
migration histories remain untouched.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from app.logger import logger
from app.storage.exceptions import StorageError

ESCALATION_SCHEMA_MIGRATIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS escalation_schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
"""

ESCALATION_MIGRATION_V1_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS case_escalations (
        case_id INTEGER PRIMARY KEY,
        soc_tier TEXT NOT NULL
            CHECK (soc_tier IN ('TIER_1_CLOSE', 'TIER_1_MONITOR', 'TIER_2_IR', 'TIER_3_CSIRT')),
        soc_tier_label TEXT NOT NULL,
        recommended_case_status TEXT NOT NULL,
        recommended_case_priority TEXT NOT NULL,
        p1_count INTEGER NOT NULL DEFAULT 0,
        p2_count INTEGER NOT NULL DEFAULT 0,
        p3_count INTEGER NOT NULL DEFAULT 0,
        containment_target_count INTEGER NOT NULL DEFAULT 0,
        advisor_version TEXT NOT NULL,
        plan_json TEXT NOT NULL,
        generated_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_case_escalations_tier ON case_escalations(soc_tier);",
    "CREATE INDEX IF NOT EXISTS idx_case_escalations_p1 ON case_escalations(p1_count);",
)

LATEST_ESCALATION_SCHEMA_VERSION = 1


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def apply_escalation_migrations(conn: sqlite3.Connection) -> list[int]:
    """Apply Module 12 escalation tables idempotently and atomically."""
    conn.execute(ESCALATION_SCHEMA_MIGRATIONS_TABLE_SQL)
    rows = conn.execute("SELECT version FROM escalation_schema_migrations").fetchall()
    applied = {int(r[0]) for r in rows}
    if LATEST_ESCALATION_SCHEMA_VERSION in applied:
        return []

    already_in_tx = conn.in_transaction
    try:
        if not already_in_tx:
            conn.execute("BEGIN IMMEDIATE")
        for stmt in ESCALATION_MIGRATION_V1_STATEMENTS:
            conn.execute(stmt)
        conn.execute(
            "INSERT INTO escalation_schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
            (
                LATEST_ESCALATION_SCHEMA_VERSION,
                "initial_case_soc_escalations",
                _utc_now_iso(),
            ),
        )
        if not already_in_tx:
            conn.execute("COMMIT")
        logger.info("Applied Module 12 escalation schema migration v1")
        return [LATEST_ESCALATION_SCHEMA_VERSION]
    except sqlite3.Error as exc:
        if not already_in_tx and conn.in_transaction:
            conn.execute("ROLLBACK")
        logger.error("Module 12 escalation migration failed: %s", type(exc).__name__)
        raise StorageError("Failed to apply Module 12 escalation schema migration.") from exc
