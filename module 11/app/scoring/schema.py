"""Versioned SQLite schema & migrations for PhishTriage Module 11 (Risk Scoring).

Uses a dedicated ``scoring_schema_migrations`` table so Module 03's ``schema_migrations``
and Module 10's ``ioc_schema_migrations`` contracts remain completely intact.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from app.logger import logger
from app.storage.exceptions import StorageError

SCORING_SCHEMA_MIGRATIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS scoring_schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
"""

SCORING_MIGRATION_V1_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS case_assessments (
        case_id INTEGER PRIMARY KEY,
        risk_score REAL NOT NULL,
        risk_band TEXT NOT NULL
            CHECK (risk_band IN ('Benign', 'Low', 'Suspicious', 'High')),
        threat_class TEXT NOT NULL,
        threat_class_label TEXT NOT NULL,
        confidence_level TEXT NOT NULL
            CHECK (confidence_level IN ('low', 'medium', 'high')),
        confidence_score REAL NOT NULL,
        engine_version TEXT NOT NULL,
        catalog_version TEXT,
        assessment_json TEXT NOT NULL,
        scored_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_case_assessments_band ON case_assessments(risk_band);",
    "CREATE INDEX IF NOT EXISTS idx_case_assessments_class ON case_assessments(threat_class);",
    "CREATE INDEX IF NOT EXISTS idx_case_assessments_score ON case_assessments(risk_score);",
)

LATEST_SCORING_SCHEMA_VERSION = 1


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def apply_scoring_migrations(conn: sqlite3.Connection) -> list[int]:
    """Apply Module 11 scoring tables idempotently and atomically."""
    conn.execute(SCORING_SCHEMA_MIGRATIONS_TABLE_SQL)
    rows = conn.execute("SELECT version FROM scoring_schema_migrations").fetchall()
    applied = {int(r[0]) for r in rows}
    if LATEST_SCORING_SCHEMA_VERSION in applied:
        return []

    already_in_tx = conn.in_transaction
    try:
        if not already_in_tx:
            conn.execute("BEGIN IMMEDIATE")
        for stmt in SCORING_MIGRATION_V1_STATEMENTS:
            conn.execute(stmt)
        conn.execute(
            "INSERT INTO scoring_schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
            (
                LATEST_SCORING_SCHEMA_VERSION,
                "initial_case_risk_assessments",
                _utc_now_iso(),
            ),
        )
        if not already_in_tx:
            conn.execute("COMMIT")
        logger.info("Applied Module 11 scoring schema migration v1")
        return [LATEST_SCORING_SCHEMA_VERSION]
    except sqlite3.Error as exc:
        if not already_in_tx and conn.in_transaction:
            conn.execute("ROLLBACK")
        logger.error("Module 11 scoring migration failed: %s", type(exc).__name__)
        raise StorageError("Failed to apply Module 11 scoring schema migration.") from exc
