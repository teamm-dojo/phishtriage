"""SQLite schema DDL definitions for PhishTriage (Module 03)."""

from __future__ import annotations

SCHEMA_MIGRATIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
"""

MIGRATION_V1_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS cases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_reference TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL,
        subject TEXT,
        sender TEXT,
        recipient TEXT,
        message_id TEXT,
        raw_sha256 TEXT NOT NULL,
        parsed_email_json TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'NEW'
            CHECK (status IN ('NEW', 'IN_PROGRESS', 'UNDER_REVIEW', 'ESCALATED', 'CLOSED')),
        priority TEXT NOT NULL DEFAULT 'MEDIUM'
            CHECK (priority IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        risk_score REAL,
        threat_class TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        archived_at TEXT
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);",
    "CREATE INDEX IF NOT EXISTS idx_cases_priority ON cases(priority);",
    "CREATE INDEX IF NOT EXISTS idx_cases_created_at ON cases(created_at);",
    "CREATE INDEX IF NOT EXISTS idx_cases_updated_at ON cases(updated_at);",
    "CREATE INDEX IF NOT EXISTS idx_cases_archived_at ON cases(archived_at);",
    "CREATE INDEX IF NOT EXISTS idx_cases_raw_sha256 ON cases(raw_sha256);",
    "CREATE INDEX IF NOT EXISTS idx_cases_message_id ON cases(message_id);",
    "CREATE INDEX IF NOT EXISTS idx_cases_sender ON cases(sender);",
    "CREATE INDEX IF NOT EXISTS idx_cases_subject ON cases(subject);",
    """
    CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL,
        source_module TEXT NOT NULL,
        finding_type TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT,
        severity TEXT NOT NULL DEFAULT 'INFO'
            CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        evidence_json TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_findings_case_id ON findings(case_id);",
    "CREATE INDEX IF NOT EXISTS idx_findings_source_module ON findings(source_module);",
    "CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);",
    """
    CREATE TABLE IF NOT EXISTS iocs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        indicator_type TEXT NOT NULL
            CHECK (indicator_type IN ('IP', 'DOMAIN', 'URL', 'EMAIL', 'SHA256', 'MD5')),
        indicator_value TEXT NOT NULL,
        normalized_value TEXT NOT NULL,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        UNIQUE (indicator_type, normalized_value)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_iocs_normalized_value ON iocs(normalized_value);",
    "CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(indicator_type);",
    """
    CREATE TABLE IF NOT EXISTS case_iocs (
        case_id INTEGER NOT NULL,
        ioc_id INTEGER NOT NULL,
        source TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (case_id, ioc_id),
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT,
        FOREIGN KEY (ioc_id) REFERENCES iocs(id) ON DELETE RESTRICT
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_case_iocs_ioc_id ON case_iocs(ioc_id);",
    """
    CREATE TABLE IF NOT EXISTS analyst_notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL,
        author TEXT NOT NULL,
        note TEXT NOT NULL CHECK (length(trim(note)) > 0),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_analyst_notes_case_id ON analyst_notes(case_id);",
    """
    CREATE TABLE IF NOT EXISTS case_activity (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id INTEGER NOT NULL,
        action TEXT NOT NULL,
        previous_value TEXT,
        new_value TEXT,
        actor TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_case_activity_case_id ON case_activity(case_id);",
)

LATEST_SCHEMA_VERSION = 1
