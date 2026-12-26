"""Versioned SQLite schema & non-destructive migrations for Module 10 (IOC Engine).

Uses a dedicated ``ioc_schema_migrations`` version table so Module 03's inherited
``schema_migrations`` v1 contract remains 100% intact while still providing atomic,
repeatable, transactional migrations for all Module 10 entities and the concurrency-safe
``finding_identities`` registry.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

from app.ioc.exceptions import IOCValidationError
from app.ioc.models import stable_occurrence_id
from app.ioc.normalizer import IOCNormalizer
from app.logger import logger
from app.storage.exceptions import StorageError

IOC_SCHEMA_MIGRATIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS ioc_schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
"""

IOC_MIGRATION_V1_STATEMENTS: tuple[str, ...] = (
    # Concurrency-safe unique identity registry for Module 09 rule findings
    # (preserves all legacy rows in `findings` without deleting pre-existing duplicates).
    """
    CREATE TABLE IF NOT EXISTS finding_identities (
        case_id INTEGER NOT NULL,
        source_module TEXT NOT NULL,
        external_finding_id TEXT NOT NULL,
        finding_row_id INTEGER,
        created_at TEXT NOT NULL,
        PRIMARY KEY (case_id, source_module, external_finding_id),
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_finding_identities_ext_id ON finding_identities(external_finding_id);",
    # Canonical IOC registry (unique by indicator_type + canonical_value)
    """
    CREATE TABLE IF NOT EXISTS ioc_registry (
        ioc_id TEXT PRIMARY KEY,
        indicator_type TEXT NOT NULL
            CHECK (indicator_type IN ('ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256')),
        canonical_value TEXT NOT NULL,
        display_value TEXT NOT NULL,
        original_value TEXT NOT NULL,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        classification TEXT NOT NULL DEFAULT 'observed',
        verification_status TEXT NOT NULL DEFAULT 'not_verified',
        trust_level TEXT NOT NULL DEFAULT 'reported',
        confidence INTEGER,
        ip_classification TEXT,
        is_internal_or_special INTEGER NOT NULL DEFAULT 0,
        is_common_infrastructure INTEGER NOT NULL DEFAULT 0,
        tags_json TEXT NOT NULL DEFAULT '[]',
        warnings_json TEXT NOT NULL DEFAULT '[]',
        UNIQUE (indicator_type, canonical_value)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_ioc_registry_type_val ON ioc_registry(indicator_type, canonical_value);",
    "CREATE INDEX IF NOT EXISTS idx_ioc_registry_type ON ioc_registry(indicator_type);",
    "CREATE INDEX IF NOT EXISTS idx_ioc_registry_classification ON ioc_registry(classification);",
    "CREATE INDEX IF NOT EXISTS idx_ioc_registry_first_seen ON ioc_registry(first_seen_at);",
    "CREATE INDEX IF NOT EXISTS idx_ioc_registry_last_seen ON ioc_registry(last_seen_at);",
    # Distinct IOC <-> Case relationships (guarantees accurate distinct case counts)
    """
    CREATE TABLE IF NOT EXISTS ioc_case_links (
        case_id INTEGER NOT NULL,
        ioc_id TEXT NOT NULL,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        occurrence_count INTEGER NOT NULL DEFAULT 1,
        source_modules_json TEXT NOT NULL DEFAULT '[]',
        provenance TEXT NOT NULL DEFAULT 'live_extraction',
        PRIMARY KEY (case_id, ioc_id),
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT,
        FOREIGN KEY (ioc_id) REFERENCES ioc_registry(ioc_id) ON DELETE RESTRICT
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_ioc_case_links_ioc_id ON ioc_case_links(ioc_id);",
    "CREATE INDEX IF NOT EXISTS idx_ioc_case_links_case_id ON ioc_case_links(case_id);",
    # Individual IOC observations (deduplicated on deterministic occurrence_id)
    """
    CREATE TABLE IF NOT EXISTS ioc_occurrences (
        occurrence_id TEXT PRIMARY KEY,
        ioc_id TEXT NOT NULL,
        case_id INTEGER,
        source_module TEXT NOT NULL,
        source_analyzer TEXT NOT NULL,
        evidence_location TEXT NOT NULL,
        target_id TEXT,
        related_finding_id TEXT,
        observed_at TEXT NOT NULL,
        provenance TEXT NOT NULL,
        trust_level TEXT NOT NULL,
        verification_status TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        FOREIGN KEY (ioc_id) REFERENCES ioc_registry(ioc_id) ON DELETE RESTRICT,
        FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_ioc_occ_ioc_id ON ioc_occurrences(ioc_id);",
    "CREATE INDEX IF NOT EXISTS idx_ioc_occ_case_id ON ioc_occurrences(case_id);",
    "CREATE INDEX IF NOT EXISTS idx_ioc_occ_observed_at ON ioc_occurrences(observed_at);",
    "CREATE INDEX IF NOT EXISTS idx_ioc_occ_finding_id ON ioc_occurrences(related_finding_id);",
    # Offline threat intelligence feeds
    """
    CREATE TABLE IF NOT EXISTS threat_feeds (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        feed_key TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        version TEXT NOT NULL,
        source_type TEXT NOT NULL,
        source_name TEXT NOT NULL,
        description TEXT,
        indicator_count INTEGER NOT NULL DEFAULT 0,
        imported_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_threat_feeds_name ON threat_feeds(name);",
    # Normalized indicators belonging to each threat feed (preserves per-feed attribution)
    """
    CREATE TABLE IF NOT EXISTS feed_indicators (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        feed_id INTEGER NOT NULL,
        ioc_id TEXT NOT NULL,
        indicator_type TEXT NOT NULL
            CHECK (indicator_type IN ('ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256')),
        canonical_value TEXT NOT NULL,
        display_value TEXT NOT NULL,
        classification TEXT NOT NULL,
        confidence INTEGER,
        tags_json TEXT NOT NULL DEFAULT '[]',
        expires_at TEXT,
        description TEXT,
        imported_at TEXT NOT NULL,
        UNIQUE (feed_id, indicator_type, canonical_value),
        FOREIGN KEY (feed_id) REFERENCES threat_feeds(id) ON DELETE CASCADE
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_feed_indicators_feed_id ON feed_indicators(feed_id);",
    "CREATE INDEX IF NOT EXISTS idx_feed_indicators_ioc_id ON feed_indicators(ioc_id);",
    "CREATE INDEX IF NOT EXISTS idx_feed_indicators_lookup ON feed_indicators(indicator_type, canonical_value);",
    # Feed import audit log
    """
    CREATE TABLE IF NOT EXISTS feed_imports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        feed_id INTEGER,
        feed_name TEXT NOT NULL,
        feed_version TEXT NOT NULL,
        source_type TEXT NOT NULL,
        source_name TEXT NOT NULL,
        import_mode TEXT NOT NULL,
        status TEXT NOT NULL,
        records_received INTEGER NOT NULL DEFAULT 0,
        valid_records INTEGER NOT NULL DEFAULT 0,
        invalid_records INTEGER NOT NULL DEFAULT 0,
        inserted_indicators INTEGER NOT NULL DEFAULT 0,
        updated_indicators INTEGER NOT NULL DEFAULT 0,
        duplicate_records INTEGER NOT NULL DEFAULT 0,
        expired_records INTEGER NOT NULL DEFAULT 0,
        warnings_json TEXT NOT NULL DEFAULT '[]',
        errors_json TEXT NOT NULL DEFAULT '[]',
        imported_at TEXT NOT NULL,
        FOREIGN KEY (feed_id) REFERENCES threat_feeds(id) ON DELETE SET NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_feed_imports_imported_at ON feed_imports(imported_at);",
)

LATEST_IOC_SCHEMA_VERSION = 1


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return row is not None


def _backfill_finding_identities(conn: sqlite3.Connection) -> int:
    """Populate finding_identities from pre-existing rule_engine rows without deleting duplicates."""
    if not _table_exists(conn, "findings"):
        return 0
    rows = conn.execute(
        "SELECT id, case_id, source_module, evidence_json, created_at "
        "FROM findings WHERE source_module = 'rule_engine' ORDER BY id ASC"
    ).fetchall()
    duplicate_count = 0
    for row in rows:
        ev_raw = row["evidence_json"]
        if not ev_raw:
            continue
        try:
            ev = json.loads(ev_raw)
        except (TypeError, ValueError):
            continue
        if not isinstance(ev, dict) or not ev.get("finding_id"):
            continue
        ext_id = str(ev["finding_id"])
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO finding_identities (
                case_id, source_module, external_finding_id, finding_row_id, created_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (int(row["case_id"]), str(row["source_module"]), ext_id, int(row["id"]), str(row["created_at"])),
        )
        if cur.rowcount == 0:
            duplicate_count += 1
    if duplicate_count > 0:
        logger.warning(
            "Detected %d pre-existing duplicate rule_engine finding row(s) during IOC migration; "
            "legacy rows were preserved unchanged while unique identities are now enforced.",
            duplicate_count,
        )
    return duplicate_count


def _backfill_legacy_module03_iocs(conn: sqlite3.Connection) -> int:
    """Non-destructively migrate any Module 03 ``iocs`` and ``case_iocs`` rows into Module 10 tables."""
    if not _table_exists(conn, "iocs"):
        return 0

    normalizer = IOCNormalizer()
    migrated = 0
    legacy_rows = conn.execute(
        "SELECT id, indicator_type, indicator_value, normalized_value, first_seen_at, last_seen_at FROM iocs"
    ).fetchall()
    legacy_id_to_ioc_id: dict[int, tuple[str, str, str]] = {}

    for row in legacy_rows:
        try:
            norm = normalizer.normalize(str(row["indicator_type"]), str(row["indicator_value"]))
        except IOCValidationError:
            try:
                norm = normalizer.normalize(str(row["indicator_type"]), str(row["normalized_value"]))
            except IOCValidationError:
                continue

        legacy_id_to_ioc_id[int(row["id"])] = (norm.ioc_id, norm.indicator_type, norm.canonical_value)
        conn.execute(
            """
            INSERT INTO ioc_registry (
                ioc_id, indicator_type, canonical_value, display_value, original_value,
                first_seen_at, last_seen_at, classification, verification_status,
                trust_level, confidence, ip_classification, is_internal_or_special,
                is_common_infrastructure, tags_json, warnings_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 'observed', 'not_verified', 'historical', NULL, ?, ?, ?, ?, ?)
            ON CONFLICT(ioc_id) DO UPDATE SET
                first_seen_at = CASE WHEN excluded.first_seen_at < ioc_registry.first_seen_at
                                     THEN excluded.first_seen_at ELSE ioc_registry.first_seen_at END,
                last_seen_at = CASE WHEN excluded.last_seen_at > ioc_registry.last_seen_at
                                    THEN excluded.last_seen_at ELSE ioc_registry.last_seen_at END
            """,
            (
                norm.ioc_id,
                norm.indicator_type,
                norm.canonical_value,
                norm.display_value,
                norm.original_value,
                str(row["first_seen_at"]),
                str(row["last_seen_at"]),
                norm.ip_classification,
                1 if norm.is_internal_or_special else 0,
                1 if norm.is_common_infrastructure else 0,
                json.dumps(norm.tags),
                json.dumps(norm.warnings),
            ),
        )
        migrated += 1

    if _table_exists(conn, "case_iocs") and legacy_id_to_ioc_id:
        links = conn.execute(
            "SELECT case_id, ioc_id, source, created_at FROM case_iocs"
        ).fetchall()
        for link in links:
            mapped = legacy_id_to_ioc_id.get(int(link["ioc_id"]))
            if mapped is None:
                continue
            new_ioc_id = mapped[0]
            cid = int(link["case_id"])
            created_at = str(link["created_at"])
            source = str(link["source"] or "legacy_module_03")
            occ_id = stable_occurrence_id(
                ioc_id=new_ioc_id,
                case_id=cid,
                source_module="legacy_module_03",
                source_analyzer="module_03_case_iocs",
                evidence_location=source,
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO ioc_occurrences (
                    occurrence_id, ioc_id, case_id, source_module, source_analyzer,
                    evidence_location, target_id, related_finding_id, observed_at,
                    provenance, trust_level, verification_status, metadata_json
                )
                VALUES (?, ?, ?, 'legacy_module_03', 'module_03_case_iocs', ?, NULL, NULL, ?, 'migrated_module_03', 'historical', 'not_verified', '{}')
                """,
                (occ_id, new_ioc_id, cid, source, created_at),
            )
            occ_count_row = conn.execute(
                "SELECT COUNT(*) FROM ioc_occurrences WHERE case_id = ? AND ioc_id = ?",
                (cid, new_ioc_id),
            ).fetchone()
            occ_count = int(occ_count_row[0]) if occ_count_row else 1
            conn.execute(
                """
                INSERT INTO ioc_case_links (
                    case_id, ioc_id, first_seen_at, last_seen_at, occurrence_count,
                    source_modules_json, provenance
                )
                VALUES (?, ?, ?, ?, ?, ?, 'migrated_module_03')
                ON CONFLICT(case_id, ioc_id) DO UPDATE SET
                    occurrence_count = ?,
                    last_seen_at = CASE WHEN excluded.last_seen_at > ioc_case_links.last_seen_at
                                        THEN excluded.last_seen_at ELSE ioc_case_links.last_seen_at END
                """,
                (cid, new_ioc_id, created_at, created_at, occ_count, json.dumps(["legacy_module_03"]), occ_count),
            )
    return migrated


def get_ioc_schema_version(conn: sqlite3.Connection) -> int:
    """Return the highest applied Module 10 IOC schema version, or 0 if none applied."""
    conn.execute(IOC_SCHEMA_MIGRATIONS_TABLE_SQL)
    rows = conn.execute("SELECT version FROM ioc_schema_migrations").fetchall()
    return max((int(r[0]) for r in rows), default=0)


def apply_ioc_migrations(conn: sqlite3.Connection) -> list[int]:
    """Apply pending Module 10 IOC migrations atomically and idempotently."""
    conn.execute(IOC_SCHEMA_MIGRATIONS_TABLE_SQL)
    applied_rows = conn.execute("SELECT version FROM ioc_schema_migrations").fetchall()
    applied = {int(r[0]) for r in applied_rows}
    newly_applied: list[int] = []

    if 1 not in applied:
        # Ensure base Module 03 `cases` table exists before creating FK-constrained tables
        if not _table_exists(conn, "cases"):
            return newly_applied
        already_in_tx = conn.in_transaction
        try:
            if not already_in_tx:
                conn.execute("BEGIN IMMEDIATE")
            for stmt in IOC_MIGRATION_V1_STATEMENTS:
                conn.execute(stmt)
            _backfill_finding_identities(conn)
            _backfill_legacy_module03_iocs(conn)
            conn.execute(
                "INSERT INTO ioc_schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (1, "ioc_intelligence_and_finding_identities", _utc_now_iso()),
            )
            if not already_in_tx:
                conn.execute("COMMIT")
            newly_applied.append(1)
            logger.info("Applied Module 10 IOC database migration v1.")
        except sqlite3.Error as exc:
            if not already_in_tx and conn.in_transaction:
                conn.execute("ROLLBACK")
            logger.error("Module 10 IOC migration v1 failed: %s", type(exc).__name__)
            raise StorageError("Failed to apply Module 10 IOC migration v1.") from exc

    return newly_applied
