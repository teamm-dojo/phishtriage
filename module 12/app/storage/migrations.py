"""Version-controlled, idempotent SQLite migrations for PhishTriage (Module 03)."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone

from app.logger import logger
from app.storage.exceptions import StorageError
from app.storage.schema import MIGRATION_V1_STATEMENTS, SCHEMA_MIGRATIONS_TABLE_SQL


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True, slots=True)
class Migration:
    """Single numbered database schema migration."""

    version: int
    name: str
    statements: tuple[str, ...]


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="initial_case_management_schema",
        statements=MIGRATION_V1_STATEMENTS,
    ),
)


def get_applied_versions(conn: sqlite3.Connection) -> set[int]:
    """Return the set of migration version numbers already applied."""
    conn.execute(SCHEMA_MIGRATIONS_TABLE_SQL)
    rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
    return {int(row[0]) for row in rows}


def get_current_schema_version(conn: sqlite3.Connection) -> int:
    """Return the highest applied schema version, or 0 if none applied."""
    applied = get_applied_versions(conn)
    return max(applied, default=0)


def apply_migrations(
    conn: sqlite3.Connection,
    migrations: tuple[Migration, ...] = MIGRATIONS,
) -> list[int]:
    """Apply all pending migrations in ascending version order atomically.

    Returns the list of newly applied migration version numbers.
    """
    conn.execute(SCHEMA_MIGRATIONS_TABLE_SQL)
    applied = get_applied_versions(conn)
    newly_applied: list[int] = []

    for migration in sorted(migrations, key=lambda m: m.version):
        if migration.version in applied:
            continue
        try:
            conn.execute("BEGIN")
            for stmt in migration.statements:
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (migration.version, migration.name, _utc_now_iso()),
            )
            conn.execute("COMMIT")
            newly_applied.append(migration.version)
            logger.info(
                "Applied database migration v%d (%s)",
                migration.version,
                migration.name,
            )
        except sqlite3.Error as exc:
            conn.execute("ROLLBACK")
            logger.error(
                "Database migration v%d (%s) failed and was rolled back: %s",
                migration.version,
                migration.name,
                type(exc).__name__,
            )
            raise StorageError(f"Failed to apply migration v{migration.version}") from exc

    if migrations is MIGRATIONS:
        from app.ioc.schema import apply_ioc_migrations
        from app.scoring.schema import apply_scoring_migrations
        from app.escalation.schema import apply_escalation_migrations

        apply_ioc_migrations(conn)
        apply_scoring_migrations(conn)
        apply_escalation_migrations(conn)

    return newly_applied
