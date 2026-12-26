"""Tests for version-controlled SQLite schema migrations and data preservation."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from app.parser import parse_email
from app.storage import (
    CaseRepository,
    LATEST_SCHEMA_VERSION,
    MIGRATIONS,
    Migration,
    StorageError,
    apply_migrations,
    connect_sqlite,
    get_applied_versions,
    get_current_schema_version,
    validate_db_path,
)


def test_migrations_are_idempotent(tmp_path: Path):
    db_file = validate_db_path(tmp_path / "mig.db")
    conn = connect_sqlite(db_file)
    try:
        first = apply_migrations(conn)
        assert first == [1]
        assert get_applied_versions(conn) == {1}
        assert get_current_schema_version(conn) == LATEST_SCHEMA_VERSION

        # Running migrations again applies nothing and does not fail
        second = apply_migrations(conn)
        assert second == []
        assert get_applied_versions(conn) == {1}
    finally:
        conn.close()


def test_incremental_migration_preserves_existing_data(tmp_path: Path):
    db_file = validate_db_path(tmp_path / "upgrade.db")
    conn = connect_sqlite(db_file)
    try:
        apply_migrations(conn)
        repo = CaseRepository(conn)
        parsed = parse_email(
            b"From: a@example.com\r\nTo: b@example.com\r\nSubject: Keep Me\r\n\r\nPreserved body.\r\n"
        )
        created = repo.create_case(parsed, title="Existing Record")

        extended = MIGRATIONS + (
            Migration(
                version=2,
                name="add_case_tag_column",
                statements=("ALTER TABLE cases ADD COLUMN external_ref TEXT;",),
            ),
        )
        applied = apply_migrations(conn, migrations=extended)
        assert applied == [2]
        assert get_current_schema_version(conn) == 2

        # Existing row survived upgrade
        loaded = repo.get_case(created.id)
        assert loaded.title == "Existing Record"
        assert loaded.case_reference == created.case_reference
    finally:
        conn.close()


def test_failed_migration_rolls_back_atomically(tmp_path: Path):
    db_file = validate_db_path(tmp_path / "rollback.db")
    conn = connect_sqlite(db_file)
    try:
        apply_migrations(conn)
        failing_migrations = MIGRATIONS + (
            Migration(
                version=2,
                name="broken_migration",
                statements=(
                    "CREATE TABLE should_not_exist (id INTEGER PRIMARY KEY);",
                    "THIS IS INVALID SQL;",
                ),
            ),
        )
        with pytest.raises(StorageError):
            apply_migrations(conn, migrations=failing_migrations)

        assert get_applied_versions(conn) == {1}
        exists = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='should_not_exist'"
        ).fetchone()
        assert exists is None
    finally:
        conn.close()
