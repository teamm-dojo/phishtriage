"""Unit tests for SQLite storage repository, findings, IOCs, notes, and activity history."""

from __future__ import annotations

import hashlib
import os
import sqlite3
from pathlib import Path

import pytest

from app.parser import parse_email
from app.storage import (
    CaseNotFoundError,
    CaseRepository,
    ConflictError,
    InvalidStatusTransitionError,
    LATEST_SCHEMA_VERSION,
    ValidationError,
    apply_migrations,
    connect_sqlite,
    get_current_schema_version,
    transaction,
    validate_db_path,
)

SYNTHETIC_PHISH_EML = (
    b"Return-Path: <bounce@spoof-sender.example>\r\n"
    b"Received: from relay2.target.example ([10.0.0.5]) by mx.target.example "
    b"with ESMTPS id hop2; Tue, 15 Jan 2024 10:02:00 +0000\r\n"
    b"Received: from mail.evil.example ([203.0.113.42]) by relay2.target.example "
    b"with ESMTP id hop1; Tue, 15 Jan 2024 10:00:00 +0000\r\n"
    b"From: \"Billing Desk\" <billing@trusted-brand.example>\r\n"
    b"Reply-To: collect@attacker-reply.example\r\n"
    b"To: victim@target.example\r\n"
    b"Subject: Urgent Invoice Overdue\r\n"
    b"Date: Tue, 15 Jan 2024 10:00:00 +0000\r\n"
    b"Message-ID: <inv-9988@trusted-brand.example>\r\n"
    b"\r\n"
    b"Please review your overdue invoice.\r\n"
)


@pytest.fixture
def db_path(tmp_path: Path) -> str:
    return validate_db_path(tmp_path / "test_cases.db")


@pytest.fixture
def conn(db_path: str):
    connection = connect_sqlite(db_path)
    apply_migrations(connection)
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture
def repo(conn: sqlite3.Connection) -> CaseRepository:
    return CaseRepository(conn)


def test_fresh_db_initialization_wal_foreign_keys_and_permissions(db_path: str):
    connection = connect_sqlite(db_path)
    try:
        applied = apply_migrations(connection)
        assert applied == [LATEST_SCHEMA_VERSION]
        assert get_current_schema_version(connection) == LATEST_SCHEMA_VERSION

        fk_enabled = connection.execute("PRAGMA foreign_keys;").fetchone()[0]
        assert fk_enabled == 1

        journal_mode = connection.execute("PRAGMA journal_mode;").fetchone()[0]
        assert journal_mode.lower() == "wal"

        if os.name == "posix":
            mode = os.stat(db_path).st_mode & 0o777
            assert mode == 0o600
    finally:
        connection.close()


def test_foreign_key_enforcement_and_delete_restriction(conn: sqlite3.Connection, repo: CaseRepository):
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            """
            INSERT INTO analyst_notes (case_id, author, note, created_at, updated_at)
            VALUES (999999, 'tester', 'orphan note', '2024-01-15T10:00:00+00:00', '2024-01-15T10:00:00+00:00')
            """
        )

    parsed = parse_email(SYNTHETIC_PHISH_EML)
    created = repo.create_case(parsed)
    # Deleting parent case while activity/findings reference it must fail (ON DELETE RESTRICT)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM cases WHERE id = ?", (created.id,))


def test_transaction_rollback_on_failure(conn: sqlite3.Connection, repo: CaseRepository):
    parsed = parse_email(SYNTHETIC_PHISH_EML)
    created = repo.create_case(parsed)

    with pytest.raises(RuntimeError, match="forced failure"):
        with transaction(conn):
            conn.execute("UPDATE cases SET title = 'ShouldRollback' WHERE id = ?", (created.id,))
            raise RuntimeError("forced failure")

    reloaded = repo.get_case(created.id)
    assert reloaded.title == "Urgent Invoice Overdue"


def test_persistence_across_reconnect(db_path: str):
    conn1 = connect_sqlite(db_path)
    apply_migrations(conn1)
    repo1 = CaseRepository(conn1)
    parsed = parse_email(SYNTHETIC_PHISH_EML)
    created = repo1.create_case(parsed, title="Reconnect Test", priority="HIGH", actor="alice")
    repo1.add_note(created.id, "Persisted analyst observation.", author="alice")
    conn1.close()

    conn2 = connect_sqlite(db_path)
    try:
        repo2 = CaseRepository(conn2)
        loaded = repo2.get_case(created.id)
        assert loaded.case_reference == created.case_reference
        assert loaded.title == "Reconnect Test"
        assert loaded.priority == "HIGH"
        assert loaded.raw_sha256 == hashlib.sha256(SYNTHETIC_PHISH_EML).hexdigest()
        notes = repo2.get_notes(created.id)
        assert len(notes) == 1
        assert notes[0].note == "Persisted analyst observation."
    finally:
        conn2.close()


def test_case_crud_duplicate_fingerprints_and_nullable_scores(repo: CaseRepository):
    parsed = parse_email(SYNTHETIC_PHISH_EML)
    case1 = repo.create_case(parsed, title="Investigation One")
    case2 = repo.create_case(parsed, title="Investigation Two")

    # Duplicate emails may be stored as separate investigations without discarding evidence
    assert case1.id != case2.id
    assert case1.case_reference != case2.case_reference
    assert case1.raw_sha256 == case2.raw_sha256
    assert isinstance(case1.risk_score, (int, float))
    assert 0 <= case1.risk_score <= 100
    assert case1.threat_class in {"benign", "credential_phish", "bec", "malware", "suspicious"}
    assert case1.status == "NEW"
    assert case1.archived_at is None

    updated = repo.update_case(case1.id, title="Updated Investigation", priority="CRITICAL", actor="bob")
    assert updated.title == "Updated Investigation"
    assert updated.priority == "CRITICAL"

    # No-op update keeps record intact
    unchanged = repo.update_case(case1.id, title="Updated Investigation", priority="CRITICAL")
    assert unchanged.updated_at == updated.updated_at

    # Parser findings recorded from actual sender mismatch signal
    findings = repo.get_findings(case1.id)
    assert any(f.finding_type == "sender_mismatch" and f.source_module == "parser" for f in findings)

    # Raw dict creation without SHA-256 fails cleanly
    with pytest.raises(ValidationError):
        repo.create_case({"headers": {"subject": "Missing Hash"}})


def test_status_transitions_archive_and_restore(repo: CaseRepository):
    parsed = parse_email(SYNTHETIC_PHISH_EML)
    case = repo.create_case(parsed, actor="alice")

    # Invalid status value
    with pytest.raises(ValidationError):
        repo.change_status(case.id, "NON_EXISTENT")

    # Self-transition rejected
    with pytest.raises(InvalidStatusTransitionError):
        repo.change_status(case.id, "NEW")

    case = repo.change_status(case.id, "IN_PROGRESS", actor="alice")
    case = repo.change_status(case.id, "UNDER_REVIEW", actor="bob")
    case = repo.change_status(case.id, "ESCALATED", actor="bob")
    case = repo.change_status(case.id, "CLOSED", actor="lead")
    assert case.status == "CLOSED"

    # Disallowed transition from CLOSED -> ESCALATED
    with pytest.raises(InvalidStatusTransitionError):
        repo.change_status(case.id, "ESCALATED")

    # Archiving preserves status
    archived = repo.archive_case(case.id, actor="lead")
    assert archived.is_archived is True
    assert archived.archived_at is not None
    assert archived.status == "CLOSED"

    with pytest.raises(ConflictError):
        repo.archive_case(case.id)

    # Restoring preserves status
    restored = repo.restore_case(case.id, actor="lead")
    assert restored.is_archived is False
    assert restored.archived_at is None
    assert restored.status == "CLOSED"

    with pytest.raises(ConflictError):
        repo.restore_case(case.id)

    # Reopen closed case
    reopened = repo.change_status(case.id, "IN_PROGRESS", actor="lead")
    assert reopened.status == "IN_PROGRESS"

    actions = [a.action for a in repo.get_activity(case.id)]
    assert actions == [
        "CASE_CREATED",
        "STATUS_CHANGED",
        "STATUS_CHANGED",
        "STATUS_CHANGED",
        "STATUS_CHANGED",
        "CASE_ARCHIVED",
        "CASE_RESTORED",
        "STATUS_CHANGED",
    ]


def test_findings_iocs_and_duplicate_prevention(repo: CaseRepository):
    parsed = parse_email(SYNTHETIC_PHISH_EML)
    case1 = repo.create_case(parsed, record_parser_findings=False)
    case2 = repo.create_case(parsed, record_parser_findings=False)

    finding = repo.add_finding(
        case1.id,
        source_module="url_analyzer",
        finding_type="suspicious_link",
        title="Credential harvesting redirect",
        description="Link redirects to lookalike domain.",
        severity="HIGH",
        evidence={"hops": 2},
    )
    assert finding.severity == "HIGH"
    assert finding.evidence == {"hops": 2}
    assert len(repo.get_findings(case1.id)) == 1

    # IOC normalization and duplicate prevention
    ioc1 = repo.upsert_ioc("DOMAIN", "Evil-Phish.Example.")
    ioc2 = repo.upsert_ioc("domain", "evil-phish.example")
    assert ioc1.id == ioc2.id
    assert ioc1.normalized_value == "evil-phish.example"

    # Link same IOC to two different cases, and prevent duplicate link within same case
    link1 = repo.associate_ioc(case1.id, "IP", "203.0.113.42", source="received_hop")
    link1_dup = repo.associate_ioc(case1.id, "ip", "203.0.113.42", source="manual")
    link2 = repo.associate_ioc(case2.id, "IP", "203.0.113.42", source="received_hop")
    assert link1.id == link1_dup.id == link2.id
    assert len(repo.get_case_iocs(case1.id)) == 1
    assert len(repo.get_case_iocs(case2.id)) == 1

    # Other IOC types
    repo.associate_ioc(case1.id, "EMAIL", "Attacker@Example.com", source="header")
    repo.associate_ioc(case1.id, "URL", "https://evil.example/login", source="body")
    repo.associate_ioc(case1.id, "SHA256", "A" * 64, source="attachment")
    repo.associate_ioc(case1.id, "MD5", "b" * 32, source="attachment")
    assert len(repo.get_case_iocs(case1.id)) == 5

    with pytest.raises(ValidationError):
        repo.upsert_ioc("IP", "not-an-ip")
    with pytest.raises(ValidationError):
        repo.upsert_ioc("UNKNOWN", "value")
    with pytest.raises(ValidationError):
        repo.upsert_ioc("SHA256", "deadbeef")
    with pytest.raises(ValidationError):
        repo.upsert_ioc("MD5", "short")


def test_analyst_notes_validation_update_and_activity(repo: CaseRepository):
    parsed = parse_email(SYNTHETIC_PHISH_EML)
    case = repo.create_case(parsed)

    with pytest.raises(ValidationError):
        repo.add_note(case.id, "")
    with pytest.raises(ValidationError):
        repo.add_note(case.id, "   \t\n  ")

    note = repo.add_note(case.id, "Initial header review complete.", author="analyst-1")
    assert note.author == "analyst-1"

    updated = repo.update_note(case.id, note.id, "Updated review findings.", actor="analyst-2")
    assert updated.note == "Updated review findings."

    notes = repo.get_notes(case.id)
    assert len(notes) == 1
    assert notes[0].note == "Updated review findings."

    actions = [a.action for a in repo.get_activity(case.id)]
    assert "NOTE_ADDED" in actions
    assert "NOTE_UPDATED" in actions

    with pytest.raises(CaseNotFoundError):
        repo.update_note(case.id, 999999, "Missing note")


def test_search_filter_sort_and_pagination(repo: CaseRepository):
    email_a = (
        b"From: alpha@sender-a.example\r\n"
        b"To: alice@target.example\r\n"
        b"Subject: Wire Transfer Request\r\n"
        b"Message-ID: <alpha-001@sender-a.example>\r\n\r\nBody A\r\n"
    )
    email_b = (
        b"From: beta@sender-b.example\r\n"
        b"To: bob@target.example\r\n"
        b"Subject: Password Reset Alert\r\n"
        b"Message-ID: <beta-002@sender-b.example>\r\n\r\nBody B\r\n"
    )
    email_c = (
        b"From: gamma@sender-c.example\r\n"
        b"To: carol@target.example\r\n"
        b"Subject: Shipping Notification\r\n"
        b"Message-ID: <gamma-003@sender-c.example>\r\n\r\nBody C\r\n"
    )

    c1 = repo.create_case(parse_email(email_a), priority="LOW")
    c2 = repo.create_case(parse_email(email_b), priority="CRITICAL")
    c3 = repo.create_case(parse_email(email_c), priority="HIGH")
    repo.change_status(c2.id, "ESCALATED")
    repo.archive_case(c3.id)

    # Default excludes archived
    active = repo.list_cases()
    assert active.total == 2
    assert {c.id for c in active.items} == {c1.id, c2.id}

    # Archived filter
    archived = repo.list_cases(archived=True)
    assert archived.total == 1
    assert archived.items[0].id == c3.id

    # Search by subject, sender, recipient, message_id, case_reference, fingerprint
    assert repo.list_cases(search="Wire Transfer").items[0].id == c1.id
    assert repo.list_cases(search="beta@sender-b.example").items[0].id == c2.id
    assert repo.list_cases(search="bob@target.example").items[0].id == c2.id
    assert repo.list_cases(search="alpha-001").items[0].id == c1.id
    assert repo.list_cases(search=c1.case_reference).items[0].id == c1.id
    assert repo.list_cases(search=c2.raw_sha256[:16]).items[0].id == c2.id

    # Status and priority filters
    assert repo.list_cases(status="ESCALATED").total == 1
    assert repo.list_cases(priority="LOW").total == 1

    # Date range filter
    all_cases = repo.list_cases(archived=None, created_from="2020-01-01T00:00:00Z", created_to="2099-12-31T23:59:59Z")
    assert all_cases.total == 3

    # Sort by priority desc
    sorted_prio = repo.list_cases(archived=None, sort_by="priority", sort_dir="desc")
    assert [c.priority for c in sorted_prio.items] == ["CRITICAL", "HIGH", "LOW"]

    # Pagination
    p1 = repo.list_cases(archived=None, sort_by="priority", sort_dir="desc", page=1, page_size=2)
    p2 = repo.list_cases(archived=None, sort_by="priority", sort_dir="desc", page=2, page_size=2)
    assert p1.total == 3
    assert p1.total_pages == 2
    assert len(p1.items) == 2
    assert len(p2.items) == 1

    # Invalid sort/page bounds
    with pytest.raises(ValidationError):
        repo.list_cases(sort_by="id; DROP TABLE cases")
    with pytest.raises(ValidationError):
        repo.list_cases(sort_dir="sideways")
    with pytest.raises(ValidationError):
        repo.list_cases(page_size=500, max_page_size=100)
