"""Database, migration, deduplication, and concurrency tests for Module 10."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from app.ioc import (
    IOCExtractor,
    IOCNormalizer,
    IOCObservation,
    IOCRepository,
    apply_ioc_migrations,
    get_ioc_schema_version,
    stable_occurrence_id,
)
from app.parser import parse_email
from app.storage import (
    CaseRepository,
    apply_migrations,
    connect_sqlite,
    validate_db_path,
)

EML_A = (
    b"From: alice@shared-dom.example\r\n"
    b"To: victim@target.example\r\n"
    b"Subject: Case A\r\n"
    b"\r\n"
    b"Visit https://shared-dom.example/step1\r\n"
)
EML_B = (
    b"From: bob@shared-dom.example\r\n"
    b"To: victim@target.example\r\n"
    b"Subject: Case B\r\n"
    b"\r\n"
    b"Visit https://shared-dom.example/step2\r\n"
)


def _open(tmp_path: Path, name: str = "ioc_test.db"):
    db_file = validate_db_path(tmp_path / name)
    conn = connect_sqlite(db_file)
    apply_migrations(conn)
    return db_file, conn


def test_migration_preserves_module_09_data_and_legacy_iocs(tmp_path: Path):
    db_file = validate_db_path(tmp_path / "m09_upgrade.db")
    conn = connect_sqlite(db_file)
    try:
        # Build Module 03/09 base schema only (skip IOC migration temporarily)
        from app.storage.schema import MIGRATION_V1_STATEMENTS, SCHEMA_MIGRATIONS_TABLE_SQL

        conn.execute(SCHEMA_MIGRATIONS_TABLE_SQL)
        conn.execute("BEGIN")
        for stmt in MIGRATION_V1_STATEMENTS:
            conn.execute(stmt)
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, 'initial', '2026-01-01T00:00:00+00:00')"
        )
        conn.execute("COMMIT")

        # Insert a legacy case, note, legacy duplicate rule_engine findings, and legacy IOC
        parsed_json = json.dumps({"headers": {"subject": "Legacy"}})
        cur = conn.execute(
            """
            INSERT INTO cases (case_reference, title, subject, sender, recipient, message_id,
                               raw_sha256, parsed_email_json, status, priority, created_at, updated_at)
            VALUES ('PT-LEGACY-001', 'Legacy Case', 'Legacy', 'a@old.example', 'b@old.example',
                    '<1@old>', ?, ?, 'NEW', 'MEDIUM', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')
            """,
            ("a" * 64, parsed_json),
        )
        cid = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO analyst_notes (case_id, author, note, created_at, updated_at) "
            "VALUES (?, 'soc', 'Keep note', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
            (cid,),
        )
        dup_ev = json.dumps({"finding_id": "RF-LEGACY-DUP-1", "rule_id": "TEST-1"})
        for _ in range(2):
            conn.execute(
                "INSERT INTO findings (case_id, source_module, finding_type, title, severity, evidence_json, created_at) "
                "VALUES (?, 'rule_engine', 'rule_match', 'Legacy Finding', 'HIGH', ?, '2026-01-01T00:00:00+00:00')",
                (cid, dup_ev),
            )
        ioc_cur = conn.execute(
            "INSERT INTO iocs (indicator_type, indicator_value, normalized_value, first_seen_at, last_seen_at) "
            "VALUES ('DOMAIN', 'Legacy.Example.', 'legacy.example', '2026-01-01T00:00:00+00:00', '2026-01-02T00:00:00+00:00')"
        )
        conn.execute(
            "INSERT INTO case_iocs (case_id, ioc_id, source, created_at) "
            "VALUES (?, ?, 'header', '2026-01-01T00:00:00+00:00')",
            (cid, int(ioc_cur.lastrowid)),
        )

        # Apply Module 10 migration twice (must be idempotent!)
        assert apply_ioc_migrations(conn) == [1]
        assert apply_ioc_migrations(conn) == []
        assert get_ioc_schema_version(conn) == 1

        # Existing case, note, and legacy duplicate finding rows preserved untouched
        assert conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM analyst_notes").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM findings WHERE source_module='rule_engine'").fetchone()[0] == 2
        # Unique identity registry holds 1 entry for RF-LEGACY-DUP-1
        assert conn.execute("SELECT COUNT(*) FROM finding_identities").fetchone()[0] == 1
        # Legacy IOC migrated into new ioc_registry and linked to case
        ioc_repo = IOCRepository(conn)
        migrated = ioc_repo.get_ioc_by_value("domain", "legacy.example")
        assert migrated is not None
        assert migrated.distinct_case_count == 1
    finally:
        conn.close()


def test_ioc_dedupe_distinct_case_count_and_timestamps(tmp_path: Path):
    _, conn = _open(tmp_path)
    try:
        case_repo = CaseRepository(conn)
        ioc_repo = IOCRepository(conn)
        c1 = case_repo.create_case(parse_email(EML_A), record_parser_findings=False)
        c2 = case_repo.create_case(parse_email(EML_B), record_parser_findings=False)

        norm = IOCNormalizer().normalize("domain", "Shared-Dom.Example.")
        o1 = IOCObservation(
            occurrence_id=stable_occurrence_id(
                ioc_id=norm.ioc_id,
                case_id=c1.id,
                source_module="parser",
                source_analyzer="m02",
                evidence_location="headers.from.domain",
            ),
            ioc_id=norm.ioc_id,
            indicator_type=norm.indicator_type,
            canonical_value=norm.canonical_value,
            display_value=norm.display_value,
            original_value=norm.original_value,
            source_module="parser",
            source_analyzer="m02",
            evidence_location="headers.from.domain",
            observed_at="2026-01-01T10:00:00+00:00",
        )
        o2_same_case_diff_loc = IOCObservation(
            occurrence_id=stable_occurrence_id(
                ioc_id=norm.ioc_id,
                case_id=c1.id,
                source_module="url_analyzer",
                source_analyzer="m06",
                evidence_location="urls[0].host",
            ),
            ioc_id=norm.ioc_id,
            indicator_type=norm.indicator_type,
            canonical_value=norm.canonical_value,
            display_value=norm.display_value,
            original_value=norm.original_value,
            source_module="url_analyzer",
            source_analyzer="m06",
            evidence_location="urls[0].host",
            observed_at="2026-01-02T10:00:00+00:00",
        )
        o3_case2 = IOCObservation(
            occurrence_id=stable_occurrence_id(
                ioc_id=norm.ioc_id,
                case_id=c2.id,
                source_module="parser",
                source_analyzer="m02",
                evidence_location="headers.from.domain",
            ),
            ioc_id=norm.ioc_id,
            indicator_type=norm.indicator_type,
            canonical_value=norm.canonical_value,
            display_value=norm.display_value,
            original_value=norm.original_value,
            source_module="parser",
            source_analyzer="m02",
            evidence_location="headers.from.domain",
            observed_at="2026-01-03T10:00:00+00:00",
        )

        # First insert
        r1 = ioc_repo.record_observations([o1, o2_same_case_diff_loc], case_id=c1.id)
        assert r1["inserted_occurrences"] == 2
        # Retry same observations -> zero new rows
        r1_dup = ioc_repo.record_observations([o1, o2_same_case_diff_loc], case_id=c1.id)
        assert r1_dup["inserted_occurrences"] == 0
        assert r1_dup["skipped_occurrences"] == 2

        ioc_repo.record_observations([o3_case2], case_id=c2.id)

        rec = ioc_repo.get_ioc(norm.ioc_id)
        assert rec.distinct_case_count == 2
        assert rec.occurrence_count == 3
        assert rec.first_seen_at == "2026-01-01T10:00:00+00:00"
        assert rec.last_seen_at == "2026-01-03T10:00:00+00:00"
    finally:
        conn.close()


def test_concurrent_rule_findings_and_ioc_writers(tmp_path: Path):
    """Practical multi-threaded concurrency test using independent SQLite connections."""
    db_file, conn = _open(tmp_path, "concurrent.db")
    try:
        case_repo = CaseRepository(conn)
        case = case_repo.create_case(parse_email(EML_A), record_parser_findings=False)
        case_id = case.id
    finally:
        conn.close()

    shared_signals = [
        {
            "title": "[RULE-CONC-1] Concurrent rule",
            "description": "Tests atomic finding_identities deduplication.",
            "severity": "HIGH",
            "evidence": {"finding_id": "RF-RULE-CONC-1-abcdef0123456789abcdef01", "rule_id": "RULE-CONC-1"},
        }
    ]
    norm = IOCNormalizer().normalize("domain", "race-test.example")
    barrier = threading.Barrier(6)
    errors: list[Exception] = []
    inserted_findings_total = 0
    lock = threading.Lock()

    def worker(idx: int) -> None:
        nonlocal inserted_findings_total
        w_conn = connect_sqlite(db_file, timeout=10.0)
        try:
            w_case_repo = CaseRepository(w_conn)
            w_ioc_repo = IOCRepository(w_conn)
            barrier.wait(timeout=5)
            inserted, _skipped = w_case_repo.save_rule_findings(case_id, shared_signals)
            with lock:
                inserted_findings_total += len(inserted)

            obs = IOCObservation(
                occurrence_id=stable_occurrence_id(
                    ioc_id=norm.ioc_id,
                    case_id=case_id,
                    source_module="parser",
                    source_analyzer="concurrency_test",
                    evidence_location="headers.from.domain",
                ),
                ioc_id=norm.ioc_id,
                indicator_type=norm.indicator_type,
                canonical_value=norm.canonical_value,
                display_value=norm.display_value,
                original_value=norm.original_value,
                source_module="parser",
                source_analyzer="concurrency_test",
                evidence_location="headers.from.domain",
                observed_at=f"2026-01-01T12:00:0{idx}+00:00",
            )
            w_ioc_repo.record_observations([obs], case_id=case_id)
        except Exception as exc:  # pragma: no cover - captured for assertion
            with lock:
                errors.append(exc)
        finally:
            w_conn.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    assert errors == [], f"Unexpected concurrency errors: {errors}"
    assert inserted_findings_total == 1

    verify_conn = connect_sqlite(db_file)
    try:
        finding_cnt = verify_conn.execute(
            "SELECT COUNT(*) FROM findings WHERE case_id = ? AND source_module = 'rule_engine'",
            (case_id,),
        ).fetchone()[0]
        assert finding_cnt == 1

        ioc_cnt = verify_conn.execute(
            "SELECT COUNT(*) FROM ioc_registry WHERE ioc_id = ?",
            (norm.ioc_id,),
        ).fetchone()[0]
        assert ioc_cnt == 1

        link_cnt = verify_conn.execute(
            "SELECT COUNT(*) FROM ioc_case_links WHERE case_id = ? AND ioc_id = ?",
            (case_id, norm.ioc_id),
        ).fetchone()[0]
        assert link_cnt == 1

        occ_cnt = verify_conn.execute(
            "SELECT COUNT(*) FROM ioc_occurrences WHERE case_id = ? AND ioc_id = ?",
            (case_id, norm.ioc_id),
        ).fetchone()[0]
        assert occ_cnt == 1
    finally:
        verify_conn.close()
