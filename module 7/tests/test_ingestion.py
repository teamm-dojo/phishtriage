"""Unit tests for the central IngestionService (Module 04)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from app.ingestion import (
    IngestionLimits,
    IngestionService,
    SampleLibrary,
    SOURCE_EML_FILE,
    SOURCE_MBOX_FILE,
    SOURCE_RAW_EMAIL,
    SOURCE_SYNTHETIC_SAMPLE,
    ValidationError,
    default_samples_dir,
)
from app.storage import CaseRepository, apply_migrations, connect_sqlite, validate_db_path

SAMPLE_EML = (
    b"Return-Path: <bounce@mailer.invalid>\r\n"
    b"From: Alert <alert@service.example>\r\n"
    b"To: analyst@northwind.example\r\n"
    b"Subject: Service Verification Test\r\n"
    b"Message-ID: <svc-001@service.example>\r\n"
    b"\r\n"
    b"Body text.\r\n"
)


@pytest.fixture
def repo(tmp_path: Path):
    conn = connect_sqlite(validate_db_path(tmp_path / "ing_svc.db"))
    apply_migrations(conn)
    try:
        yield CaseRepository(conn)
    finally:
        conn.close()


@pytest.fixture
def service(repo: CaseRepository) -> IngestionService:
    return IngestionService(
        repository=repo,
        sample_library=SampleLibrary(default_samples_dir()),
        limits=IngestionLimits(),
    )


def test_ingest_eml_and_persist_with_duplicate_detection(service: IngestionService, repo: CaseRepository):
    first = service.ingest_eml(SAMPLE_EML, filename="test.eml", save_as_case=True, priority="HIGH", actor="alice")
    assert first.success is True
    assert first.source_type == SOURCE_EML_FILE
    assert first.parsed_count == 1
    assert first.persisted_count == 1
    assert first.duplicate_count == 0
    item1 = first.items[0]
    assert item1.raw_sha256 == hashlib.sha256(SAMPLE_EML).hexdigest()
    assert item1.case_reference is not None
    assert item1.sender_mismatch is True
    assert item1.parsed_email is not None

    # Default policy preserves legitimate separate investigation while flagging duplicate
    second = service.ingest_eml(SAMPLE_EML, filename="test.eml", save_as_case=True)
    assert second.duplicate_count == 1
    assert second.persisted_count == 1
    assert item1.case_reference in second.items[0].duplicate.existing_case_references
    assert second.items[0].case_reference != item1.case_reference

    # Explicit skip_duplicates avoids duplicate creation on retry
    skipped = service.ingest_eml(SAMPLE_EML, filename="test.eml", save_as_case=True, skip_duplicates=True)
    assert skipped.skipped_count == 1
    assert skipped.persisted_count == 0
    assert skipped.duplicate_count == 1

    # Confirm both original cases exist in Module 03 repository
    assert repo.list_cases().total == 2


def test_ingest_raw_email_variants_and_errors(service: IngestionService):
    res = service.ingest_raw(SAMPLE_EML.decode("utf-8"), save_as_case=False)
    assert res.source_type == SOURCE_RAW_EMAIL
    assert res.parsed_count == 1
    assert res.persisted_count == 0

    with pytest.raises(ValidationError):
        service.ingest_raw("   \r\n  ")
    with pytest.raises(ValidationError):
        service.ingest_raw(12345)  # type: ignore[arg-type]


def test_ingest_mbox_partial_failure_and_persistence(service: IngestionService, tmp_path: Path):
    mbox_bytes = (
        b"From a@northwind.example Tue Jan 15 10:00:00 2024\n"
        + SAMPLE_EML.replace(b"\r\n", b"\n")
        + b"\n"
        b"From empty@northwind.example Tue Jan 15 10:01:00 2024\n"
        b"   \n\n"
        b"From b@northwind.example Tue Jan 15 10:02:00 2024\n"
        b"From: bob@northwind.example\n"
        b"To: carol@northwind.example\n"
        b"Subject: Valid Second Message\n\n"
        b"Hello Carol.\n\n"
    )
    batch = service.ingest_mbox(mbox_bytes, filename="triage.mbox", save_as_case=True)
    assert batch.source_type == SOURCE_MBOX_FILE
    assert batch.total_discovered == 3
    assert batch.processed_count == 3
    assert batch.parsed_count == 2
    assert batch.persisted_count == 2
    assert batch.skipped_count == 1
    assert batch.failed_count == 0


def test_ingest_persistence_failure_does_not_claim_saved(tmp_path: Path):
    class FailingRepo:
        def find_case_references_by_sha256(self, _sha: str) -> list[str]:
            return []

        def create_case(self, *_args, **_kwargs):
            from app.storage import StorageError
            raise StorageError("disk full")

    svc = IngestionService(repository=FailingRepo(), limits=IngestionLimits())  # type: ignore[arg-type]
    res = svc.ingest_eml(SAMPLE_EML, filename="fail.eml", save_as_case=True)
    assert res.parsed_count == 1
    assert res.persisted_count == 0
    assert res.items[0].persisted is False
    assert res.items[0].case_reference is None
    assert "persistence failed" in " ".join(res.items[0].warnings).lower()


def test_ingest_sample_eml_and_mbox(service: IngestionService):
    eml_res = service.ingest_sample("phish-account-verify", save_as_case=True)
    assert eml_res.source_type == SOURCE_SYNTHETIC_SAMPLE
    assert eml_res.source_name == "phish-account-verify"
    assert eml_res.parsed_count == 1
    assert eml_res.persisted_count == 1

    mbox_res = service.ingest_sample("mbox-mixed-triage", save_as_case=True)
    assert mbox_res.source_type == SOURCE_SYNTHETIC_SAMPLE
    assert mbox_res.parsed_count == 3
    assert mbox_res.persisted_count == 3

    no_lib = IngestionService(repository=None, sample_library=None)
    with pytest.raises(ValidationError):
        no_lib.ingest_sample("phish-account-verify")
