"""End-to-end integration tests connecting Module 10 with Modules 02-09."""

from __future__ import annotations

from pathlib import Path

from app import create_app
from app.detection import YaraEngine
from app.ingestion import IngestionLimits, IngestionService, SampleLibrary, default_samples_dir
from app.ioc import IOCRepository, IOCService
from app.parser import parse_email
from app.storage import CaseRepository, get_app_db


def test_ingestion_runs_yara_once_and_indexes_iocs_on_save(tmp_path: Path, monkeypatch):
    app = create_app({"TESTING": True, "PHISHTRIAGE_DB_PATH": str(tmp_path / "int.db")})
    scan_calls = {"count": 0}
    orig_scan = YaraEngine.scan_email

    def counting_scan(self, *args, **kwargs):
        scan_calls["count"] += 1
        return orig_scan(self, *args, **kwargs)

    monkeypatch.setattr(YaraEngine, "scan_email", counting_scan)

    with app.app_context():
        svc = IngestionService(
            repository=CaseRepository(get_app_db()),
            sample_library=SampleLibrary(default_samples_dir()),
            limits=IngestionLimits(),
            yara_engine=app.extensions["phishtriage_yara_engine"],
            rule_engine=app.extensions["phishtriage_rule_engine"],
        )
        batch = svc.ingest_sample("phish-account-verify", save_as_case=True)
        assert batch.persisted_count == 1
        assert scan_calls["count"] == 1  # YARA ran EXACTLY once!
        case_id = batch.items[0].case_id
        assert case_id is not None

        ioc_repo = IOCRepository(get_app_db())
        case_iocs = ioc_repo.get_case_iocs(case_id)
        assert len(case_iocs) > 0

        # Ensure Module 09 findings and YARA findings remain intact
        findings = CaseRepository(get_app_db()).get_findings(case_id)
        assert any(f.source_module == "rule_engine" for f in findings)
        assert batch.items[0].ioc_extraction is not None


def test_analyze_only_does_not_create_case_links(tmp_path: Path):
    app = create_app({"TESTING": True, "PHISHTRIAGE_DB_PATH": str(tmp_path / "nopersist.db")})
    client = app.test_client()
    raw = "From: a@no-save.example\r\nTo: b@target.example\r\nSubject: Test\r\n\r\nhttps://no-save.example/login\r\n"
    resp = client.post("/api/iocs/extract", json={"raw_email": raw, "save_as_case": False})
    assert resp.status_code == 200
    assert resp.json["persisted"] is False
    assert resp.json["case_id"] is None
    assert resp.json["unique_indicator_count"] >= 2
    assert client.get("/api/iocs").json["total"] == 0


def test_historical_case_reindexing_is_idempotent(tmp_path: Path):
    app = create_app({"TESTING": True, "PHISHTRIAGE_DB_PATH": str(tmp_path / "hist.db")})
    with app.app_context():
        db = get_app_db()
        repo = CaseRepository(db)
        parsed = parse_email(b"From: old@hist-case.example\r\nTo: b@target.example\r\nSubject: Old\r\n\r\nhttps://hist-case.example/x\r\n")
        # Simulate historical case created before IOC indexing
        case = repo.create_case(parsed, record_parser_findings=False, record_iocs=False)
        svc = IOCService(db)
        assert len(svc.repository.get_case_iocs(case.id)) == 0

        first = svc.index_existing_case(case.id)
        assert first["provenance"] == "historical_case_metadata"
        assert first["persistence_summary"]["inserted_occurrences"] > 0

        second = svc.index_existing_case(case.id)
        assert second["persistence_summary"]["inserted_occurrences"] == 0
        assert second["persistence_summary"]["skipped_occurrences"] > 0
