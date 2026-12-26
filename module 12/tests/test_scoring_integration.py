"""Integration tests for Module 11 against the real synthetic corpus, SQLite, and IngestionService."""

from __future__ import annotations

from pathlib import Path

from app import create_app
from app.detection import RuleEngine
from app.ingestion import IngestionService, SampleLibrary
from app.ioc import IOCService
from app.parser import parse_email
from app.scoring import RiskScoringEngine, ScoringService
from app.storage import CaseRepository, get_app_db

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def _make_app(tmp_path: Path):
    return create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "scoring_test.db"),
        }
    )


def test_corpus_benign_under_20_and_phish_70_or_more(tmp_path: Path):
    app = _make_app(tmp_path)
    lib = SampleLibrary(SAMPLES_DIR)
    engine = RiskScoringEngine()
    rule_engine = app.extensions["phishtriage_rule_engine"]
    yara_engine = app.extensions["phishtriage_yara_engine"]

    benign_ids = [
        "benign-plain-business",
        "benign-multipart-project",
        "benign-service-notification",
        "benign-auth-aligned-pass",
        "att-harmless-text",
        "att-harmless-pdf-fixture",
    ]
    for sid in benign_ids:
        _, raw = lib.load_sample_bytes(sid)
        assessment = engine.score_email(raw, rule_engine=rule_engine, yara_engine=yara_engine)
        assert assessment.risk_score < 20, f"{sid} unexpectedly scored {assessment.risk_score}"
        assert assessment.risk_band == "Benign"
        assert assessment.threat_class == "benign"

    high_phish_ids = [
        "phish-spf-dkim-dmarc-fail",
        "phish-url-shortener-redirect",
    ]
    for sid in high_phish_ids:
        _, raw = lib.load_sample_bytes(sid)
        assessment = engine.score_email(raw, rule_engine=rule_engine, yara_engine=yara_engine)
        assert assessment.risk_score >= 70, f"{sid} scored {assessment.risk_score} < 70"
        assert assessment.risk_band == "High"
        assert assessment.threat_class == "credential_phish"


def test_case_creation_persists_score_and_rescores_with_feed_corroboration(tmp_path: Path):
    app = _make_app(tmp_path)
    raw = (SAMPLES_DIR / "phishing" / "phish_account_verify.eml").read_bytes()

    with app.app_context():
        db = get_app_db()
        repo = CaseRepository(db)
        parsed = parse_email(raw)
        record = repo.create_case(
            parsed,
            raw_email=raw,
            yara_engine=app.extensions["phishtriage_yara_engine"],
            rule_engine=app.extensions["phishtriage_rule_engine"],
        )
        assert isinstance(record.risk_score, float)
        initial_score = record.risk_score
        assert initial_score >= 40
        assert record.threat_class == "credential_phish"

        svc = ScoringService(
            db,
            yara_engine=app.extensions["phishtriage_yara_engine"],
            rule_engine=app.extensions["phishtriage_rule_engine"],
        )
        persisted = svc.get_case_assessment(record.id)
        assert persisted.risk_score == initial_score
        assert persisted.case_id == record.id

        # Import offline synthetic feed matching verify-login.invalid and create second case
        ioc_svc = IOCService(db, feeds_dir=Path(__file__).resolve().parents[1] / "feeds" / "samples")
        ioc_svc.feed_loader.import_bundled_feed("synthetic_threat_feed.json", import_mode="strict")

        repo.create_case(
            parsed,
            title="Duplicate Campaign Sighting",
            raw_email=raw,
            yara_engine=app.extensions["phishtriage_yara_engine"],
            rule_engine=app.extensions["phishtriage_rule_engine"],
        )

        # Re-scoring first case now captures feed match + cross-case IOC correlation
        rescored = svc.score_existing_case(record.id, persist=True, record_activity=True, actor="soc-1")
        assert rescored.risk_score > initial_score
        assert rescored.category_breakdown["ioc_intelligence"].capped_score >= 15.0
        assert rescored.confidence_level == "high"
        updated_case = repo.get_case(record.id)
        assert updated_case.risk_score == rescored.risk_score


def test_ingestion_service_reuses_single_rule_evaluation_when_scoring(tmp_path: Path, monkeypatch):
    app = _make_app(tmp_path)
    raw = (SAMPLES_DIR / "phishing" / "phish_url_punycode_lure.eml").read_bytes()

    with app.app_context():
        db = get_app_db()
        repo = CaseRepository(db)
        rule_engine: RuleEngine = app.extensions["phishtriage_rule_engine"]
        eval_calls = 0
        orig_eval = rule_engine.evaluate_email

        def _counting_eval(*args, **kwargs):
            nonlocal eval_calls
            eval_calls += 1
            return orig_eval(*args, **kwargs)

        monkeypatch.setattr(rule_engine, "evaluate_email", _counting_eval)
        svc = IngestionService(
            repository=repo,
            sample_library=app.extensions["phishtriage_sample_library"],
            limits=app.extensions["phishtriage_ingestion_limits"],
            yara_engine=app.extensions["phishtriage_yara_engine"],
            rule_engine=rule_engine,
        )
        batch = svc.ingest_eml(raw, filename="punycode.eml", save_as_case=True)
        assert batch.persisted_count == 1
        assert eval_calls == 1
        item = batch.items[0]
        assert item.risk_assessment is not None
        assert item.risk_assessment["threat_class"] == "credential_phish"
        assert item.risk_assessment["persisted"] is True
