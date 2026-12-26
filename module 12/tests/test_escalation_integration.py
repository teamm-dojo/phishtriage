"""Integration tests for Module 12 persistence, CaseRepository, and IngestionService."""

from __future__ import annotations

from pathlib import Path

from app import create_app
from app.escalation import EscalationService
from app.ingestion import IngestionService
from app.parser import parse_email
from app.storage import CaseRepository, get_app_db

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def _make_app(tmp_path: Path):
    return create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "escalation_int.db"),
        }
    )


def test_case_creation_persists_escalation_and_applies_recommendation(tmp_path: Path):
    app = _make_app(tmp_path)
    phish_raw = (SAMPLES_DIR / "phishing" / "phish_spf_dkim_dmarc_fail.eml").read_bytes()
    benign_raw = (SAMPLES_DIR / "benign" / "benign_plain_business.eml").read_bytes()

    with app.app_context():
        db = get_app_db()
        repo = CaseRepository(db)

        phish_case = repo.create_case(
            parse_email(phish_raw),
            raw_email=phish_raw,
            yara_engine=app.extensions["phishtriage_yara_engine"],
            rule_engine=app.extensions["phishtriage_rule_engine"],
        )
        benign_case = repo.create_case(
            parse_email(benign_raw),
            raw_email=benign_raw,
            yara_engine=app.extensions["phishtriage_yara_engine"],
            rule_engine=app.extensions["phishtriage_rule_engine"],
        )

        esc_svc = EscalationService(
            db,
            yara_engine=app.extensions["phishtriage_yara_engine"],
            rule_engine=app.extensions["phishtriage_rule_engine"],
        )
        phish_plan = esc_svc.get_case_escalation(phish_case.id)
        assert phish_plan.soc_tier == "TIER_3_CSIRT"
        assert phish_plan.actions_by_priority["P1"] >= 1
        assert phish_plan.all_iocs_defanged is True

        benign_plan = esc_svc.get_case_escalation(benign_case.id)
        assert benign_plan.soc_tier == "TIER_1_CLOSE"
        assert benign_plan.recommended_case_status == "CLOSED"

        # Apply recommendation transitions case status/priority cleanly
        updated_plan = esc_svc.advise_for_case(
            phish_case.id,
            persist=True,
            apply_recommendation=True,
            record_activity=True,
            actor="soc-lead",
        )
        assert updated_plan.persisted is True
        reloaded = repo.get_case(phish_case.id)
        assert reloaded.status == "ESCALATED"
        assert reloaded.priority in {"HIGH", "CRITICAL"}


def test_ingestion_populates_escalation_plan(tmp_path: Path):
    app = _make_app(tmp_path)
    raw = (SAMPLES_DIR / "phishing" / "phish_url_shortener_redirect.eml").read_bytes()

    with app.app_context():
        db = get_app_db()
        svc = IngestionService(
            repository=CaseRepository(db),
            sample_library=app.extensions["phishtriage_sample_library"],
            limits=app.extensions["phishtriage_ingestion_limits"],
            yara_engine=app.extensions["phishtriage_yara_engine"],
            rule_engine=app.extensions["phishtriage_rule_engine"],
        )
        batch = svc.ingest_eml(raw, filename="url_lure.eml", save_as_case=True)
        assert batch.persisted_count == 1
        plan = batch.items[0].escalation_plan
        assert plan is not None
        assert plan["soc_tier"] == "TIER_3_CSIRT"
        assert plan["actions_by_priority"]["P1"] >= 1
        assert plan["all_iocs_defanged"] is True
