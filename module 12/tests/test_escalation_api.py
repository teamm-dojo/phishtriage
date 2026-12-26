"""API tests for Module 12 SOC Escalation REST endpoints and /escalation workbench."""

from __future__ import annotations

import io
from pathlib import Path

from app import create_app

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def _client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "escalation_api.db"),
        }
    )
    return app.test_client()


def test_escalation_page_config_and_stats(tmp_path: Path):
    client = _client(tmp_path)

    page = client.get("/escalation")
    assert page.status_code == 200
    assert b"SOC Escalation" in page.data

    cfg = client.get("/api/escalation/config")
    assert cfg.status_code == 200
    assert len(cfg.json["soc_tiers"]) == 4
    assert cfg.json["priorities"] == ["P1", "P2", "P3"]

    stats = client.get("/api/escalation/stats")
    assert stats.status_code == 200
    assert stats.json["escalated_cases"] == 0


def test_escalation_advise_all_modes_and_case_endpoints(tmp_path: Path):
    client = _client(tmp_path)

    # 1. Benign sample -> Tier 1 Close
    benign = client.post("/api/escalation/advise", json={"sample_id": "benign-plain-business"})
    assert benign.status_code == 200
    assert benign.json["soc_tier"] == "TIER_1_CLOSE"

    # 2. High-risk phishing -> Tier 3 CSIRT + save_as_case=True
    phish_raw = (SAMPLES_DIR / "phishing" / "phish_spf_dkim_dmarc_fail.eml").read_text(encoding="utf-8")
    phish = client.post(
        "/api/escalation/advise",
        json={"raw_email": phish_raw, "save_as_case": True},
    )
    assert phish.status_code == 200
    assert phish.json["soc_tier"] == "TIER_3_CSIRT"
    assert phish.json["actions_by_priority"]["P1"] >= 1
    assert phish.json["all_iocs_defanged"] is True
    case_id = phish.json["case_id"]

    # 3. Case endpoints GET & POST /api/cases/<id>/escalation
    get_esc = client.get(f"/api/cases/{case_id}/escalation")
    assert get_esc.status_code == 200
    assert get_esc.json["soc_tier"] == "TIER_3_CSIRT"

    post_esc = client.post(
        f"/api/cases/{case_id}/escalation",
        json={"apply_recommendation": True, "actor": "soc-lead"},
    )
    assert post_esc.status_code == 200
    assert post_esc.json["persisted"] is True

    case_after = client.get(f"/api/cases/{case_id}")
    assert case_after.json["status"] == "ESCALATED"

    # 4. Multipart .eml and .mbox upload
    eml_bytes = (SAMPLES_DIR / "phishing" / "phish_url_shortener_redirect.eml").read_bytes()
    eml_resp = client.post(
        "/api/escalation/advise",
        data={"file": (io.BytesIO(eml_bytes), "phish.eml")},
        content_type="multipart/form-data",
    )
    assert eml_resp.status_code == 200
    assert eml_resp.json["actions_by_priority"]["P1"] >= 1
    assert eml_resp.json["all_iocs_defanged"] is True

    mbox_bytes = (SAMPLES_DIR / "mailboxes" / "mbox_mixed_triage.mbox").read_bytes()
    mbox_resp = client.post(
        "/api/escalation/advise",
        data={"file": (io.BytesIO(mbox_bytes), "mixed.mbox")},
        content_type="multipart/form-data",
    )
    assert mbox_resp.status_code == 200
    assert mbox_resp.json["parsed_count"] >= 2

    # 5. Batch escalate-cases & stats
    batch_esc = client.post("/api/escalation/escalate-cases", json={"limit": 100})
    assert batch_esc.status_code == 200
    assert batch_esc.json["cases_escalated"] >= 1

    stats = client.get("/api/escalation/stats")
    assert stats.status_code == 200
    assert stats.json["by_tier"]["TIER_3_CSIRT"] >= 1


def test_escalation_api_error_handling(tmp_path: Path):
    client = _client(tmp_path)
    assert client.post("/api/escalation/advise", json={}).status_code == 400
    assert client.post("/api/escalation/advise", json={"sample_id": "missing"}).status_code == 404
    assert client.post("/api/escalation/advise", json={"case_id": 999999}).status_code == 404
    assert client.post("/api/escalation/advise", json={"case_id": True}).status_code == 400
    assert client.get("/api/cases/999999/escalation").status_code == 404
    assert client.post("/api/escalation/escalate-cases", json={"limit": 0}).status_code == 400
