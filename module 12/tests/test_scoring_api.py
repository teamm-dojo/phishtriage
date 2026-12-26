"""API tests for Module 11 Risk Scoring REST endpoints and /scoring workbench."""

from __future__ import annotations

import io
from pathlib import Path

from app import create_app

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def _client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "scoring_api.db"),
        }
    )
    return app.test_client()


def test_scoring_page_config_and_stats_endpoints(tmp_path: Path):
    client = _client(tmp_path)

    page = client.get("/scoring")
    assert page.status_code == 200
    assert b"Risk Scoring" in page.data

    cfg = client.get("/api/scoring/config")
    assert cfg.status_code == 200
    assert cfg.json["max_total_score"] == 100.0
    assert set(cfg.json["category_caps"].keys()) == {
        "headers",
        "authentication",
        "urls",
        "attachments",
        "yara",
        "composite",
        "ioc_intelligence",
    }

    stats = client.get("/api/scoring/stats")
    assert stats.status_code == 200
    assert stats.json["scored_cases"] == 0


def test_evaluate_scoring_all_input_modes_and_case_endpoints(tmp_path: Path):
    client = _client(tmp_path)

    # 1. Benign sample_id -> Benign (<20)
    benign_resp = client.post("/api/scoring/evaluate", json={"sample_id": "benign-plain-business"})
    assert benign_resp.status_code == 200
    assert benign_resp.json["risk_score"] < 20
    assert benign_resp.json["risk_band"] == "Benign"
    assert benign_resp.json["threat_class"] == "benign"

    # 2. Phishing raw_email with save_as_case=True -> High (>=70)
    phish_raw = (SAMPLES_DIR / "phishing" / "phish_spf_dkim_dmarc_fail.eml").read_text(encoding="utf-8")
    phish_resp = client.post(
        "/api/scoring/evaluate",
        json={"raw_email": phish_raw, "save_as_case": True},
    )
    assert phish_resp.status_code == 200
    data = phish_resp.json
    assert data["risk_score"] >= 70
    assert data["risk_band"] == "High"
    assert data["threat_class"] == "credential_phish"
    assert data["persisted"] is True
    case_id = data["case_id"]

    # 3. GET /api/cases/<id>/score & POST /api/cases/<id>/score
    get_score = client.get(f"/api/cases/{case_id}/score")
    assert get_score.status_code == 200
    assert get_score.json["risk_score"] == data["risk_score"]

    rescore = client.post(f"/api/cases/{case_id}/score", json={"actor": "soc-lead"})
    assert rescore.status_code == 200
    assert rescore.json["persisted"] is True

    # 4. Evaluate existing case_id via /api/scoring/evaluate
    eval_case = client.post("/api/scoring/evaluate", json={"case_id": case_id, "persist": False})
    assert eval_case.status_code == 200
    assert eval_case.json["case_id"] == case_id

    # 5. Multipart .eml and .mbox upload
    eml_bytes = (SAMPLES_DIR / "attachments" / "att_double_extension_inert.eml").read_bytes()
    eml_resp = client.post(
        "/api/scoring/evaluate",
        data={"file": (io.BytesIO(eml_bytes), "double.eml")},
        content_type="multipart/form-data",
    )
    assert eml_resp.status_code == 200
    assert eml_resp.json["threat_class"] == "malware"

    mbox_bytes = (SAMPLES_DIR / "mailboxes" / "mbox_mixed_triage.mbox").read_bytes()
    mbox_resp = client.post(
        "/api/scoring/evaluate",
        data={"file": (io.BytesIO(mbox_bytes), "triage.mbox")},
        content_type="multipart/form-data",
    )
    assert mbox_resp.status_code == 200
    assert mbox_resp.json["parsed_count"] >= 2

    # 6. Batch score-cases & stats reflect persisted case
    batch_score = client.post("/api/scoring/score-cases", json={"limit": 100})
    assert batch_score.status_code == 200
    assert batch_score.json["cases_scored"] >= 1

    stats = client.get("/api/scoring/stats")
    assert stats.status_code == 200
    assert stats.json["scored_cases"] >= 1
    assert stats.json["by_band"]["High"] >= 1

    # 7. Phishing alerts feed for SourceStack notification dock (defanged, non-benign >= min_score)
    alerts = client.get("/api/scoring/alerts?min_score=40&limit=10")
    assert alerts.status_code == 200
    assert alerts.json["count"] >= 1
    top_alert = alerts.json["alerts"][0]
    assert top_alert["risk_score"] >= 40
    assert top_alert["threat_class"] != "benign"
    assert top_alert["href"].startswith("/cases?case_id=")
    assert "[@]" in (top_alert["sender"] or "")
    assert "[.]" in (top_alert["sender"] or "")


def test_scoring_api_error_handling(tmp_path: Path):
    client = _client(tmp_path)

    assert client.post("/api/scoring/evaluate", json={}).status_code == 400
    assert client.post("/api/scoring/evaluate", json={"sample_id": "nonexistent-id"}).status_code == 404
    assert client.post("/api/scoring/evaluate", json={"case_id": 999999}).status_code == 404
    assert client.post("/api/scoring/evaluate", json={"case_id": True}).status_code == 400
    assert client.get("/api/cases/999999/score").status_code == 404
    assert client.post("/api/scoring/score-cases", json={"limit": -1}).status_code == 400
    assert client.get("/api/scoring/alerts?min_score=bad").status_code == 400
    assert client.get("/api/scoring/alerts?limit=0").status_code == 400
