"""REST API and UI route tests for PhishTriage Module 09 (Rule Engine)."""

from __future__ import annotations

import io
from pathlib import Path

from app import create_app

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def _client(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "api_rules.db"),
        }
    )
    return app.test_client()


def test_rules_page_and_inventory_endpoint(tmp_path):
    client = _client(tmp_path)

    page = client.get("/rules")
    assert page.status_code == 200
    assert "Rule Engine Status" in page.get_data(as_text=True)

    inv = client.get("/api/rules")
    assert inv.status_code == 200
    data = inv.json
    assert data["total_rules"] == 24
    assert data["enabled_rules"] == 24
    assert len(data["rules"]) == 24
    assert "all" not in data["supported_operators"]
    assert "eq" in data["supported_operators"]


def test_evaluate_rules_json_raw_email_and_sample_id(tmp_path):
    client = _client(tmp_path)
    raw = (SAMPLES_DIR / "phishing" / "phish_spf_dkim_dmarc_fail.eml").read_text(encoding="utf-8")

    resp = client.post("/api/rules/evaluate", json={"raw_email": raw, "save_as_case": True})
    assert resp.status_code == 200
    data = resp.json
    assert data["rules_matched"] >= 5
    assert data["persisted"] is True
    assert isinstance(data["case_id"], int)
    matched_ids = {f["rule_id"] for f in data["findings"]}
    assert "COMP_001" in matched_ids

    # Case rules retrieval endpoint
    case_rules = client.get(f"/api/cases/{data['case_id']}/rules")
    assert case_rules.status_code == 200
    cr = case_rules.json
    assert isinstance(cr["risk_score"], (int, float))
    assert cr["risk_score"] >= 70
    assert cr["threat_class"] == "credential_phish"
    assert len(cr["persisted_findings"]) == len(data["findings"])

    # Sample ID evaluation
    s_resp = client.post("/api/rules/evaluate", json={"sample_id": "att-macro-docm-lure"})
    assert s_resp.status_code == 200
    assert any(f["rule_id"] == "COMP_003" for f in s_resp.json["findings"])


def test_evaluate_rules_eml_and_mbox_upload(tmp_path):
    client = _client(tmp_path)

    eml_bytes = (SAMPLES_DIR / "phishing" / "phish_url_shortener_redirect.eml").read_bytes()
    eml_resp = client.post(
        "/api/rules/evaluate",
        data={"file": (io.BytesIO(eml_bytes), "phish.eml")},
        content_type="multipart/form-data",
    )
    assert eml_resp.status_code == 200
    assert any(f["rule_id"] == "COMP_002" for f in eml_resp.json["findings"])

    mbox_bytes = (SAMPLES_DIR / "mailboxes" / "mbox_mixed_triage.mbox").read_bytes()
    mbox_resp = client.post(
        "/api/rules/evaluate",
        data={"file": (io.BytesIO(mbox_bytes), "mixed.mbox")},
        content_type="multipart/form-data",
    )
    assert mbox_resp.status_code == 200
    assert mbox_resp.json["parsed_count"] >= 2
    assert len(mbox_resp.json["messages"]) >= 2


def test_evaluate_rules_rejects_forbidden_and_invalid_inputs(tmp_path):
    client = _client(tmp_path)

    for forbidden_key in ("rule", "rule_yaml", "rule_path", "rules_dir", "expression", "eval"):
        resp = client.post(
            "/api/rules/evaluate",
            json={forbidden_key: "id: EVIL", "raw_email": "From: a@b.example\r\n\r\nhi"},
        )
        assert resp.status_code == 400
        assert "not permitted" in resp.json["error"]

    assert client.post("/api/rules/evaluate", json={}).status_code == 400
    assert client.post("/api/rules/evaluate", json={"raw_email": "   "}).status_code == 400
    assert client.post("/api/rules/evaluate", json={"sample_id": "nonexistent-sample"}).status_code == 404
    assert client.get("/api/cases/abc/rules").status_code == 400
    assert client.get("/api/cases/999999/rules").status_code == 404


def test_evaluate_rules_form_raw_and_forbidden_query_params(tmp_path):
    client = _client(tmp_path)
    raw = (SAMPLES_DIR / "phishing" / "phish_reply_to_mismatch.eml").read_text(encoding="utf-8")

    # Form field raw_email
    form_resp = client.post("/api/rules/evaluate", data={"raw_email": raw, "save_as_case": "false"})
    assert form_resp.status_code == 200
    assert any(f["rule_id"] == "HDR_001" for f in form_resp.json["findings"])

    # Raw RFC 5322 body
    raw_resp = client.post(
        "/api/rules/evaluate",
        data=raw.encode("utf-8"),
        content_type="message/rfc822",
    )
    assert raw_resp.status_code == 200
    assert raw_resp.json["rules_matched"] >= 1

    # Forbidden query & form parameters
    assert client.post("/api/rules/evaluate?rule_path=/etc/passwd", data=raw.encode("utf-8")).status_code == 400
    assert client.post("/api/rules/evaluate", data={"raw_email": raw, "rule_yaml": "bad"}).status_code == 400
    assert client.post("/api/rules/evaluate", data={"raw_email": "   "}).status_code == 400
    assert client.post("/api/rules/evaluate", data=b"   ", content_type="message/rfc822").status_code == 400
    assert client.post(
        "/api/rules/evaluate",
        data={"file": (io.BytesIO(b""), "empty.eml")},
        content_type="multipart/form-data",
    ).status_code == 400
