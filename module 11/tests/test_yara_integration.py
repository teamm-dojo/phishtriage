"""Integration tests for Module 08 across SQLite persistence, EML/MBOX/sample ingestion."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from app import create_app

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


@pytest.fixture
def client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "yara_int.db"),
        }
    )
    return app.test_client()


def test_case_persistence_records_yara_findings_and_case_endpoint(client):
    raw_eml = (
        "From: Security <alert@northwind.example>\r\n"
        "Reply-To: verify@external-helpdesk.invalid\r\n"
        "To: staff@northwind.example\r\n"
        "Subject: YARA Case Persistence Test\r\n"
        "Message-ID: <m8-case-001@northwind.example>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"m8b\"\r\n"
        "\r\n"
        "--m8b\r\n"
        "Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n"
        "PHISHTRIAGE_SYNTHETIC_PHISH_BODY\r\n"
        "--m8b\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Content-Disposition: attachment; filename=\"fixture.bin\"\r\n\r\n"
        "PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST\r\n"
        "--m8b--\r\n"
    )
    create_resp = client.post("/api/cases", json={"raw_email": raw_eml, "priority": "HIGH"})
    assert create_resp.status_code == 201
    case_id = create_resp.json["id"]

    findings_resp = client.get(f"/api/cases/{case_id}/findings")
    assert findings_resp.status_code == 200
    yara_findings = [
        f for f in findings_resp.json["items"] if f["source_module"] == "yara_engine"
    ]
    assert len(yara_findings) >= 3
    matched_rule_ids = {f["evidence"]["rule_id"] for f in yara_findings}
    assert "PT_BODY_Synthetic_Phish_Marker" in matched_rule_ids
    assert "PT_ATT_Synthetic_Test_Marker" in matched_rule_ids

    case_yara = client.get(f"/api/cases/{case_id}/yara")
    assert case_yara.status_code == 200
    payload = case_yara.get_json()
    assert payload["case_id"] == case_id
    assert payload["yara_scan"]["yara_available"] is True
    assert len(payload["persisted_findings"]) == len(yara_findings)
    # Attachment target in stored case must be SKIPPED (not NO_MATCH) since raw bytes aren't persisted
    att_targets = [t for t in payload["yara_scan"]["targets"] if t["target_type"] == "attachment"]
    assert att_targets and att_targets[0]["status"] == "SKIPPED"

    assert client.get("/api/cases/999999/yara").status_code == 404


def test_eml_raw_mbox_and_sample_ingestion_include_yara_scan(client):
    # 1. Raw ingestion
    raw_resp = client.post(
        "/api/ingestion/raw",
        json={
            "raw_email": (
                "From: a@northwind.example\r\n"
                "Subject: Raw Test\r\n"
                "Content-Type: text/plain\r\n\r\n"
                "PHISHTRIAGE_SYNTHETIC_PHISH_BODY\r\n"
            ),
            "save_as_case": True,
        },
    )
    assert raw_resp.status_code == 200
    item_raw = raw_resp.get_json()["items"][0]
    assert item_raw["yara_scan"]["status"] == "MATCHED"
    assert item_raw["persisted"] is True

    # 2. EML upload ingestion
    eml_bytes = (SAMPLES_DIR / "attachments" / "att_macro_docm_lure.eml").read_bytes()
    eml_resp = client.post(
        "/api/ingestion/eml",
        data={"file": (io.BytesIO(eml_bytes), "macro.eml"), "save_as_case": "true"},
        content_type="multipart/form-data",
    )
    assert eml_resp.status_code == 200
    item_eml = eml_resp.get_json()["items"][0]
    assert item_eml["yara_scan"]["status"] == "MATCHED"
    assert item_eml["persisted"] is True

    # 3. MBOX batch ingestion
    mbox_bytes = (SAMPLES_DIR / "mailboxes" / "mbox_mixed_triage.mbox").read_bytes()
    mbox_resp = client.post(
        "/api/ingestion/mbox",
        data={"file": (io.BytesIO(mbox_bytes), "mixed.mbox"), "save_as_case": "false"},
        content_type="multipart/form-data",
    )
    assert mbox_resp.status_code == 200
    items = mbox_resp.get_json()["items"]
    assert len(items) >= 2
    assert all(i["yara_scan"] is not None for i in items if i["status"] == "PARSED")

    # 4. Synthetic sample library ingestion
    sample_resp = client.post(
        "/api/samples/att-pdf-javascript-lure/ingest",
        json={"save_as_case": True},
    )
    assert sample_resp.status_code == 200
    s_item = sample_resp.get_json()["items"][0]
    assert s_item["yara_scan"]["status"] == "MATCHED"
    assert any(
        m["rule_id"] == "PT_ATT_PDF_Active_Content"
        for m in s_item["yara_scan"]["matches"]
    )
