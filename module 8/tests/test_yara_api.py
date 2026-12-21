"""API and UI route tests for PhishTriage Module 08 (YARA Detection Engine)."""

from __future__ import annotations

import base64
import io
from pathlib import Path

import pytest

from app import create_app


@pytest.fixture
def client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "yara_api.db"),
        }
    )
    return app.test_client()


def test_get_yara_rules_inventory(client):
    resp = client.get("/api/yara/rules")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["yara_available"] is True
    assert data["backend"] == "yara-python"
    assert data["yara_version"].startswith("4.")
    assert data["rule_count"] >= 20
    assert "attachment" in data["rules_by_target"]
    assert all("rule_id" in r and "severity" in r and "explanation" in r for r in data["rules"])


def test_post_yara_scan_all_input_modes_and_validation(client):
    # JSON raw_email
    raw_eml = (
        "From: IT <a@northwind.example>\r\n"
        "Reply-To: verify@external-helpdesk.invalid\r\n"
        "To: user@northwind.example\r\n"
        "Subject: Check\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain\r\n\r\n"
        "PHISHTRIAGE_SYNTHETIC_PHISH_BODY\r\n"
    )
    r1 = client.post("/api/yara/scan", json={"raw_email": raw_eml})
    assert r1.status_code == 200
    d1 = r1.get_json()
    assert d1["status"] == "MATCHED"
    assert d1["executed"] is False
    assert d1["written_to_disk"] is False
    assert any(m["rule_id"] == "PT_BODY_Synthetic_Phish_Marker" for m in d1["matches"])

    # Multipart standalone attachment
    r2 = client.post(
        "/api/yara/scan",
        data={"attachment": (io.BytesIO(b"PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST"), "test.bin")},
        content_type="multipart/form-data",
    )
    assert r2.status_code == 200
    assert r2.get_json()["matches"][0]["attachment_filename"] == "test.bin"

    # Multipart .eml file upload
    r3 = client.post(
        "/api/yara/scan",
        data={"file": (io.BytesIO(raw_eml.encode("utf-8")), "lure.eml")},
        content_type="multipart/form-data",
    )
    assert r3.status_code == 200
    assert r3.get_json()["status"] == "MATCHED"

    # JSON content_base64
    b64 = base64.b64encode(b"PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST").decode("ascii")
    r4 = client.post(
        "/api/yara/scan",
        json={"content_base64": b64, "filename": "encoded.dat", "target_type": "attachment"},
    )
    assert r4.status_code == 200
    assert r4.get_json()["status"] == "MATCHED"

    # Raw RFC 5322 request body
    r5 = client.post("/api/yara/scan", data=raw_eml.encode("utf-8"), content_type="message/rfc822")
    assert r5.status_code == 200
    assert r5.get_json()["status"] == "MATCHED"

    # Validation errors
    assert client.post("/api/yara/scan", json={}).status_code == 400
    assert client.post("/api/yara/scan", json={"raw_email": "   "}).status_code == 400
    assert client.post("/api/yara/scan", json={"content_base64": "not-base64!"}).status_code == 400
    assert client.post("/api/yara/scan", json={"content_base64": b64, "target_type": "bogus"}).status_code == 400
    assert client.post("/api/yara/scan", data=b"", content_type="text/plain").status_code == 400
    assert client.post("/api/yara/scan", data={"raw_email": raw_eml}).status_code == 200
    assert client.post("/api/yara/scan", data={"raw_email": "   "}).status_code == 400
    assert (
        client.post(
            "/api/yara/scan",
            data={"file": (io.BytesIO(b"PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST"), "a.bin"), "input_type": "attachment"},
            content_type="multipart/form-data",
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/yara/scan",
            data={"attachment": (io.BytesIO(b""), "empty.bin")},
            content_type="multipart/form-data",
        ).status_code
        == 400
    )


def test_yara_and_cases_pages_render(client):
    yara_page = client.get("/yara")
    assert yara_page.status_code == 200
    html = yara_page.get_data(as_text=True)
    assert 'id="yara-availability-badge"' in html
    assert 'id="yara-scan-form"' in html
    assert 'id="yara-rules-body"' in html

    cases_page = client.get("/cases")
    assert cases_page.status_code == 200
    assert 'id="case-yara-summary"' in cases_page.get_data(as_text=True)
    assert 'id="case-open-yara-link"' in cases_page.get_data(as_text=True)
