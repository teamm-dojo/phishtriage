"""Integration tests for Module 06 URL REST endpoints, SQLite findings, ingestion, and UI."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from app import create_app

PHISH_URL_EMAIL = (
    "From: Cloud Drive <noreply@fileshare.example>\r\n"
    "To: alex@northwind.example\r\n"
    "Subject: Document Shared With You\r\n"
    "Message-ID: <m6-api-001@fileshare.example>\r\n"
    "MIME-Version: 1.0\r\n"
    "Content-Type: multipart/alternative; boundary=\"m6b\"\r\n"
    "\r\n"
    "--m6b\r\n"
    "Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n"
    "Open https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbit.ly%2F3lure\r\n"
    "--m6b\r\n"
    "Content-Type: text/html; charset=\"utf-8\"\r\n\r\n"
    "<p><a href=\"https://login-redirect.invalid/verify\">https://drive.northwind.example/doc</a></p>\r\n"
    "<p><a href=\"http://203.0.113.88/auth\">Backup</a></p>\r\n"
    "--m6b--\r\n"
)


@pytest.fixture
def client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "urls_api.db"),
        }
    )
    return app.test_client()


def test_post_urls_analyze_all_input_modes(client):
    # JSON raw_email
    r1 = client.post("/api/urls/analyze", json={"raw_email": PHISH_URL_EMAIL})
    assert r1.status_code == 200
    assert r1.json["network_calls_made"] == 0
    assert r1.json["unique_url_count"] == 3
    assert r1.json["anchor_mismatch_count"] == 1
    assert r1.json["unwrapped_count"] == 1
    assert r1.json["shortener_count"] == 1
    assert r1.json["ip_host_count"] == 1
    for item in r1.json["urls"]:
        assert "http://" not in item["defanged_url"]
        assert "https://" not in item["defanged_url"]

    # Direct URL list JSON
    r2 = client.post(
        "/api/urls/analyze",
        json={
            "urls": ["https://xn--bank-0za.invalid/login"],
            "sender_domain": "bank.example",
        },
    )
    assert r2.status_code == 200
    assert r2.json["punycode_count"] == 1
    assert r2.json["urls"][0]["defanged_url"] == "hxxps://xn--bank-0za[.]invalid/login"

    # File upload + /parse decoupling
    r3 = client.post(
        "/api/urls/analyze",
        data={"file": (io.BytesIO(PHISH_URL_EMAIL.encode("utf-8")), "lure.eml")},
        content_type="multipart/form-data",
    )
    assert r3.status_code == 200
    assert r3.json["unique_url_count"] == 3

    parsed_resp = client.post("/parse", json={"raw_email": PHISH_URL_EMAIL})
    assert parsed_resp.status_code == 200
    assert "url_analysis" not in parsed_resp.json

    # Standalone defang & unwrap endpoints
    defang_resp = client.post("/api/urls/defang", json={"url": "https://evil.invalid/login"})
    assert defang_resp.status_code == 200
    assert defang_resp.json["defanged_url"] == "hxxps://evil[.]invalid/login"

    unwrap_resp = client.post(
        "/api/urls/unwrap",
        json={"url": "https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbit.ly%2F3lure"},
    )
    assert unwrap_resp.status_code == 200
    assert unwrap_resp.json["was_unwrapped"] is True
    assert unwrap_resp.json["defanged_url"] == "hxxps://bit[.]ly/3lure"

    # Invalid inputs
    assert client.post("/api/urls/analyze", json={}).status_code == 400
    assert client.post("/api/urls/analyze", json={"raw_email": "   "}).status_code == 400
    assert client.post("/api/urls/analyze", json={"urls": [123]}).status_code == 400


def test_case_persistence_records_url_findings_and_urls_endpoint(client):
    create_resp = client.post(
        "/api/cases",
        json={"raw_email": PHISH_URL_EMAIL, "priority": "HIGH"},
    )
    assert create_resp.status_code == 201
    case_id = create_resp.json["id"]

    findings_resp = client.get(f"/api/cases/{case_id}/findings")
    assert findings_resp.status_code == 200
    url_findings = [
        f for f in findings_resp.json["items"] if f["source_module"] == "url_analyzer"
    ]
    finding_types = {f["finding_type"] for f in url_findings}
    assert "anchor_text_mismatch" in finding_types
    assert "ip_host_url" in finding_types
    assert "url_shortener_detected" in finding_types

    urls_resp = client.get(f"/api/cases/{case_id}/urls")
    assert urls_resp.status_code == 200
    assert urls_resp.json["case_id"] == case_id
    assert urls_resp.json["url_analysis"]["unique_url_count"] == 3
    assert len(urls_resp.json["persisted_findings"]) == len(url_findings)

    assert client.get("/api/cases/999999/urls").status_code == 404


def test_ingestion_samples_include_module_06_url_samples(client):
    s1 = client.post(
        "/api/samples/phish-url-shortener-redirect/ingest",
        json={"save_as_case": True},
    )
    assert s1.status_code == 200
    item1 = s1.json["items"][0]
    assert item1["url_analysis"]["unwrapped_count"] == 1
    assert item1["url_analysis"]["shortener_count"] == 1
    assert item1["url_analysis"]["ip_host_count"] == 1
    assert item1["url_analysis"]["anchor_mismatch_count"] == 1

    s2 = client.post(
        "/api/samples/phish-url-punycode-lure/ingest",
        json={"save_as_case": True},
    )
    assert s2.status_code == 200
    item2 = s2.json["items"][0]
    assert item2["url_analysis"]["punycode_count"] == 1
    assert any(u["has_userinfo_trap"] for u in item2["url_analysis"]["urls"])


def test_urls_ingestion_and_cases_pages_render_dedicated_views(client):
    urls_page = client.get("/urls")
    assert urls_page.status_code == 200
    urls_html = urls_page.get_data(as_text=True)
    assert 'id="url-analysis-card"' in urls_html
    assert 'id="util-unwrap-btn"' in urls_html

    ingestion_page = client.get("/ingestion")
    assert ingestion_page.status_code == 200
    assert 'id="mbox-import-form"' in ingestion_page.get_data(as_text=True)

    cases_page = client.get("/cases")
    assert cases_page.status_code == 200
    assert 'id="case-url-summary"' in cases_page.get_data(as_text=True)

    wb_page = client.get("/workbench")
    assert wb_page.status_code == 200
    assert 'id="url-analysis-card"' not in wb_page.get_data(as_text=True)
