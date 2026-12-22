"""Integration tests for Module 05 REST endpoints, Module 03 findings persistence, Module 04 ingestion, and UI."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from app import create_app


SPOOFED_EMAIL = (
    "Return-Path: <alerts@unknown.example>\r\n"
    "Authentication-Results: mx.target.example; "
    "spf=pass smtp.mailfrom=alerts@unknown.example; "
    "dkim=fail header.d=bank.example header.s=default; "
    "dmarc=fail (p=REJECT) header.from=bank.example\r\n"
    "DKIM-Signature: v=1; a=rsa-sha1; d=unknown.example; s=s1; bh=abc=; h=Subject; b=xyz=\r\n"
    "Received: from relay.unknown.example ([198.51.100.40]) by mx.target.example "
    "with ESMTPS id m5test; Tue, 15 Jan 2024 11:05:00 +0000\r\n"
    "From: Example Bank <support@bank.example>\r\n"
    "To: customer@target.example\r\n"
    "Subject: Verify Bank Alert\r\n"
    "Date: Tue, 15 Jan 2024 11:05:00 +0000\r\n"
    "Message-ID: <m5-api-001@bank.example>\r\n"
    "\r\n"
    "Synthetic test body.\r\n"
)


@pytest.fixture
def client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "auth_api.db"),
        }
    )
    return app.test_client()


def test_post_auth_analyze_variants(client):
    # JSON raw_email
    resp_json = client.post("/api/auth/analyze", json={"raw_email": SPOOFED_EMAIL})
    assert resp_json.status_code == 200
    data = resp_json.json
    assert data["analysis_mode"] == "offline"
    assert data["independent_verification"] is False
    assert data["spf"]["reported_result"] == "pass"
    assert data["dkim"]["reported_result"] == "fail"
    assert data["dmarc"]["reported_result"] == "fail"
    assert data["domain_alignment"] == "mismatch"
    assert any(f["finding_type"] == "sender_identity_mismatch" for f in data["findings"])

    # Multipart file upload
    resp_file = client.post(
        "/api/auth/analyze",
        data={"file": (io.BytesIO(SPOOFED_EMAIL.encode("utf-8")), "spoof.eml")},
        content_type="multipart/form-data",
    )
    assert resp_file.status_code == 200
    assert resp_file.json["domain_alignment"] == "mismatch"

    # Pre-parsed JSON payload from /parse (decoupled from auth)
    parsed_resp = client.post("/parse", json={"raw_email": SPOOFED_EMAIL})
    assert parsed_resp.status_code == 200
    assert "email_auth" not in parsed_resp.json
    resp_parsed = client.post(
        "/api/auth/analyze",
        json={"parsed_email": parsed_resp.json},
    )
    assert resp_parsed.status_code == 200
    assert resp_parsed.json["dmarc"]["reported_result"] == "fail"

    # Standalone DKIM check endpoint
    dkim_resp = client.post(
        "/api/auth/dkim-check",
        json={"dkim_signature": "v=1; a=rsa-sha1; d=unknown.example; s=s1; bh=abc=; h=Subject; b=xyz="},
    )
    assert dkim_resp.status_code == 200
    assert dkim_resp.json["structural_valid"] is False
    assert "from_header_not_signed" in dkim_resp.json["structural_issues"]

    # Invalid inputs
    assert client.post("/api/auth/analyze", json={}).status_code == 400
    assert client.post("/api/auth/analyze", json={"raw_email": "   "}).status_code == 400
    assert client.post("/api/auth/analyze", json={"raw_email": "From: a@b.example\r\n\r\nhi", "enable_dns": "maybe"}).status_code == 400


def test_case_persistence_records_email_auth_findings_and_auth_endpoint(client):
    create_resp = client.post(
        "/api/cases",
        json={"raw_email": SPOOFED_EMAIL, "priority": "HIGH"},
    )
    assert create_resp.status_code == 201
    case_id = create_resp.json["id"]

    findings_resp = client.get(f"/api/cases/{case_id}/findings")
    assert findings_resp.status_code == 200
    auth_findings = [
        f for f in findings_resp.json["items"] if f["source_module"] == "email_auth"
    ]
    assert len(auth_findings) >= 3
    assert any(f["finding_type"] == "potential_sender_spoofing" for f in auth_findings)
    assert any(f["finding_type"] == "dkim_structural_issue" for f in auth_findings)

    auth_resp = client.get(f"/api/cases/{case_id}/auth")
    assert auth_resp.status_code == 200
    assert auth_resp.json["case_id"] == case_id
    assert auth_resp.json["authentication"]["domain_alignment"] == "mismatch"
    assert len(auth_resp.json["persisted_findings"]) == len(auth_findings)

    assert client.get("/api/cases/999999/auth").status_code == 404


def test_ingestion_samples_include_module_05_auth_samples(client):
    pass_resp = client.post(
        "/api/samples/benign-auth-aligned-pass/ingest",
        json={"save_as_case": True},
    )
    assert pass_resp.status_code == 200
    item_pass = pass_resp.json["items"][0]
    assert item_pass["email_auth"]["spf"]["reported_result"] == "pass"
    assert item_pass["email_auth"]["dkim"]["reported_result"] == "pass"
    assert item_pass["email_auth"]["dmarc"]["reported_result"] == "pass"
    assert item_pass["email_auth"]["domain_alignment"] == "aligned"

    mismatch_resp = client.post(
        "/api/samples/phish-dmarc-alignment-mismatch/ingest",
        json={"save_as_case": True},
    )
    assert mismatch_resp.status_code == 200
    item_mismatch = mismatch_resp.json["items"][0]
    assert item_mismatch["email_auth"]["spf"]["reported_result"] == "pass"
    assert item_mismatch["email_auth"]["dmarc"]["reported_result"] == "fail"
    assert item_mismatch["email_auth"]["domain_alignment"] == "mismatch"
    assert any("alignment" in w.lower() for w in item_mismatch["warnings"])


def test_auth_and_cases_pages_render_dedicated_module_views(client):
    auth_page = client.get("/auth")
    assert auth_page.status_code == 200
    auth_html = auth_page.get_data(as_text=True)
    assert 'id="auth-analysis-card"' in auth_html
    assert 'id="dkim-check-form"' in auth_html

    cases_page = client.get("/cases")
    assert cases_page.status_code == 200
    assert 'id="case-auth-summary"' in cases_page.get_data(as_text=True)

    # /workbench remains focused on Module 02 parsing
    wb_page = client.get("/workbench")
    assert wb_page.status_code == 200
    assert 'id="auth-analysis-card"' not in wb_page.get_data(as_text=True)
