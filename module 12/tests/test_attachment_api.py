"""Integration tests for Module 07 Attachment REST API, SQLite findings, ingestion, and UI."""

from __future__ import annotations

import base64
import io
import zipfile
from pathlib import Path

import pytest

from app import create_app


def _make_docm_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr("word/vbaProject.bin", b"VBA\x00AutoOpen WScript.Shell")
    return buf.getvalue()


@pytest.fixture
def client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "att_api.db"),
        }
    )
    return app.test_client()


def test_post_attachments_inspect_and_magic_check(client):
    docm_bytes = _make_docm_bytes()

    # Multipart standalone attachment upload
    r1 = client.post(
        "/api/attachments/inspect",
        data={"attachment": (io.BytesIO(docm_bytes), "invoice.docm")},
        content_type="multipart/form-data",
    )
    assert r1.status_code == 200
    assert r1.json["executed"] is False
    assert r1.json["written_to_disk"] is False
    assert r1.json["attachment_count"] == 1
    assert r1.json["macro_count"] == 1
    assert r1.json["attachments"][0]["detected_magic_type"] == "ooxml_docx"

    # Base64 JSON spoofed PE executable claiming .pdf
    pe_b64 = base64.b64encode(b"MZ\x90\x00synthetic_pe").decode("ascii")
    r2 = client.post(
        "/api/attachments/inspect",
        json={
            "filename": "report.pdf",
            "content_type": "application/pdf",
            "content_base64": pe_b64,
        },
    )
    assert r2.status_code == 200
    assert r2.json["mismatch_count"] == 1
    assert r2.json["attachments"][0]["magic_vs_extension_mismatch"] is True
    assert any(f["finding_type"] == "attachment_type_spoofing" for f in r2.json["findings"])

    # Quick magic-check endpoint
    mc = client.post(
        "/api/attachments/magic-check",
        json={
            "filename": "report.pdf",
            "content_type": "application/pdf",
            "content_base64": pe_b64,
        },
    )
    assert mc.status_code == 200
    assert mc.json["detected_magic_type"] == "pe_executable"
    assert mc.json["magic_vs_extension_mismatch"] is True

    # Invalid inputs
    assert client.post("/api/attachments/inspect", json={}).status_code == 400
    assert client.post("/api/attachments/inspect", json={"content_base64": "not-base64!"}).status_code == 400
    assert client.post("/api/attachments/magic-check", json={}).status_code == 400


def test_case_persistence_records_attachment_findings_and_endpoint(client):
    sample_eml = (
        "From: Notice <ship@parcel-alert.invalid>\r\n"
        "To: ops@northwind.example\r\n"
        "Subject: PDF JS Attachment Test\r\n"
        "Message-ID: <m7-case-001@parcel-alert.invalid>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"m7b\"\r\n"
        "\r\n"
        "--m7b\r\n"
        "Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n"
        "See attached PDF.\r\n"
        "--m7b\r\n"
        "Content-Type: application/pdf\r\n"
        "Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n\r\n"
        "%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (1) >> >>\n%%EOF\r\n"
        "--m7b--\r\n"
    )
    create_resp = client.post(
        "/api/cases",
        json={"raw_email": sample_eml, "priority": "HIGH"},
    )
    assert create_resp.status_code == 201
    case_id = create_resp.json["id"]

    findings_resp = client.get(f"/api/cases/{case_id}/findings")
    assert findings_resp.status_code == 200
    att_findings = [
        f for f in findings_resp.json["items"] if f["source_module"] == "attachment_inspector"
    ]
    assert any(f["finding_type"] == "pdf_active_content" for f in att_findings)

    case_att_resp = client.get(f"/api/cases/{case_id}/attachments")
    assert case_att_resp.status_code == 200
    assert case_att_resp.json["case_id"] == case_id
    assert case_att_resp.json["attachment_inspection"]["attachment_count"] == 1
    assert len(case_att_resp.json["persisted_findings"]) == len(att_findings)

    assert client.get("/api/cases/999999/attachments").status_code == 404


def test_ingestion_samples_include_module_07_attachment_samples(client):
    s_zip = client.post("/api/samples/att-zip-with-risky-script/ingest", json={"save_as_case": True})
    assert s_zip.status_code == 200
    item_zip = s_zip.json["items"][0]
    assert item_zip["attachment_inspection"]["suspicious_count"] == 1
    assert item_zip["persisted"] is True

    s_docm = client.post("/api/samples/att-macro-docm-lure/ingest", json={"save_as_case": True})
    assert s_docm.status_code == 200
    assert s_docm.json["items"][0]["attachment_inspection"]["macro_count"] == 1

    s_pdf = client.post("/api/samples/att-pdf-javascript-lure/ingest", json={"save_as_case": False})
    assert s_pdf.status_code == 200
    assert s_pdf.json["items"][0]["attachment_inspection"]["attachments"][0]["pdf_report"]["has_javascript"] is True

    s_html = client.post("/api/samples/att-html-phish-form/ingest", json={"save_as_case": False})
    assert s_html.status_code == 200
    assert s_html.json["items"][0]["attachment_inspection"]["attachments"][0]["html_report"]["has_form"] is True


def test_attachments_and_cases_pages_render_module_07_views(client):
    att_page = client.get("/attachments")
    assert att_page.status_code == 200
    html = att_page.get_data(as_text=True)
    assert 'id="att-results-card"' in html
    assert 'id="magic-check-btn"' in html

    cases_page = client.get("/cases")
    assert cases_page.status_code == 200
    assert 'id="case-attachments-summary"' in cases_page.get_data(as_text=True)
