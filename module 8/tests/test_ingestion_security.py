"""Security tests for Module 04 ingestion, validation, cleanup, and offline isolation."""

from __future__ import annotations

import io
import os
import socket
import tempfile
from pathlib import Path

import pytest

from app import create_app


@pytest.fixture
def client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "ing_sec.db"),
            "PHISHTRIAGE_MAX_MESSAGE_MB": 1,
            "MAX_CONTENT_LENGTH": 2 * 1024 * 1024,
        }
    )
    return app.test_client()


def test_path_traversal_and_unsafe_uploads_blocked(client):
    payload = b"From: a@northwind.example\r\nSubject: Hi\r\n\r\nBody"
    for bad_name in ("../evil.eml", "/etc/evil.eml", "sub\\evil.eml", "%2e%2e%2fevil.eml", "evil\x00.eml"):
        resp = client.post(
            "/api/ingestion/eml",
            data={"file": (io.BytesIO(payload), bad_name)},
            content_type="multipart/form-data",
        )
        assert resp.status_code in (400, 415)
        assert "error" in resp.json

    # Unsupported archive format -> 415
    zip_resp = client.post(
        "/api/ingestion/eml",
        data={"file": (io.BytesIO(b"PK\x03\x04dummy"), "bundle.zip")},
        content_type="multipart/form-data",
    )
    assert zip_resp.status_code == 415

    # Missing file field -> 400
    assert client.post("/api/ingestion/eml").status_code == 400
    assert client.post("/api/ingestion/mbox").status_code == 400


def test_oversized_upload_returns_413_json(client):
    huge = b"X" * (3 * 1024 * 1024)
    resp = client.post(
        "/api/ingestion/mbox",
        data={"file": (io.BytesIO(huge), "huge.mbox")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 413
    assert "error" in resp.json


def test_xss_and_sqli_payloads_stored_safely(client):
    xss = "<script>alert(1)</script><img src=x onerror=alert(2)>"
    sqli = "'; DROP TABLE cases; --"
    raw = (
        f"From: \"{sqli}\" <attacker@evil.invalid>\r\n"
        f"Subject: {xss}\r\n\r\n"
        f"{xss}\n{sqli}\r\n"
    )
    resp = client.post("/api/ingestion/raw", json={"raw_email": raw, "save_as_case": True, "title": sqli})
    assert resp.status_code == 200
    assert resp.json["persisted_count"] == 1

    cases = client.get("/api/cases", query_string={"q": sqli})
    assert cases.status_code == 200
    assert "traceback" not in cases.get_data(as_text=True).lower()

    # Verify table intact and XSS/SQLi stored literally
    case_id = resp.json["items"][0]["case_id"]
    fetched = client.get(f"/api/cases/{case_id}")
    assert fetched.status_code == 200
    assert fetched.json["title"] == sqli
    assert fetched.json["subject"] == xss

    xss_search = client.get("/api/cases", query_string={"q": "<script>alert(1)"})
    assert xss_search.status_code == 200
    assert xss_search.json["total"] == 1


def test_no_outbound_network_calls_during_ingestion(client, monkeypatch):
    def _deny_network(*_args, **_kwargs):
        raise AssertionError("Outbound network access is forbidden during ingestion!")

    monkeypatch.setattr(socket, "create_connection", _deny_network)
    resp = client.post("/api/samples/phish-account-verify/ingest", json={"save_as_case": True})
    assert resp.status_code == 200
    assert resp.json["parsed_count"] == 1


def test_temp_files_cleaned_up_on_success_and_error(client):
    before = {f for f in os.listdir(tempfile.gettempdir()) if f.startswith("phishtriage_")}

    good = (
        b"From a@northwind.example Tue Jan 15 10:00:00 2024\n"
        b"From: a@northwind.example\nSubject: Cleanup OK\n\nBody.\n\n"
    )
    ok_resp = client.post(
        "/api/ingestion/mbox",
        data={"file": (io.BytesIO(good), "ok.mbox")},
        content_type="multipart/form-data",
    )
    assert ok_resp.status_code == 200

    bad_resp = client.post(
        "/api/ingestion/mbox",
        data={"file": (io.BytesIO(b"not a mailbox"), "bad.mbox")},
        content_type="multipart/form-data",
    )
    assert bad_resp.status_code == 400

    after = {f for f in os.listdir(tempfile.gettempdir()) if f.startswith("phishtriage_")}
    assert after == before
