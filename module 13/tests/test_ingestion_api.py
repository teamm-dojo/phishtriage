"""Integration tests for Module 04 ingestion & sample library REST APIs."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from app import create_app


@pytest.fixture
def client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "ing_api.db"),
            "PHISHTRIAGE_MAX_MBOX_MESSAGES": 2,
        }
    )
    return app.test_client()


def test_eml_ingestion_api_and_case_persistence(client):
    eml = (
        b"From: sender@northwind.example\r\n"
        b"To: analyst@northwind.example\r\n"
        b"Subject: API EML Upload\r\n\r\n"
        b"Hello from API.\r\n"
    )
    # Browser reports unexpected MIME type; must still accept valid .eml
    resp = client.post(
        "/api/ingestion/eml",
        data={"file": (io.BytesIO(eml), "upload.eml", "application/octet-stream"), "save_as_case": "true", "priority": "HIGH"},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    body = resp.json
    assert body["success"] is True
    assert body["parsed_count"] == 1
    assert body["persisted_count"] == 1
    case_ref = body["items"][0]["case_reference"]
    assert case_ref.startswith("PT-")

    cases = client.get("/api/cases").json
    assert cases["total"] == 1
    assert cases["items"][0]["case_reference"] == case_ref


def test_mbox_ingestion_api_truncation_and_persistence(client):
    mbox = (
        b"From a@northwind.example Tue Jan 15 10:00:00 2024\n"
        b"From: a@northwind.example\nSubject: Msg 1\n\nBody 1.\n\n"
        b"From b@northwind.example Tue Jan 15 10:01:00 2024\n"
        b"From: b@northwind.example\nSubject: Msg 2\n\nBody 2.\n\n"
        b"From c@northwind.example Tue Jan 15 10:02:00 2024\n"
        b"From: c@northwind.example\nSubject: Msg 3\n\nBody 3.\n\n"
    )
    # Client attempts to bypass server limit with max_messages=50 -> clamped to 2
    resp = client.post(
        "/api/ingestion/mbox",
        data={"file": (io.BytesIO(mbox), "mixed.mbox"), "save_as_case": "true", "max_messages": "50"},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    data = resp.json
    assert data["total_discovered"] == 3
    assert data["processed_count"] == 2
    assert data["parsed_count"] == 2
    assert data["persisted_count"] == 2
    assert data["truncated"] is True


def test_raw_ingestion_api(client):
    resp = client.post(
        "/api/ingestion/raw",
        json={
            "raw_email": "From: a@northwind.example\r\nSubject: Raw API\r\n\r\nBody",
            "save_as_case": True,
        },
    )
    assert resp.status_code == 200
    assert resp.json["parsed_count"] == 1
    assert resp.json["persisted_count"] == 1

    assert client.post("/api/ingestion/raw", json={}).status_code == 400


def test_samples_api_list_filter_get_and_ingest(client):
    listing = client.get("/api/samples")
    assert listing.status_code == 200
    assert listing.json["total"] >= 18

    phish = client.get("/api/samples?category=phishing")
    assert phish.status_code == 200
    assert phish.json["total"] >= 3

    detail = client.get("/api/samples/phish-account-verify")
    assert detail.status_code == 200
    assert detail.json["synthetic"] is True

    ing = client.post("/api/samples/phish-account-verify/ingest", json={"save_as_case": True})
    assert ing.status_code == 200
    assert ing.json["parsed_count"] == 1
    assert ing.json["persisted_count"] == 1

    ing_mbox = client.post("/api/samples/mbox-with-duplicates/ingest", json={"save_as_case": True})
    assert ing_mbox.status_code == 200
    assert ing_mbox.json["duplicate_count"] >= 1

    assert client.get("/api/samples/missing-sample").status_code == 404
    assert client.get("/api/samples/..secret").status_code == 400


def test_invalid_config_rejected():
    with pytest.raises(ValueError):
        create_app({"PHISHTRIAGE_MAX_MBOX_MESSAGES": -5})
    with pytest.raises(ValueError):
        create_app({"PHISHTRIAGE_MAX_MESSAGE_MB": 0})
