"""Integration tests for the /api/cases REST API and Module 01/02 regressions."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path

import pytest

from app import create_app
from app.storage import CaseRepository, get_app_db

SYNTHETIC_EMAIL = (
    "Return-Path: <bounce@mailer.example>\r\n"
    "Received: from mail.suspicious.example ([203.0.113.99]) by mx.target.example "
    "with ESMTP id abc123; Tue, 15 Jan 2024 10:00:00 +0000\r\n"
    "From: \"Security\" <security@corp.example>\r\n"
    "To: employee@corp.example\r\n"
    "Subject: Action Required: Verify Session\r\n"
    "Date: Tue, 15 Jan 2024 10:00:00 +0000\r\n"
    "Message-ID: <session-123@corp.example>\r\n"
    "\r\n"
    "Click here to verify your session.\r\n"
)


@pytest.fixture
def app(tmp_path: Path):
    db_file = tmp_path / "api_test.db"
    application = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(db_file),
            "PHISHTRIAGE_DEFAULT_PAGE_SIZE": 10,
            "PHISHTRIAGE_MAX_PAGE_SIZE": 25,
        }
    )
    yield application


@pytest.fixture
def client(app):
    return app.test_client()


def test_app_creates_database_automatically_on_startup(tmp_path: Path):
    db_file = tmp_path / "auto_created.db"
    assert not db_file.exists()

    application = create_app({"TESTING": True, "PHISHTRIAGE_DB_PATH": str(db_file)})
    assert db_file.exists()
    assert application.test_client().get("/api/cases").status_code == 200


def test_full_case_lifecycle_via_rest_api(client):
    # Create case via JSON raw_email
    create_resp = client.post(
        "/api/cases",
        json={"raw_email": SYNTHETIC_EMAIL, "title": "Session Phish", "priority": "HIGH", "actor": "soc-1"},
    )
    assert create_resp.status_code == 201
    created = create_resp.json
    case_id = created["id"]
    assert created["case_reference"].startswith("PT-")
    assert created["title"] == "Session Phish"
    assert created["priority"] == "HIGH"
    assert created["status"] == "NEW"
    assert isinstance(created["risk_score"], (int, float))
    assert 0 <= created["risk_score"] <= 100
    assert created["threat_class"] in {"benign", "credential_phish", "bec", "malware", "suspicious"}
    assert created["raw_sha256"] == hashlib.sha256(SYNTHETIC_EMAIL.encode("utf-8")).hexdigest()
    assert created["is_archived"] is False

    # Retrieve case
    get_resp = client.get(f"/api/cases/{case_id}")
    assert get_resp.status_code == 200
    assert get_resp.json["parsed_email"]["headers"]["subject"] == "Action Required: Verify Session"

    # Update metadata (title + priority)
    patch_resp = client.patch(
        f"/api/cases/{case_id}",
        json={"title": "Session Phish Confirmed", "priority": "CRITICAL", "actor": "soc-2"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json["title"] == "Session Phish Confirmed"
    assert patch_resp.json["priority"] == "CRITICAL"

    # Reject status inside PATCH /api/cases/<id>
    bad_patch = client.patch(f"/api/cases/{case_id}", json={"status": "CLOSED"})
    assert bad_patch.status_code == 400

    # Status transition
    status_resp = client.patch(
        f"/api/cases/{case_id}/status",
        json={"status": "IN_PROGRESS", "actor": "soc-2"},
    )
    assert status_resp.status_code == 200
    assert status_resp.json["status"] == "IN_PROGRESS"

    # Invalid transition (same status) -> 409
    bad_transition = client.patch(
        f"/api/cases/{case_id}/status",
        json={"status": "IN_PROGRESS"},
    )
    assert bad_transition.status_code == 409

    # Notes
    note_resp = client.post(
        f"/api/cases/{case_id}/notes",
        json={"note": "Verified mismatched Return-Path domain.", "author": "soc-2"},
    )
    assert note_resp.status_code == 201
    notes_list = client.get(f"/api/cases/{case_id}/notes")
    assert notes_list.status_code == 200
    assert len(notes_list.json["items"]) == 1

    # Findings & IOCs
    findings_resp = client.get(f"/api/cases/{case_id}/findings")
    assert findings_resp.status_code == 200
    assert any(f["finding_type"] == "sender_mismatch" for f in findings_resp.json["items"])

    iocs_resp = client.get(f"/api/cases/{case_id}/iocs")
    assert iocs_resp.status_code == 200
    assert iocs_resp.json["items"] == []

    # DELETE archives by default rather than deleting evidence
    del_resp = client.delete(f"/api/cases/{case_id}")
    assert del_resp.status_code == 200
    assert del_resp.json["case"]["is_archived"] is True
    assert del_resp.json["case"]["status"] == "IN_PROGRESS"

    # Hidden from default active list, visible when archived=true
    assert client.get("/api/cases").json["total"] == 0
    assert client.get("/api/cases?archived=true").json["total"] == 1

    # Double archive -> 409
    assert client.post(f"/api/cases/{case_id}/archive").status_code == 409

    # Restore preserves status
    restore_resp = client.post(f"/api/cases/{case_id}/restore", json={"actor": "soc-lead"})
    assert restore_resp.status_code == 200
    assert restore_resp.json["is_archived"] is False
    assert restore_resp.json["status"] == "IN_PROGRESS"

    # Activity trail
    act_resp = client.get(f"/api/cases/{case_id}/activity")
    assert act_resp.status_code == 200
    actions = [a["action"] for a in act_resp.json["items"]]
    assert actions == [
        "CASE_CREATED",
        "TITLE_UPDATED",
        "PRIORITY_CHANGED",
        "STATUS_CHANGED",
        "NOTE_ADDED",
        "CASE_ARCHIVED",
        "CASE_RESTORED",
    ]


def test_create_case_via_file_upload_and_search(client):
    eml_bytes = SYNTHETIC_EMAIL.encode("utf-8")
    resp = client.post(
        "/api/cases",
        data={
            "file": (io.BytesIO(eml_bytes), "phish.eml"),
            "title": "Uploaded Case",
            "priority": "MEDIUM",
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 201
    assert resp.json["title"] == "Uploaded Case"

    search_resp = client.get("/api/cases?q=Verify%20Session&status=NEW&sort_by=priority&sort_dir=asc")
    assert search_resp.status_code == 200
    assert search_resp.json["total"] == 1


def test_data_survives_app_restart(tmp_path: Path):
    db_file = tmp_path / "restart.db"
    app1 = create_app({"TESTING": True, "PHISHTRIAGE_DB_PATH": str(db_file)})
    created = app1.test_client().post("/api/cases", json={"raw_email": SYNTHETIC_EMAIL}).json
    case_id = created["id"]

    # Brand new app instance pointing at the same DB file
    app2 = create_app({"TESTING": True, "PHISHTRIAGE_DB_PATH": str(db_file)})
    fetched = app2.test_client().get(f"/api/cases/{case_id}")
    assert fetched.status_code == 200
    assert fetched.json["case_reference"] == created["case_reference"]


def test_parse_endpoint_backward_compatibility_and_raw_sha256(client):
    parse_resp = client.post("/parse", json={"raw_email": SYNTHETIC_EMAIL})
    assert parse_resp.status_code == 200
    data = parse_resp.json
    assert data["headers"]["subject"] == "Action Required: Verify Session"
    assert data["headers"]["sender"]["address"] == "security@corp.example"
    assert data["delivery_path"]["origin_ip"] == "203.0.113.99"
    assert data["raw_sha256"] == hashlib.sha256(SYNTHETIC_EMAIL.encode("utf-8")).hexdigest()


def test_iocs_endpoint_returns_associated_iocs(app, client):
    created = client.post("/api/cases", json={"raw_email": SYNTHETIC_EMAIL}).json
    with app.app_context():
        repo = CaseRepository(get_app_db())
        repo.associate_ioc(created["id"], "IP", "203.0.113.99", source="received_hop")

    resp = client.get(f"/api/cases/{created['id']}/iocs")
    assert resp.status_code == 200
    assert len(resp.json["items"]) == 1
    assert resp.json["items"][0]["indicator_value"] == "203.0.113.99"


def test_api_error_status_codes(client):
    assert client.post("/api/cases", json={}).status_code == 400
    assert client.post("/api/cases", json={"raw_email": "   "}).status_code == 400
    assert client.get("/api/cases/999999").status_code == 404
    assert client.patch("/api/cases/999999", json={"title": "x"}).status_code == 404
    assert client.patch("/api/cases/999999/status", json={"status": "CLOSED"}).status_code == 404
    assert client.get("/api/cases/999999/notes").status_code == 404
    assert client.post("/api/cases/999999/notes", json={"note": "hi"}).status_code == 404
    assert client.get("/api/cases/999999/findings").status_code == 404
    assert client.get("/api/cases/999999/iocs").status_code == 404
    assert client.get("/api/cases/999999/activity").status_code == 404
    assert client.delete("/api/cases/999999").status_code == 404
    assert client.get("/api/cases?page_size=999").status_code == 400
    assert client.get("/api/cases?archived=maybe").status_code == 400
    assert client.get("/api/nonexistent").status_code == 404
