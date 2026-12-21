"""Security validation tests for Module 03 persistence and case management API."""

from __future__ import annotations

from pathlib import Path

import pytest

from app import create_app
from app.storage import DatabasePathError, validate_db_path

SQLI_PAYLOADS = [
    "' OR '1'='1",
    "'; DROP TABLE cases; --",
    "\" UNION SELECT null, sql FROM sqlite_master --",
    "%' OR 1=1 --",
]

XSS_PAYLOAD = "<script>alert('xss')</script><img src=x onerror=alert(1)>"


@pytest.fixture
def client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "sec_test.db"),
            "PHISHTRIAGE_MAX_PAGE_SIZE": 20,
        }
    )
    return app.test_client()


def test_sql_injection_payloads_in_search_and_metadata(client):
    sample = (
        "From: attacker@evil.example\r\n"
        "To: victim@corp.example\r\n"
        f"Subject: {XSS_PAYLOAD}\r\n"
        "\r\n"
        "Test body.\r\n"
    )
    created = client.post(
        "/api/cases",
        json={"raw_email": sample, "title": "'; DROP TABLE cases; --", "actor": "' OR '1'='1"},
    )
    assert created.status_code == 201
    case_id = created.json["id"]

    # Table remains intact and payloads are stored strictly as literal strings
    assert created.json["title"] == "'; DROP TABLE cases; --"

    for payload in SQLI_PAYLOADS:
        resp = client.get("/api/cases", query_string={"q": payload})
        assert resp.status_code == 200
        # Ensure no raw SQL / stack trace leakage
        text = resp.get_data(as_text=True).lower()
        assert "traceback" not in text
        assert "sqlite" not in text
        assert "select " not in text

    # Stored XSS note is returned as JSON data (not rendered HTML)
    note_resp = client.post(
        f"/api/cases/{case_id}/notes",
        json={"note": XSS_PAYLOAD, "author": XSS_PAYLOAD},
    )
    assert note_resp.status_code == 201
    assert note_resp.json["note"] == XSS_PAYLOAD
    assert note_resp.mimetype == "application/json"

    # Workbench template does not inline-inject raw case notes or DB HTML
    wb = client.get("/workbench")
    assert wb.status_code == 200
    assert XSS_PAYLOAD not in wb.get_data(as_text=True)


def test_invalid_json_and_oversized_inputs(client):
    # Malformed JSON
    bad_json = client.post(
        "/api/cases",
        data="{invalid json",
        content_type="application/json",
    )
    assert bad_json.status_code == 400

    # Non-object JSON
    list_json = client.post("/api/cases", json=["not", "an", "object"])
    assert list_json.status_code == 400

    # Oversized title
    raw = "From: a@example.com\r\nSubject: Hi\r\n\r\nBody\r\n"
    long_title = client.post("/api/cases", json={"raw_email": raw, "title": "A" * 500})
    assert long_title.status_code == 400

    # Oversized note
    case_id = client.post("/api/cases", json={"raw_email": raw}).json["id"]
    long_note = client.post(f"/api/cases/{case_id}/notes", json={"note": "N" * 5000})
    assert long_note.status_code == 400

    # Oversized search query
    long_search = client.get("/api/cases", query_string={"q": "S" * 300})
    assert long_search.status_code == 400

    # Empty note
    empty_note = client.post(f"/api/cases/{case_id}/notes", json={"note": "   "})
    assert empty_note.status_code == 400


def test_invalid_case_identifiers_and_sorting_fields(client):
    for bad_id in ("abc", "-1", "0", "1;DROP", "1.5"):
        resp = client.get(f"/api/cases/{bad_id}")
        assert resp.status_code == 400
        assert "error" in resp.json

    assert client.get("/api/cases?sort_by=parsed_email_json").status_code == 400
    assert client.get("/api/cases?sort_by=created_at;DROP").status_code == 400
    assert client.get("/api/cases?sort_dir=ASC;DROP").status_code == 400


def test_database_path_protection(tmp_path: Path):
    project_root = tmp_path / "project"
    (project_root / "app" / "static").mkdir(parents=True)
    (project_root / "app" / "templates").mkdir(parents=True)

    # Valid relative path inside project root
    valid = validate_db_path("instance/phishtriage.db", project_root=project_root)
    assert valid.endswith("instance/phishtriage.db")

    # :memory: allowed
    assert validate_db_path(":memory:", project_root=project_root) == ":memory:"

    # Path traversal outside project root blocked
    with pytest.raises(DatabasePathError):
        validate_db_path("../escape.db", project_root=project_root)

    # Static and template directories blocked
    with pytest.raises(DatabasePathError):
        validate_db_path("app/static/phishtriage.db", project_root=project_root)
    with pytest.raises(DatabasePathError):
        validate_db_path("app/templates/phishtriage.db", project_root=project_root)

    # Null byte, empty, and non-SQLite extension blocked
    with pytest.raises(DatabasePathError):
        validate_db_path("instance/bad\x00.db", project_root=project_root)
    with pytest.raises(DatabasePathError):
        validate_db_path("", project_root=project_root)
    with pytest.raises(DatabasePathError):
        validate_db_path("instance/not_a_db.txt", project_root=project_root)


def test_database_file_not_exposed_via_static_routes(client):
    for path in (
        "/static/phishtriage.db",
        "/static/../instance/phishtriage.db",
        "/static/%2e%2e/instance/phishtriage.db",
        "/instance/phishtriage.db",
    ):
        resp = client.get(path)
        assert resp.status_code in (400, 404)


def test_oversized_upload_returns_413_json(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "limit.db"),
            "MAX_CONTENT_LENGTH": 1024,
        }
    )
    resp = app.test_client().post(
        "/api/cases",
        data={"raw_email": "X" * 2048},
    )
    assert resp.status_code == 413
    assert "error" in resp.json
