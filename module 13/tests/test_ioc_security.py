"""Security verification tests for Module 10 (IOC Engine)."""

from __future__ import annotations

import os
import socket
from pathlib import Path

import pytest

from app import create_app
from app.ioc import (
    FeedSecurityError,
    IOCService,
    sanitize_csv_cell,
)
from app.ioc.validator import validate_feed_path
from app.storage import apply_migrations, connect_sqlite, validate_db_path


def test_sql_injection_attempts_in_search_and_sort(tmp_path: Path):
    app = create_app({"TESTING": True, "PHISHTRIAGE_DB_PATH": str(tmp_path / "sec.db")})
    client = app.test_client()
    client.post(
        "/api/cases",
        json={"raw_email": "From: a@safe.example\r\nTo: b@target.example\r\nSubject: Hi\r\n\r\nBody\r\n"},
    )
    sqli_q = "' OR 1=1; DROP TABLE ioc_registry; --"
    resp = client.get("/api/iocs", query_string={"q": sqli_q})
    assert resp.status_code == 200
    assert resp.json["total"] == 0

    # Table still exists & intact
    assert client.get("/api/iocs").json["total"] >= 1
    assert client.get("/api/iocs", query_string={"sort_by": "canonical_value; DROP TABLE cases"}).status_code == 400


def test_path_traversal_symlink_and_remote_url_blocked(tmp_path: Path):
    feeds_dir = tmp_path / "feeds"
    feeds_dir.mkdir()
    outside = tmp_path / "secret.json"
    outside.write_text('{"name":"x","version":"1","indicators":[]}', encoding="utf-8")

    with pytest.raises(FeedSecurityError):
        validate_feed_path("../secret.json", allowed_dir=feeds_dir, max_bytes=10000)

    with pytest.raises(FeedSecurityError):
        validate_feed_path("https://attacker.example/feed.json", allowed_dir=feeds_dir, max_bytes=10000)

    with pytest.raises(FeedSecurityError):
        validate_feed_path("file:///etc/passwd", allowed_dir=feeds_dir, max_bytes=10000)

    symlink_path = feeds_dir / "escape.json"
    os.symlink(outside, symlink_path)
    with pytest.raises(FeedSecurityError):
        validate_feed_path(symlink_path, allowed_dir=feeds_dir, max_bytes=10000)


def test_csv_formula_injection_neutralized():
    assert sanitize_csv_cell("=cmd|' /C calc'!A0").startswith("'")
    assert sanitize_csv_cell("+SUM(A1:A2)").startswith("'")
    assert sanitize_csv_cell("-2+3").startswith("'")
    assert sanitize_csv_cell("@SUM(1,2)").startswith("'")
    assert sanitize_csv_cell("safe.example") == "safe.example"


def test_no_outbound_network_activity_during_ioc_workflow(tmp_path: Path, monkeypatch):
    def block_network(*args, **kwargs):
        raise AssertionError("Unexpected outbound network call detected!")

    monkeypatch.setattr(socket, "create_connection", block_network)
    monkeypatch.setattr(socket, "getaddrinfo", block_network)

    app = create_app({"TESTING": True, "PHISHTRIAGE_DB_PATH": str(tmp_path / "offline.db")})
    client = app.test_client()
    assert client.post("/api/iocs/feeds/import", json={"bundled_feed": "synthetic_threat_feed.json"}).status_code == 200
    resp = client.post(
        "/api/cases",
        json={
            "raw_email": (
                "From: x@verify-login.invalid\r\nTo: y@target.example\r\nSubject: Net test\r\n\r\n"
                "https://verify-login.invalid/session?token=TOPSECRET\r\n"
            )
        },
    )
    assert resp.status_code == 201
    iocs = client.get(f"/api/cases/{resp.json['id']}/iocs").json["extracted_iocs"]
    url_iocs = [i for i in iocs if i["indicator_type"] == "url"]
    assert url_iocs
    assert "TOPSECRET" not in url_iocs[0]["display_value"]
    assert url_iocs[0]["display_value"].startswith("hxxps://")


def test_frontend_js_uses_safe_dom_only():
    js_path = Path(__file__).resolve().parents[1] / "app" / "static" / "js" / "ioc.js"
    source = js_path.read_text(encoding="utf-8")
    assert "innerHTML" not in source
    assert "outerHTML" not in source
    assert "document.write" not in source
    assert "eval(" not in source
    assert "insertAdjacentHTML" not in source
