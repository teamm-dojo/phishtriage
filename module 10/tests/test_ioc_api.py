"""REST API tests for Module 10 endpoints and workbench route."""

from __future__ import annotations

import io
from pathlib import Path

from app import create_app


def _make_client(tmp_path: Path):
    app = create_app({"TESTING": True, "PHISHTRIAGE_DB_PATH": str(tmp_path / "api.db")})
    return app, app.test_client()


def test_ioc_api_full_workflow(tmp_path: Path):
    _app, client = _make_client(tmp_path)

    # Workbench page renders cleanly
    page = client.get("/iocs")
    assert page.status_code == 200
    assert b"IOC Intelligence" in page.data

    # Import bundled synthetic feed
    feed_resp = client.post(
        "/api/iocs/feeds/import",
        json={"bundled_feed": "synthetic_threat_feed.json"},
    )
    assert feed_resp.status_code == 200
    assert feed_resp.json["status"] == "COMPLETED"
    assert feed_resp.json["inserted_indicators"] == 11

    feeds_list = client.get("/api/iocs/feeds")
    assert feeds_list.status_code == 200
    assert len(feeds_list.json["feeds"]) == 1
    assert len(feeds_list.json["imports"]) == 1

    # Create two cases sharing verify-login.invalid (which is in the feed!)
    eml1 = (
        "From: help@spoof1.example\r\nTo: u1@target.example\r\nSubject: Verify 1\r\n\r\n"
        "https://verify-login.invalid/session\r\n"
    )
    eml2 = (
        "From: help@spoof2.example\r\nTo: u2@target.example\r\nSubject: Verify 2\r\n\r\n"
        "https://verify-login.invalid/session\r\n"
    )
    c1 = client.post("/api/cases", json={"raw_email": eml1}).json
    c2 = client.post("/api/cases", json={"raw_email": eml2}).json

    # Inventory, search, filtering, pagination, sorting
    inv = client.get("/api/iocs?type=domain&feed_matched=true&min_cases=2&sort_by=distinct_case_count&sort_dir=desc")
    assert inv.status_code == 200
    assert inv.json["total"] >= 1
    top = inv.json["items"][0]
    assert top["canonical_value"] == "verify-login.invalid"
    assert top["distinct_case_count"] == 2
    assert top["feed_match_status"] == "matched"
    assert top["risk_score"] is None
    assert top["threat_class"] is None

    # Detail & related cases
    ioc_id = top["ioc_id"]
    detail = client.get(f"/api/iocs/{ioc_id}")
    assert detail.status_code == 200
    assert len(detail.json["cases"]) == 2
    assert len(detail.json["occurrences"]) >= 2

    ioc_cases = client.get(f"/api/iocs/{ioc_id}/cases")
    assert ioc_cases.status_code == 200
    assert ioc_cases.json["distinct_case_count"] == 2

    # Case IOC summary (backward compatible!) & correlations
    case_iocs = client.get(f"/api/cases/{c1['id']}/iocs")
    assert case_iocs.status_code == 200
    assert case_iocs.json["items"] == []  # Module 03 contract preserved
    assert case_iocs.json["total_extracted"] >= 2

    corr = client.get(f"/api/cases/{c1['id']}/correlations")
    assert corr.status_code == 200
    assert corr.json["related_case_count"] == 1
    assert corr.json["related_cases"][0]["case_id"] == c2["id"]

    # Stats
    stats = client.get("/api/iocs/stats")
    assert stats.status_code == 200
    assert stats.json["shared_across_cases"] >= 1
    assert stats.json["feed_listed_count"] >= 1

    # Export CSV
    export = client.get("/api/iocs/export?type=domain")
    assert export.status_code == 200
    assert export.mimetype == "text/csv"
    assert "verify-login[.]invalid" in export.get_data(as_text=True)

    # Index existing cases endpoint
    idx_resp = client.post("/api/iocs/index-cases")
    assert idx_resp.status_code == 200
    assert idx_resp.json["cases_indexed"] == 2


def test_ioc_api_upload_feed_and_extract_eml(tmp_path: Path):
    _app, client = _make_client(tmp_path)
    csv_data = b"type,value,classification,confidence\ndomain,upload-test.example,phishing,77\n"
    resp = client.post(
        "/api/iocs/feeds/import",
        data={
            "file": (io.BytesIO(csv_data), "uploaded.csv"),
            "name": "Uploaded CSV",
            "version": "1.0",
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    assert resp.json["inserted_indicators"] == 1

    eml_bytes = b"From: a@upload-test.example\r\nTo: b@target.example\r\nSubject: S\r\n\r\nHi\r\n"
    ext = client.post(
        "/api/iocs/extract",
        data={"file": (io.BytesIO(eml_bytes), "msg.eml"), "save_as_case": "true"},
        content_type="multipart/form-data",
    )
    assert ext.status_code == 200
    assert ext.json["persisted"] is True


def test_ioc_api_error_handling_and_validation(tmp_path: Path):
    _app, client = _make_client(tmp_path)
    assert client.get("/api/iocs/IOC-DOES-NOT-EXIST").status_code == 404
    assert client.get("/api/iocs/IOC-DOES-NOT-EXIST/cases").status_code == 404
    assert client.get("/api/cases/999999/correlations").status_code == 404
    assert client.get("/api/iocs?sort_by=DROP_TABLE").status_code == 400
    assert client.get("/api/iocs?sort_dir=sideways").status_code == 400
    assert client.get("/api/iocs?page_size=999").status_code == 400
    assert client.get("/api/iocs?type=invalid_type").status_code == 400
    assert client.post("/api/iocs/feeds/import", json={"url": "https://evil.example/feed.json"}).status_code == 400
    assert client.post("/api/iocs/feeds/import", json={"file_path": "/etc/passwd"}).status_code == 400
    assert client.post("/api/iocs/feeds/import", json={"bundled_feed": "../secret.json"}).status_code == 400
    assert client.post("/api/iocs/extract", json={"case_id": 999999}).status_code == 404
    assert client.post("/api/iocs/extract", json={"case_id": "abc"}).status_code == 400
    assert client.post("/api/iocs/feeds/import", json={}).status_code == 400
    assert client.post("/api/iocs/feeds/import", json={"bundled_feed": "missing.json"}).status_code == 404
    assert client.post("/api/iocs/feeds/import", data={"file": (io.BytesIO(b"x"), "bad.txt")}, content_type="multipart/form-data").status_code == 400
    assert client.post("/api/iocs/extract", json={}).status_code == 400
    assert client.post("/api/iocs/extract", json={"sample_id": "no-such-sample"}).status_code == 404
    assert client.post("/api/iocs/extract", json={"raw_email": "   "}).status_code == 400
    assert client.get("/api/iocs?page=0").status_code == 400
    assert client.get("/api/iocs?feed_matched=maybe").status_code == 400


def test_ioc_api_inline_feeds_and_sample_extraction(tmp_path: Path):
    _app, client = _make_client(tmp_path)

    # Inline JSON feed import
    r_json = client.post(
        "/api/iocs/feeds/import",
        json={
            "name": "Inline JSON Feed",
            "version": "1.0",
            "indicators": [
                {"type": "domain", "value": "inline-json.example", "classification": "phishing", "confidence": 81}
            ],
        },
    )
    assert r_json.status_code == 200
    assert r_json.json["inserted_indicators"] == 1

    # Inline CSV feed import
    r_csv = client.post(
        "/api/iocs/feeds/import",
        json={
            "name": "Inline CSV Feed",
            "version": "1.0",
            "csv_content": "type,value,classification,confidence\ndomain,inline-csv.example,suspicious,65\n",
        },
    )
    assert r_csv.status_code == 200
    assert r_csv.json["inserted_indicators"] == 1

    # Strict rollback returns 400 with ROLLED_BACK status
    r_bad = client.post(
        "/api/iocs/feeds/import",
        json={
            "name": "Bad Inline",
            "version": "1.0",
            "import_mode": "strict",
            "indicators": [{"type": "ipv4", "value": "999.999.999.999"}],
        },
    )
    assert r_bad.status_code == 400
    assert r_bad.json["status"] == "ROLLED_BACK"

    # Extract from raw_email with save_as_case=True
    r_raw = client.post(
        "/api/iocs/extract",
        json={
            "raw_email": "From: a@inline-json.example\r\nTo: b@target.example\r\nSubject: Hit\r\n\r\nHi\r\n",
            "save_as_case": True,
        },
    )
    assert r_raw.status_code == 200
    assert r_raw.json["persisted"] is True
    assert r_raw.json["case_id"] is not None

    # Extract from existing bundled sample without persisting
    r_sample = client.post(
        "/api/iocs/extract",
        json={"sample_id": "benign-plain-business", "save_as_case": False},
    )
    assert r_sample.status_code == 200
    assert r_sample.json["persisted"] is False

    # Re-index single existing case via extract endpoint
    r_re = client.post("/api/iocs/extract", json={"case_id": r_raw.json["case_id"]})
    assert r_re.status_code == 200
    assert r_re.json["persistence_summary"]["skipped_occurrences"] > 0

    # Filter feed_matched=false
    r_miss = client.get("/api/iocs?feed_matched=false")
    assert r_miss.status_code == 200
