"""API tests for Module 13 Dashboard and Report Export endpoints."""

from __future__ import annotations

from pathlib import Path

from app import create_app

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def _client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "reporting_api.db"),
        }
    )
    return app.test_client()


def test_dashboard_page_and_home_isolation(tmp_path: Path):
    client = _client(tmp_path)

    home = client.get("/")
    assert home.status_code == 200
    assert b"dashboard.js" not in home.data
    assert b"workbench-body" not in home.data

    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert b"workbench-body" in dash.data
    assert b"dashboard.js" in dash.data
    assert b"Case Queue" in dash.data
    assert b"History" in dash.data
    assert b"Samples" in dash.data
    assert b"All 10 Domains" in dash.data


def test_overview_and_multi_format_report_endpoints(tmp_path: Path):
    client = _client(tmp_path)

    phish_raw = (SAMPLES_DIR / "phishing" / "phish_spf_dkim_dmarc_fail.eml").read_text(encoding="utf-8")
    created = client.post("/api/cases", json={"raw_email": phish_raw, "priority": "HIGH"})
    assert created.status_code == 201
    case_id = created.json["id"]

    overview = client.get("/api/dashboard/overview")
    assert overview.status_code == 200
    assert overview.json["total_cases"] == 1
    assert overview.json["active_cases"] == 1
    assert len(overview.json["domains"]) == 10
    assert overview.json["supported_formats"] == ["json", "markdown", "html"]

    rep_json = client.get(f"/api/cases/{case_id}/report")
    assert rep_json.status_code == 200
    assert len(rep_json.json["domains"]) == 10
    assert rep_json.headers.get("X-Content-Type-Options") == "nosniff"

    rep_md = client.get(f"/api/cases/{case_id}/report/markdown?download=1")
    assert rep_md.status_code == 200
    assert "text/markdown" in rep_md.content_type
    assert f'filename="phishtriage-case-{case_id}-report.md"' in rep_md.headers.get("Content-Disposition", "")
    assert b"## 9. SOC Escalation & Containment (M12)" in rep_md.data

    rep_html = client.get(f"/api/cases/{case_id}/report?format=html")
    assert rep_html.status_code == 200
    assert "text/html" in rep_html.content_type
    assert b"Printable Case Report" in rep_html.data


def test_report_endpoint_validation_and_missing_case(tmp_path: Path):
    client = _client(tmp_path)

    bad_id = client.get("/api/cases/abc/report")
    assert bad_id.status_code == 400

    bad_fmt = client.get("/api/cases/1/report?format=pdf")
    assert bad_fmt.status_code == 400

    bad_dl = client.get("/api/cases/1/report?download=maybe")
    assert bad_dl.status_code == 400

    missing = client.get("/api/cases/9999/report")
    assert missing.status_code == 404
