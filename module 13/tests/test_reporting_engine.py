"""Unit tests for Module 13 ReportBuilder and JSON/Markdown/HTML renderers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app import create_app
from app.parser import parse_email
from app.reporting import (
    REPORT_DOMAIN_KEYS,
    ReportNotFoundError,
    ReportValidationError,
    build_case_report,
    render_html_report,
    render_json_report,
    render_markdown_report,
)
from app.storage import CaseRepository, get_app_db

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def test_build_case_report_contains_all_10_domains_and_defangs_urls(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "reporting_unit.db"),
        }
    )
    raw = (SAMPLES_DIR / "phishing" / "phish_spf_dkim_dmarc_fail.eml").read_text(encoding="utf-8")
    parsed = parse_email(raw)

    with app.app_context():
        db = get_app_db()
        repo = CaseRepository(db)
        record = repo.create_case(
            parsed,
            raw_sha256=parsed.raw_sha256,
            title="Phish Report Unit Case",
            raw_email=raw,
            yara_engine=app.extensions.get("phishtriage_yara_engine"),
            rule_engine=app.extensions.get("phishtriage_rule_engine"),
        )
        repo.add_note(
            record.id,
            "Observed redirect to https://evil-login.example/auth/reset?id=99",
            author="soc-tier2",
        )

        report = build_case_report(
            record.id,
            db,
            yara_engine=app.extensions.get("phishtriage_yara_engine"),
            rule_engine=app.extensions.get("phishtriage_rule_engine"),
        )

        assert len(REPORT_DOMAIN_KEYS) == 10
        assert report.domains_included == list(REPORT_DOMAIN_KEYS)
        assert set(report.domains.keys()) == set(REPORT_DOMAIN_KEYS)

        # Verify YARA degrades gracefully if unavailable and rest of domains succeed
        assert report.domains["parser"]["status"] == "OK"
        assert report.domains["auth"]["status"] == "OK"
        assert report.domains["urls"]["status"] == "OK"
        assert report.domains["attachments"]["status"] == "OK"
        assert report.domains["yara"]["status"] in {"UNAVAILABLE", "NO_MATCH", "MATCHED"}
        assert report.domains["rules"]["status"] == "OK"
        assert report.domains["iocs"]["status"] == "OK"
        assert report.domains["scoring"]["risk_score"] is not None
        assert report.domains["escalation"]["soc_tier"] is not None
        assert report.domains["workflow"]["notes_count"] == 1

        json_text = render_json_report(report)
        md_text = render_markdown_report(report)
        html_text = render_html_report(report)

        parsed_json = json.loads(json_text)
        assert len(parsed_json["domains"]) == 10

        for rendered in (json_text, md_text, html_text):
            assert "http://" not in rendered.lower()
            assert "https://" not in rendered.lower()
            assert "hxxps://" in rendered or "hxxp://" in rendered

        assert "## 1. Email Parser & Headers (M02)" in md_text
        assert "## 10. Notes & Investigation Workflow (M03)" in md_text
        assert "10. Notes &amp; Investigation Workflow (M03)" in html_text
        assert "@media print" in html_text


def test_build_case_report_validation_and_not_found(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "reporting_errors.db"),
        }
    )
    with app.app_context():
        db = get_app_db()
        with pytest.raises(ReportValidationError):
            build_case_report(0, db)
        with pytest.raises(ReportNotFoundError):
            build_case_report(99999, db)
