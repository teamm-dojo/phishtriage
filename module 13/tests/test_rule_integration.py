"""Integration tests covering upstream analyzers, YARA states, SQLite, and ingestion (Module 09)."""

from __future__ import annotations

from pathlib import Path

from app import create_app
from app.attachments import AttachmentInspector
from app.auth import analyze_email_auth
from app.detection import RuleEngine, YaraEngine, normalize_evidence
from app.parser import parse_email
from app.storage import CaseRepository, get_app_db
from app.urls import analyze_email_urls

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def _make_app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "test_rules.db"),
        }
    )


def test_yara_non_match_statuses_never_become_no_match():
    engine = RuleEngine()
    parsed = parse_email((SAMPLES_DIR / "attachments" / "att_harmless_text.eml").read_bytes())
    att_res = AttachmentInspector().inspect_raw_email(
        (SAMPLES_DIR / "attachments" / "att_harmless_text.eml").read_bytes()
    )
    auth_res = analyze_email_auth(parsed, enable_dns=False)
    url_res = analyze_email_urls(parsed)

    for status in ("TIMEOUT", "SKIPPED", "ERROR", "UNAVAILABLE"):
        fake_yara = {
            "yara_available": status != "UNAVAILABLE",
            "backend": "yara-python" if status != "UNAVAILABLE" else "unavailable",
            "yara_version": "4.5.4" if status != "UNAVAILABLE" else None,
            "status": status,
            "targets_skipped": 1 if status == "SKIPPED" else 0,
            "targets_timed_out": 1 if status == "TIMEOUT" else 0,
            "targets_errored": 1 if status == "ERROR" else 0,
            "matches": [],
            "targets": [
                {
                    "status": status,
                    "backend": "yara-python" if status != "UNAVAILABLE" else "unavailable",
                    "target_type": "attachment",
                    "target_id": "attachment:1",
                    "attachment_filename": parsed.attachments[0].filename,
                    "attachment_sha256": parsed.attachments[0].sha256,
                }
            ],
        }
        ev = normalize_evidence(
            parsed_email=parsed,
            auth_result=auth_res,
            url_result=url_res,
            attachment_result=att_res,
            yara_report=fake_yara,
        )
        yara_002 = next(r for r in engine.get_rule_inventory().rules if r.id == "YARA_002")
        entry, findings = engine.evaluate_rule(yara_002, ev)
        if status == "UNAVAILABLE":
            assert entry.state == "SKIPPED"
        else:
            assert entry.state == "INDETERMINATE"
        assert findings == []


def test_persisted_yara_findings_keep_distinct_provenance():
    engine = RuleEngine()
    raw = (SAMPLES_DIR / "attachments" / "att_macro_docm_lure.eml").read_bytes()
    parsed = parse_email(raw)
    att_meta = AttachmentInspector().inspect_parsed_metadata(parsed)
    skipped_yara = {
        "yara_available": True,
        "backend": "yara-python",
        "yara_version": "4.5.4",
        "status": "SKIPPED",
        "targets_skipped": 1,
        "targets_timed_out": 0,
        "targets_errored": 0,
        "matches": [],
        "targets": [
            {
                "status": "SKIPPED",
                "backend": "yara-python",
                "target_type": "attachment",
                "target_id": "attachment:1",
                "attachment_filename": parsed.attachments[0].filename,
                "attachment_sha256": parsed.attachments[0].sha256,
            }
        ],
    }
    persisted_yara = [
        {
            "source_module": "yara_engine",
            "severity": "HIGH",
            "evidence": {
                "rule_id": "PT_ATT_Document_Macro_Indicators",
                "rule_namespace": "attachment",
                "rule_version": "1.0.0",
                "rule_tags": ["macro"],
                "target_type": "attachment",
                "target_id": "attachment:1",
                "attachment_filename": parsed.attachments[0].filename,
                "attachment_sha256": parsed.attachments[0].sha256,
                "backend": "yara-python",
                "status": "MATCHED",
            },
        }
    ]
    report = engine.evaluate_email(
        parsed_email=parsed,
        auth_result=analyze_email_auth(parsed, enable_dns=False),
        url_result=analyze_email_urls(parsed),
        attachment_result=att_meta,
        yara_report=skipped_yara,
        persisted_yara_findings=persisted_yara,
    )
    assert report.provenance == "mixed_with_persisted_findings"
    assert any("original provenance" in w for w in report.warnings)
    matched_ids = {f.rule_id for f in report.findings}
    assert "YARA_002" in matched_ids
    assert "COMP_003" in matched_ids


def test_real_email_phishing_and_attachment_evaluation():
    engine = RuleEngine()
    yara_engine = YaraEngine()

    phish_raw = (SAMPLES_DIR / "phishing" / "phish_spf_dkim_dmarc_fail.eml").read_bytes()
    rep = engine.evaluate_email(phish_raw, yara_engine=yara_engine)
    matched = {f.rule_id for f in rep.findings}
    assert {"HDR_001", "AUTH_001", "AUTH_002", "AUTH_003", "COMP_001", "YARA_001"} <= matched

    macro_raw = (SAMPLES_DIR / "attachments" / "att_macro_docm_lure.eml").read_bytes()
    m_rep = engine.evaluate_email(macro_raw, yara_engine=yara_engine)
    m_matched = {f.rule_id for f in m_rep.findings}
    assert {"ATT_004", "YARA_002", "COMP_003"} <= m_matched


def test_sqlite_persistence_and_idempotent_duplicate_prevention(tmp_path):
    app = _make_app(tmp_path)
    raw = (SAMPLES_DIR / "phishing" / "phish_url_shortener_redirect.eml").read_bytes()
    with app.app_context():
        repo = CaseRepository(get_app_db())
        parsed = parse_email(raw)
        yara_engine = app.extensions["phishtriage_yara_engine"]
        rule_engine = app.extensions["phishtriage_rule_engine"]

        record = repo.create_case(
            parsed,
            raw_email=raw,
            yara_engine=yara_engine,
            rule_engine=rule_engine,
        )
        # Module 11 fields populated deterministically on case creation
        assert isinstance(record.risk_score, (int, float))
        assert record.risk_score >= 70
        assert record.threat_class == "credential_phish"

        first_rule_findings = [f for f in repo.get_findings(record.id) if f.source_module == "rule_engine"]
        assert len(first_rule_findings) >= 4

        # Re-evaluating and persisting again must NOT create duplicates
        rep = rule_engine.evaluate_email(raw, yara_engine=yara_engine)
        inserted, skipped = repo.save_rule_findings(record.id, rep.to_finding_signals())
        assert inserted == []
        assert skipped == len(first_rule_findings)

        after_findings = [f for f in repo.get_findings(record.id) if f.source_module == "rule_engine"]
        assert len(after_findings) == len(first_rule_findings)


def test_ingestion_reuses_single_yara_scan_when_saving_case(tmp_path, monkeypatch):
    app = _make_app(tmp_path)
    raw = (SAMPLES_DIR / "phishing" / "phish_url_punycode_lure.eml").read_bytes()
    yara_engine = app.extensions["phishtriage_yara_engine"]
    orig_scan = yara_engine.scan_email
    calls = {"count": 0}

    def counted_scan(*args, **kwargs):
        calls["count"] += 1
        return orig_scan(*args, **kwargs)

    monkeypatch.setattr(yara_engine, "scan_email", counted_scan)

    client = app.test_client()
    resp = client.post(
        "/api/ingestion/raw",
        json={"raw_email": raw.decode("utf-8"), "save_as_case": True},
    )
    assert resp.status_code == 200
    assert calls["count"] == 1
    item = resp.json["items"][0]
    assert item["persisted"] is True
    assert item["rule_evaluation"] is not None
    assert item["rule_evaluation"]["rules_matched"] >= 3
