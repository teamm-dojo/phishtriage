"""Unit tests for Module 10 IOCExtractor across Modules 02, 05, 06, 07, 08, and 09."""

from __future__ import annotations

from app.attachments import inspect_email_attachments
from app.auth import analyze_email_auth
from app.detection import RuleEngine, YaraEngine
from app.ioc import IOCExtractor
from app.parser import parse_email
from app.urls import analyze_email_urls

SYNTHETIC_MULTIPART_EML = (
    b"Return-Path: <bounce@mailer-alert.example>\r\n"
    b"Authentication-Results: mx.target.example; spf=fail smtp.mailfrom=bounce@mailer-alert.example; "
    b"dkim=fail header.d=dkim-signer.example; dmarc=fail header.from=brand-login.example\r\n"
    b"Received: from relay.sender-net.example (helo.sender-net.example [198.51.100.12])\r\n"
    b"\tby mx.target.example ([10.0.0.8]) with ESMTPS id hop1-111\r\n"
    b"\tfor <victim@target.example>; Tue, 15 Jan 2024 10:00:00 +0000\r\n"
    b"From: \"Security\" <alert@brand-login.example>\r\n"
    b"Reply-To: harvest@reply-trap.example\r\n"
    b"To: victim@target.example\r\n"
    b"Subject: Urgent Password Reset\r\n"
    b"Date: Tue, 15 Jan 2024 10:00:00 +0000\r\n"
    b"MIME-Version: 1.0\r\n"
    b"Content-Type: multipart/mixed; boundary=\"bnd\"\r\n"
    b"\r\n"
    b"--bnd\r\n"
    b"Content-Type: text/html; charset=\"utf-8\"\r\n"
    b"\r\n"
    b"<html><body><a href=\"https://verify-login.invalid/session?id=42\">https://portal.brand-login.example</a></body></html>\r\n"
    b"--bnd\r\n"
    b"Content-Type: text/plain; name=\"invoice.txt\"\r\n"
    b"Content-Disposition: attachment; filename=\"invoice.txt\"\r\n"
    b"\r\n"
    b"hello\r\n"
    b"--bnd--\r\n"
)


def test_extracts_indicators_from_all_previous_modules():
    parsed = parse_email(SYNTHETIC_MULTIPART_EML)
    auth = analyze_email_auth(parsed, enable_dns=False)
    urls = analyze_email_urls(parsed)
    att = inspect_email_attachments(SYNTHETIC_MULTIPART_EML)
    yara_rep = YaraEngine().scan_email(SYNTHETIC_MULTIPART_EML, parsed_email=parsed)
    rule_rep = RuleEngine().evaluate_email(
        parsed_email=parsed,
        auth_result=auth,
        url_result=urls,
        attachment_result=att,
        yara_report=yara_rep,
    )

    report = IOCExtractor().extract_from_email(
        parsed_email=parsed,
        auth_result=auth,
        url_result=urls,
        attachment_result=att,
        yara_report=yara_rep,
        rule_report=rule_rep,
        case_id=1,
    )
    assert report.risk_score is None
    assert report.threat_class is None
    assert report.unique_indicator_count > 0

    canon_set = {(i.indicator_type, i.canonical_value) for i in report.indicators}
    # Header addresses & domains
    assert ("email", "alert@brand-login.example") in canon_set
    assert ("email", "harvest@reply-trap.example") in canon_set
    assert ("email", "bounce@mailer-alert.example") in canon_set
    # Received hop IPs & relays (documentation + private)
    assert ("ipv4", "198.51.100.12") in canon_set
    assert ("ipv4", "10.0.0.8") in canon_set
    assert ("domain", "relay.sender-net.example") in canon_set
    # Auth domains (dkim signing domain)
    assert ("domain", "dkim-signer.example") in canon_set
    # URLs & URL host
    assert ("url", "https://verify-login.invalid/session?id=42") in canon_set
    assert ("domain", "verify-login.invalid") in canon_set
    # Attachment SHA-256 and MD5 of "hello"
    hello_sha256 = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    assert ("sha256", hello_sha256) in canon_set

    # Auth observations preserve unverified/reported trust status
    auth_obs = [o for o in report.observations if o.source_module == "email_auth"]
    assert auth_obs
    assert all(o.verification_status == "not_verified" for o in auth_obs)

    # All URLs in report are safely defanged for display
    url_inds = [i for i in report.indicators if i.indicator_type == "url"]
    assert url_inds
    assert all(i.display_value.startswith(("hxxp://", "hxxps://")) for i in url_inds)


def test_missing_and_unavailable_analyzer_states_preserved():
    parsed = parse_email(
        b"From: sender@clean.example\r\nTo: r@clean.example\r\nSubject: Hi\r\n\r\nPlain text.\r\n"
    )
    report = IOCExtractor().extract_from_email(
        parsed_email=parsed,
        auth_result=None,
        url_result=None,
        attachment_result=None,
        yara_report={"yara_available": False, "status": "UNAVAILABLE", "matches": []},
        rule_report=None,
    )
    assert any("Authentication analysis unavailable" in w for w in report.warnings)
    assert any("URL analysis unavailable" in w for w in report.warnings)
    assert any("Attachment inspection unavailable" in w for w in report.warnings)
    assert any("YARA engine unavailable" in w for w in report.warnings)


def test_historical_metadata_and_persisted_yara_provenance():
    parsed_dict = {
        "headers": {"sender": {"address": "a@hist.example", "domain": "hist.example"}},
        "attachments": [
            {
                "filename": "old.bin",
                "sha256": "a" * 64,
                "md5": "b" * 32,
            }
        ],
    }
    att_meta = {
        "attachments": [
            {
                "index": 0,
                "filename": "old.bin",
                "sha256": "a" * 64,
                "md5": "b" * 32,
                "inspected_from_bytes": False,
                "risk_level": "HIGH",
            }
        ]
    }
    persisted_yara = [
        {
            "evidence": {
                "attachment_sha256": "a" * 64,
                "rule_id": "SYNTH_RULE",
                "target_id": "att_0",
            }
        }
    ]
    report = IOCExtractor().extract_from_email(
        parsed_email=parsed_dict,
        attachment_result=att_meta,
        persisted_yara_findings=persisted_yara,
        provenance="historical_case_metadata",
    )
    att_obs = [o for o in report.observations if o.source_module == "attachment_inspector"]
    assert att_obs
    assert all(o.provenance == "historical_case_metadata" for o in att_obs)
    assert all(o.trust_level == "historical" for o in att_obs)
    yara_obs = [o for o in report.observations if o.source_module == "yara_engine"]
    assert yara_obs
    assert yara_obs[0].provenance == "historical_persisted_finding"


def test_malformed_evidence_and_no_invented_hashes():
    parsed_dict = {
        "headers": {"sender": "not-a-dict", "reply_to": "bad"},
        "body": {"plain_text": "Reference ID: deadbeefdeadbeefdeadbeefdeadbeef"},
        "attachments": [{"filename": "bad.txt", "sha256": "not-a-hash", "md5": "123"}],
    }
    report = IOCExtractor().extract_from_email(parsed_email=parsed_dict)
    # Arbitrary hex string in plain body MUST NOT be invented as an MD5 hash
    assert report.unique_indicator_count == 0
    assert report.total_observations == 0


def test_yara_skipped_state_warning():
    parsed = parse_email(b"From: a@b.example\r\nTo: c@d.example\r\nSubject: T\r\n\r\nBody\r\n")
    report = IOCExtractor().extract_from_email(
        parsed_email=parsed,
        yara_report={"yara_available": True, "status": "SKIPPED", "matches": []},
    )
    assert any("skipped" in w.lower() for w in report.warnings)
