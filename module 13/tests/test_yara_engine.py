"""Unit tests for the native YARA scanning engine (Module 08)."""

from __future__ import annotations

import json
import time

import pytest
import yara

from app.detection import (
    BACKEND_NATIVE_YARA,
    BACKEND_UNAVAILABLE,
    YaraCompileError,
    YaraConfig,
    YaraEngine,
    YaraValidationError,
    compile_rule_sources,
    get_yara_version,
    is_yara_available,
)
from app.detection import yara_engine as engine_module
from app.detection import yara_loader as loader_module


def test_native_yara_dependency_is_available():
    assert is_yara_available() is True
    version = get_yara_version()
    assert version is not None and version.startswith("4.")
    engine = YaraEngine()
    assert engine.is_available() is True
    inv = engine.get_rule_inventory()
    assert inv.backend == BACKEND_NATIVE_YARA
    assert inv.rule_count >= 20


def test_valid_and_invalid_rule_compilation_with_line_error():
    bundle = compile_rule_sources(
        {"test.yar": 'rule OK_Rule { strings: $a = "HELLO" condition: $a }'},
        default_namespace="raw_email",
    )
    assert bundle.inventory.rule_count == 1

    bad_source = (
        "rule Bad_Rule {\n"
        "  strings:\n"
        '    $a = "hello"\n'
        "  condition:\n"
        "    undefined_var\n"
        "}\n"
    )
    with pytest.raises(YaraCompileError) as exc_info:
        compile_rule_sources({"broken.yar": bad_source})
    err = exc_info.value
    assert err.filename == "broken.yar"
    assert err.line_number == 5
    assert "broken.yar" in str(err)


def test_duplicate_rule_identifiers_rejected():
    src = """
    rule Dup_Rule {
        meta:
            scan_target = "body_text"
            severity = "LOW"
        strings:
            $a = "one"
        condition:
            $a
    }
    rule Dup_Rule {
        meta:
            scan_target = "body_text"
            severity = "LOW"
        strings:
            $a = "two"
        condition:
            $a
    }
    """
    with pytest.raises(YaraCompileError) as exc_info:
        compile_rule_sources({"dup.yar": src})
    assert "Duplicate rule identifier 'Dup_Rule'" in str(exc_info.value)


def test_scan_headers_body_html_and_attachment():
    engine = YaraEngine()

    hdr_res = engine.scan_headers(
        "From: IT <a@northwind.example>\r\n"
        "Reply-To: verify@external-helpdesk.invalid\r\n"
        "X-Custom: PHISHTRIAGE_TEST_HEADER_SPOOF\r\n"
    )
    assert hdr_res.status == "MATCHED"
    hdr_rules = {m.rule_id for m in hdr_res.matches}
    assert "PT_HDR_ReplyTo_Suspicious_Pattern" in hdr_rules
    assert "PT_HDR_Synthetic_Spoof_Marker" in hdr_rules

    txt_res = engine.scan_body(
        "Urgent: your password expires in 2 hours. Verify immediately. PHISHTRIAGE_SYNTHETIC_PHISH_BODY",
        body_type="body_text",
    )
    assert txt_res.status == "MATCHED"
    assert len(txt_res.matches) >= 2
    txt_rules = {m.rule_id for m in txt_res.matches}
    assert "PT_BODY_Credential_Harvest_Request" in txt_rules
    assert "PT_BODY_Synthetic_Phish_Marker" in txt_rules

    html_res = engine.scan_body(
        '<html><body><form action="https://x.invalid"><input type="password"></form>'
        "<script>eval(atob('YWJj'))</script></body></html>",
        body_type="body_html",
    )
    assert html_res.status == "MATCHED"
    html_rules = {m.rule_id for m in html_res.matches}
    assert "PT_HTML_Password_Form_Suspicious" in html_rules
    assert "PT_HTML_Obfuscated_Script_Indicators" in html_rules

    att_res = engine.scan_attachment(
        b"MZ\x90\x00" + b"A" * 64 + b"PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST",
        filename="sample.bin",
        sha256="a" * 64,
        index=1,
    )
    assert att_res.status == "MATCHED"
    att_rules = {m.rule_id for m in att_res.matches}
    assert "PT_ATT_PE_Executable_Signature" in att_rules
    assert "PT_ATT_Synthetic_Test_Marker" in att_rules
    assert att_res.matches[0].attachment_filename == "sample.bin"
    assert att_res.matches[0].attachment_sha256 == "a" * 64


def test_no_match_empty_oversized_and_unavailable_attachment_bytes():
    cfg = YaraConfig(max_input_bytes=128)
    engine = YaraEngine(config=cfg)

    clean = engine.scan_body("Just a normal lunch invite for Thursday.", body_type="body_text")
    assert clean.status == "NO_MATCH"
    assert clean.matches == []

    empty = engine.scan_attachment(b"", filename="empty.txt")
    assert empty.status == "SKIPPED"
    assert "Empty" in empty.warnings[0]

    missing = engine.scan_attachment(None, filename="missing.bin")
    assert missing.status == "SKIPPED"
    assert "unavailable" in missing.warnings[0].lower()

    oversized = engine.scan_attachment(b"X" * 200, filename="big.bin")
    assert oversized.status == "SKIPPED"
    assert "exceeds maximum" in oversized.warnings[0]

    # Case metadata-only report marks attachment SKIPPED, never NO_MATCH
    parsed_dict = {
        "headers": {"subject": "Normal", "unfolded_headers": {"Subject": ["Normal"]}},
        "body": {"plain_text": "Regular note.", "html": None},
        "attachments": [{"filename": "doc.pdf", "size": 100, "sha256": "b" * 64}],
    }
    report = engine.scan_email(parsed_email=parsed_dict)
    att_targets = [t for t in report.targets if t.target_type == "attachment"]
    assert len(att_targets) == 1
    assert att_targets[0].status == "SKIPPED"
    assert report.targets_skipped >= 1


def test_native_timeout_and_overall_budget_enforcement():
    engine = YaraEngine(config=YaraConfig(scan_timeout_seconds=1, total_budget_seconds=10.0))
    slow_rule = yara.compile(source="rule slow_re { strings: $a = /a+a+a+a+a+a+a+a+a+a+a+b/ condition: $a }")

    t0 = time.monotonic()
    res = engine.scan_bytes(
        b"a" * 50000 + b"c",
        target_type="raw_email",
        target_id="timeout_test",
        timeout=1,
        rules_override=slow_rule,
    )
    elapsed = time.monotonic() - t0
    assert res.status == "TIMEOUT"
    assert elapsed < 4.5
    assert any("timeout" in w.lower() for w in res.warnings)

    # Already-exhausted overall deadline returns TIMEOUT without running match
    expired = engine.scan_bytes(
        b"hello world",
        target_type="body_text",
        deadline=time.monotonic() - 1.0,
    )
    assert expired.status == "TIMEOUT"
    assert any("budget" in w.lower() for w in expired.warnings)


def test_bounded_evidence_and_json_serialization():
    cfg = YaraConfig(
        max_evidence_bytes=16,
        max_strings_per_match=2,
        max_offsets_per_string=2,
    )
    engine = YaraEngine(config=cfg)
    payload = b"PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST\x00\x01\x02 " * 6
    res = engine.scan_attachment(payload, filename="ev.bin")
    assert res.status == "MATCHED"
    match = res.matches[0]
    assert len(match.matched_strings) <= 2
    assert len(match.evidence) <= 2
    for ev in match.evidence:
        assert len(ev.preview) <= 19  # 16 chars + "..."
        assert ev.truncated is True

    report = engine.build_report(targets=[res])
    serialized = json.dumps(report.to_dict(), allow_nan=False)
    decoded = json.loads(serialized)
    assert decoded["status"] == "MATCHED"
    assert decoded["executed"] is False
    assert decoded["written_to_disk"] is False
    assert len(decoded["finding_signals"]) == 1
    assert decoded["finding_signals"][0]["source_module"] == "yara_engine"


def test_graceful_unavailable_mode_and_error_continuation(monkeypatch):
    monkeypatch.setattr(loader_module, "_yara_module", None)
    unavailable_engine = YaraEngine()
    assert unavailable_engine.is_available() is False
    inv = unavailable_engine.get_rule_inventory()
    assert inv.yara_available is False
    assert inv.backend == BACKEND_UNAVAILABLE

    scan_res = unavailable_engine.scan_body("test body", body_type="body_text")
    assert scan_res.status == "UNAVAILABLE"
    assert scan_res.status != "NO_MATCH"

    report = unavailable_engine.scan_email("From: a@b.example\r\nSubject: Hi\r\n\r\nBody")
    assert report.status == "UNAVAILABLE"
    assert report.yara_available is False
    assert report.backend == BACKEND_UNAVAILABLE

    # Error continuation: a crashing target returns ERROR while others still scan
    monkeypatch.undo()
    real_engine = YaraEngine()

    class _BrokenRules:
        def match(self, data, timeout):
            raise RuntimeError("boom")

    err_res = real_engine.scan_bytes(
        b"anything",
        target_type="headers",
        rules_override=_BrokenRules(),
    )
    ok_res = real_engine.scan_body("PHISHTRIAGE_SYNTHETIC_PHISH_BODY", body_type="body_text")
    assert err_res.status == "ERROR"
    assert ok_res.status == "MATCHED"
    combined = real_engine.build_report(targets=[err_res, ok_res])
    assert combined.targets_errored == 1
    assert combined.targets_scanned == 1
    assert combined.status == "MATCHED"

    with pytest.raises(YaraValidationError):
        real_engine.scan_bytes(b"abc", target_type="invalid_target")
    with pytest.raises(YaraValidationError):
        real_engine.scan_body("abc", body_type="raw_email")
    with pytest.raises(YaraValidationError):
        real_engine.scan_email()
    assert engine_module is not None


def test_engine_edge_cases_and_config_validation():
    from app.parser.models import EmailBody, EmailHeaders

    # YaraConfig rejects non-positive limits
    with pytest.raises(ValueError):
        YaraConfig(scan_timeout_seconds=0)
    with pytest.raises(ValueError):
        YaraConfig(max_input_bytes=-1)
    with pytest.raises(ValueError):
        YaraConfig(max_attachments=0)
    with pytest.raises(ValueError):
        YaraConfig(total_budget_seconds=0)
    with pytest.raises(ValueError):
        YaraConfig(max_evidence_bytes=0)
    with pytest.raises(ValueError):
        YaraConfig(max_strings_per_match=0)
    with pytest.raises(ValueError):
        YaraConfig(max_offsets_per_string=0)

    # Header dict fallback without unfolded_headers + EmailHeaders / EmailBody objects
    engine = YaraEngine(config=YaraConfig(max_attachments=1))
    hdr_fallback = engine.scan_headers(
        {
            "subject": "Urgent",
            "sender": {"display_name": "IT", "address": "it@northwind.example"},
            "reply_to": [{"address": "verify@external-helpdesk.invalid"}],
            "x_mailer": "PHPMailer 6.0",
            "authentication_results": ["spf=fail"],
        }
    )
    assert hdr_fallback.status == "MATCHED"
    assert engine.scan_headers(EmailHeaders(subject="Hello")).status == "NO_MATCH"
    assert engine.scan_headers(None).status == "SKIPPED"
    assert engine.scan_body(EmailBody(plain_text="Hello world"), body_type="body_text").status == "NO_MATCH"
    assert engine.scan_body(None, body_type="body_text").status == "SKIPPED"

    # Attachment count limit enforced (second attachment SKIPPED)
    multi_att_eml = (
        "From: a@northwind.example\r\n"
        "To: b@northwind.example\r\n"
        "Subject: Two Attachments\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"mb\"\r\n\r\n"
        "--mb\r\nContent-Type: text/plain\r\n\r\nBody\r\n"
        "--mb\r\nContent-Type: application/octet-stream\r\n"
        "Content-Disposition: attachment; filename=\"one.bin\"\r\n\r\n"
        "PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST\r\n"
        "--mb\r\nContent-Type: application/octet-stream\r\n"
        "Content-Disposition: attachment; filename=\"two.bin\"\r\n\r\n"
        "PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST\r\n--mb--\r\n"
    )
    rep = engine.scan_email(multi_att_eml)
    att_targets = [t for t in rep.targets if t.target_type == "attachment"]
    assert len(att_targets) == 2
    assert att_targets[0].status == "MATCHED"
    assert att_targets[1].status == "SKIPPED"
    assert "limit" in att_targets[1].warnings[0].lower()

    # validate_rules with in-memory sources
    val_inv = engine.validate_rules(
        sources={"inline.yar": 'rule OK { strings: $a = "x" condition: $a }'},
        require_full_meta=False,
    )
    assert val_inv.rule_count == 1

    # Native yara.Error returns ERROR status cleanly
    class _YaraErrRules:
        def match(self, data, timeout):
            raise yara.Error("synthetic libyara error")

    yerr_res = engine.scan_bytes(b"data", target_type="raw_email", rules_override=_YaraErrRules())
    assert yerr_res.status == "ERROR"
    assert "Error" in yerr_res.errors[0]

    # Invalid timeout value rejected
    with pytest.raises(YaraValidationError):
        engine.scan_bytes(b"data", target_type="raw_email", timeout=0)

    # All-skipped report status
    skipped_report = engine.build_report(targets=[engine.scan_attachment(None, filename="x.bin")])
    assert skipped_report.status == "SKIPPED"
    # Timeout-only report status
    timeout_report = engine.build_report(
        targets=[engine.scan_bytes(b"abc", target_type="body_text", deadline=time.monotonic() - 1.0)]
    )
    assert timeout_report.status == "TIMEOUT"
    # Error-only report status
    error_report = engine.build_report(targets=[yerr_res])
    assert error_report.status == "ERROR"
    # Non-printable byte escaping in evidence preview
    np_res = engine.scan_bytes(
        b"\x01\x02PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST\x03",
        target_type="attachment",
        attachment_filename="np.bin",
    )
    assert np_res.status == "MATCHED"
