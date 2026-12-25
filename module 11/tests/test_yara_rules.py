"""Tests for the bundled defensive YARA rule library and loader validation (Module 08)."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.detection import (
    SCAN_TARGETS,
    SEVERITY_LEVELS,
    YaraCompileError,
    YaraEngine,
    compile_rule_sources,
    default_rules_dir,
    load_and_compile_rules,
)

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def test_bundled_rules_metadata_completeness_and_deterministic_order():
    bundle_a = load_and_compile_rules()
    bundle_b = load_and_compile_rules()
    ids_a = [(r.namespace, r.rule_id, r.filename) for r in bundle_a.inventory.rules]
    ids_b = [(r.namespace, r.rule_id, r.filename) for r in bundle_b.inventory.rules]
    assert ids_a == ids_b
    assert len(ids_a) >= 20

    # Every scan target has compiled rules
    assert set(bundle_a.inventory.namespaces) == set(SCAN_TARGETS)
    for meta in bundle_a.inventory.rules:
        assert meta.rule_id
        assert meta.description
        assert meta.author
        assert meta.severity in SEVERITY_LEVELS
        assert meta.scan_target in SCAN_TARGETS
        assert meta.version
        assert meta.explanation


def test_benign_samples_produce_no_false_positives():
    engine = YaraEngine()
    benign_files = sorted((SAMPLES_DIR / "benign").glob("*.eml"))
    assert len(benign_files) >= 4
    for path in benign_files:
        report = engine.scan_email(path.read_bytes())
        assert report.status == "NO_MATCH", f"False positive on {path.name}: {[m.rule_id for m in report.matches]}"
        assert report.matches == []

    for safe_att in ("att_harmless_text.eml", "att_harmless_pdf_fixture.eml"):
        report = engine.scan_email((SAMPLES_DIR / "attachments" / safe_att).read_bytes())
        assert report.status == "NO_MATCH", f"False positive on {safe_att}: {[m.rule_id for m in report.matches]}"


def test_suspicious_synthetic_samples_match_expected_rules():
    engine = YaraEngine()

    r_bec = engine.scan_email((SAMPLES_DIR / "bec" / "bec_urgent_payment.eml").read_bytes())
    assert r_bec.status == "MATCHED"
    bec_rules = {m.rule_id for m in r_bec.matches}
    assert "PT_BODY_Suspicious_Payment_Request" in bec_rules

    r_phish = engine.scan_email((SAMPLES_DIR / "phishing" / "phish_spf_dkim_dmarc_fail.eml").read_bytes())
    assert r_phish.status == "MATCHED"
    assert "PT_HDR_Auth_Failure_Indicators" in {m.rule_id for m in r_phish.matches}

    r_docm = engine.scan_email((SAMPLES_DIR / "attachments" / "att_macro_docm_lure.eml").read_bytes())
    assert r_docm.status == "MATCHED"
    assert "PT_ATT_Document_Macro_Indicators" in {m.rule_id for m in r_docm.matches}

    r_pdf = engine.scan_email((SAMPLES_DIR / "attachments" / "att_pdf_javascript_lure.eml").read_bytes())
    assert r_pdf.status == "MATCHED"
    assert "PT_ATT_PDF_Active_Content" in {m.rule_id for m in r_pdf.matches}

    r_html = engine.scan_email((SAMPLES_DIR / "attachments" / "att_html_phish_form.eml").read_bytes())
    assert r_html.status == "MATCHED"
    assert "PT_ATT_HTML_Credential_Form" in {m.rule_id for m in r_html.matches}

    r_dbl = engine.scan_email((SAMPLES_DIR / "attachments" / "att_double_extension_inert.eml").read_bytes())
    assert r_dbl.status == "MATCHED"
    assert "PT_RAW_Double_Extension_Attachment_Header" in {m.rule_id for m in r_dbl.matches}


def test_loader_rejects_missing_metadata_and_mixed_targets():
    incomplete = """
    rule Missing_Meta {
        meta:
            description = "Missing author and others"
        strings:
            $a = "abc"
        condition:
            $a
    }
    """
    with pytest.raises(YaraCompileError) as exc_info:
        compile_rule_sources({"bad_meta.yar": incomplete}, require_full_meta=True)
    assert "missing required metadata" in str(exc_info.value)

    mixed = """
    rule Rule_A {
        meta:
            scan_target = "headers"
            severity = "LOW"
        strings: $a = "x"
        condition: $a
    }
    rule Rule_B {
        meta:
            scan_target = "body_text"
            severity = "LOW"
        strings: $a = "y"
        condition: $a
    }
    """
    with pytest.raises(YaraCompileError) as exc_info2:
        compile_rule_sources({"mixed.yar": mixed}, require_full_meta=False)
    assert "mixes multiple scan_target" in str(exc_info2.value)


def test_validate_rules_does_not_mutate_active_engine():
    engine = YaraEngine()
    before_count = engine.get_rule_inventory().rule_count
    inv = engine.validate_rules(rules_dir=default_rules_dir())
    assert inv.rule_count == before_count
    assert engine.get_rule_inventory().rule_count == before_count
