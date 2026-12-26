"""Positive and negative coverage for every bundled YAML detection rule (Module 09)."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.detection import NormalizedEvidence, RuleEngine, YaraEngine

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def _ev(**overrides) -> NormalizedEvidence:
    base = {
        "headers.from_domain": "northwind.example",
        "headers.reply_to_domains": ["northwind.example"],
        "headers.return_path_domain": "northwind.example",
        "headers.sender_mismatch": False,
        "headers.reply_to_domain_mismatch": False,
        "headers.return_path_domain_mismatch": False,
        "headers.multiple_from_addresses": False,
        "headers.mismatch_reasons": [],
        "headers.missing_from": False,
        "headers.missing_subject": False,
        "headers.missing_date": False,
        "headers.missing_message_id": False,
        "headers.no_received_headers": False,
        "headers.hop_count": 2,
        "headers.has_negative_delay": False,
        "headers.has_high_delay": False,
        "headers.has_unparseable_timestamp": False,
        "headers.has_missing_hop_timestamp": False,
        "headers.delivery_anomalies": [],
        "authentication.independent_verification": False,
        "authentication.domain_alignment": "aligned",
        "authentication.spf.reported_result": "pass",
        "authentication.spf.authenticated_domain": "northwind.example",
        "authentication.spf.source_header": "Authentication-Results",
        "authentication.dkim.reported_result": "pass",
        "authentication.dkim.signing_domains": ["northwind.example"],
        "authentication.dkim.signature_count": 1,
        "authentication.dkim.source_header": "Authentication-Results",
        "authentication.dmarc.reported_result": "pass",
        "authentication.dmarc.policy": "reject",
        "authentication.dmarc.spf_aligned": True,
        "authentication.dmarc.dkim_aligned": True,
        "authentication.dmarc.alignment_status": "aligned",
        "authentication.header_trust_warnings": [],
        "authentication.has_header_trust_warnings": False,
        "authentication.dmarc_pass_alignment_conflict": False,
        "urls.ip_host_count": 0,
        "urls.punycode_count": 0,
        "urls.anchor_mismatch_count": 0,
        "urls.shortener_count": 0,
        "urls.unwrapped_count": 0,
        "urls.has_lure_keywords": False,
        "urls.has_insecure_http_lure": False,
        "urls.has_suspicious_scheme": False,
        "urls.has_userinfo_trap": False,
        "urls.risk_flags": [],
        "urls.defanged_samples": [],
        "attachments.double_extension_count": 0,
        "attachments.has_rtl_override": False,
        "attachments.mismatch_count": 0,
        "attachments.has_executable_magic": False,
        "attachments.has_executable_extension": False,
        "attachments.macro_count": 0,
        "attachments.has_dde": False,
        "attachments.zip_bomb_count": 0,
        "attachments.has_zip_risky_files": False,
        "attachments.has_pdf_active_content": False,
        "attachments.has_html_suspicious_content": False,
        "attachments.filenames": [],
        "attachments.risk_flags": [],
        "yara.yara_available": True,
        "yara.backend": "yara-python",
        "yara.status": "NO_MATCH",
        "yara.has_email_content_match": False,
        "yara.has_attachment_match": False,
        "yara.has_credential_lure_match": False,
        "yara.matched_rule_ids": [],
        "yara.matched_severities": [],
    }
    base.update(overrides)
    bundle = NormalizedEvidence(
        analyzer_availability={
            "email_parser": {"available": True, "status": "COMPLETED"},
            "email_auth": {"available": True, "status": "COMPLETED"},
            "url_analyzer": {"available": True, "status": "COMPLETED"},
            "attachment_inspector": {"available": True, "status": "COMPLETED"},
            "yara_engine": {"available": True, "status": "COMPLETED"},
        }
    )
    for k, v in base.items():
        bundle.set_field(
            k,
            v,
            source_module=2,
            location="fixture",
            trust_level="structural",
            verification_status="not_verified",
        )
    return bundle


RULE_POSITIVE_OVERRIDES = {
    "HDR_001": {"headers.reply_to_domain_mismatch": True},
    "HDR_002": {"headers.return_path_domain_mismatch": True},
    "HDR_003": {"headers.has_negative_delay": True},
    "HDR_004": {"headers.missing_message_id": True},
    "AUTH_001": {"authentication.spf.reported_result": "fail"},
    "AUTH_002": {"authentication.dkim.reported_result": "fail"},
    "AUTH_003": {"authentication.dmarc.reported_result": "fail"},
    "AUTH_004": {"authentication.dmarc.dkim_aligned": False, "authentication.dkim.signature_count": 1},
    "AUTH_005": {"authentication.has_header_trust_warnings": True},
    "URL_001": {"urls.ip_host_count": 1},
    "URL_002": {"urls.punycode_count": 1},
    "URL_003": {"urls.anchor_mismatch_count": 1},
    "URL_004": {"urls.shortener_count": 1},
    "URL_005": {"urls.has_lure_keywords": True},
    "ATT_001": {"attachments.double_extension_count": 1},
    "ATT_002": {"attachments.mismatch_count": 1},
    "ATT_003": {"attachments.has_executable_magic": True},
    "ATT_004": {"attachments.macro_count": 1},
    "ATT_005": {"attachments.has_pdf_active_content": True},
    "YARA_001": {"yara.has_email_content_match": True, "yara.matched_rule_ids": ["PT_BODY_Credential_Harvest_Request"]},
    "YARA_002": {"yara.has_attachment_match": True, "yara.matched_rule_ids": ["PT_ATT_Document_Macro_Indicators"]},
    "COMP_001": {"authentication.spf.reported_result": "fail", "headers.reply_to_domain_mismatch": True},
    "COMP_002": {"urls.ip_host_count": 1, "urls.has_lure_keywords": True},
}


def test_catalog_has_at_least_15_rules_and_all_covered():
    engine = RuleEngine()
    inv = engine.get_rule_inventory()
    assert inv.total_rules >= 15
    rule_ids = {r.id for r in inv.rules}
    assert rule_ids == set(RULE_POSITIVE_OVERRIDES.keys()) | {"COMP_003"}


@pytest.mark.parametrize("rule_id,overrides", sorted(RULE_POSITIVE_OVERRIDES.items()))
def test_every_global_rule_positive_and_negative(rule_id, overrides):
    engine = RuleEngine()
    rule = next(r for r in engine.get_rule_inventory().rules if r.id == rule_id)

    # Positive
    entry_pos, findings_pos = engine.evaluate_rule(rule, _ev(**overrides))
    assert entry_pos.state == "MATCHED", f"{rule_id} failed positive fixture"
    assert len(findings_pos) == 1
    f = findings_pos[0]
    assert f.analyst_explanation
    assert f.supporting_evidence
    assert 0 <= f.weight <= 30

    # Negative (clean baseline)
    entry_neg, findings_neg = engine.evaluate_rule(rule, _ev())
    assert entry_neg.state == "NOT_MATCHED", f"{rule_id} falsely matched clean baseline"
    assert findings_neg == []


def test_comp_003_positive_and_negative_same_attachment():
    from app.detection.evidence_adapter import AttachmentEvidenceContext

    engine = RuleEngine()
    rule = next(r for r in engine.get_rule_inventory().rules if r.id == "COMP_003")

    # Positive: SAME attachment is both suspicious and YARA matched
    ev_pos = _ev()
    ev_pos.attachments.append(
        AttachmentEvidenceContext(
            target_id="attachment:1",
            filename="invoice.docm",
            sha256="a" * 64,
            fields={
                "attachment.filename": "invoice.docm",
                "attachment.sha256": "a" * 64,
                "attachment.risk_level": "HIGH",
                "attachment.is_suspicious": True,
                "attachment.risk_flags": ["office_macros_detected"],
                "attachment.has_yara_match": True,
                "attachment.yara_status": "MATCHED",
                "attachment.yara_rule_ids": ["PT_ATT_Document_Macro_Indicators"],
                "attachment.yara_max_severity": "HIGH",
            },
            provenance={},
        )
    )
    entry, findings = engine.evaluate_rule(rule, ev_pos)
    assert entry.state == "MATCHED"
    assert len(findings) == 1
    assert findings[0].severity == "CRITICAL"

    # Negative: Attachment 1 is suspicious (no YARA), Attachment 2 is benign (has YARA)
    ev_neg = _ev()
    ev_neg.attachments.append(
        AttachmentEvidenceContext(
            target_id="attachment:1",
            filename="evil.pdf.exe",
            sha256="b" * 64,
            fields={
                "attachment.filename": "evil.pdf.exe",
                "attachment.sha256": "b" * 64,
                "attachment.risk_level": "HIGH",
                "attachment.is_suspicious": True,
                "attachment.risk_flags": ["double_extension"],
                "attachment.has_yara_match": False,
                "attachment.yara_status": "NO_MATCH",
                "attachment.yara_rule_ids": [],
                "attachment.yara_max_severity": None,
            },
            provenance={},
        )
    )
    ev_neg.attachments.append(
        AttachmentEvidenceContext(
            target_id="attachment:2",
            filename="notes.txt",
            sha256="c" * 64,
            fields={
                "attachment.filename": "notes.txt",
                "attachment.sha256": "c" * 64,
                "attachment.risk_level": "INFO",
                "attachment.is_suspicious": False,
                "attachment.risk_flags": [],
                "attachment.has_yara_match": True,
                "attachment.yara_status": "MATCHED",
                "attachment.yara_rule_ids": ["PT_ATT_Synthetic_Test_Marker"],
                "attachment.yara_max_severity": "HIGH",
            },
            provenance={},
        )
    )
    entry_neg, findings_neg = engine.evaluate_rule(rule, ev_neg)
    assert entry_neg.state == "NOT_MATCHED"
    assert findings_neg == []


def test_benign_samples_produce_no_high_or_critical_findings():
    engine = RuleEngine()
    yara_engine = YaraEngine()
    benign_files = [
        SAMPLES_DIR / "benign" / "benign_plain_business.eml",
        SAMPLES_DIR / "benign" / "benign_multipart_project.eml",
        SAMPLES_DIR / "benign" / "benign_service_notification.eml",
        SAMPLES_DIR / "benign" / "benign_auth_aligned_pass.eml",
        SAMPLES_DIR / "attachments" / "att_harmless_text.eml",
        SAMPLES_DIR / "attachments" / "att_harmless_pdf_fixture.eml",
    ]
    for path in benign_files:
        raw = path.read_bytes()
        rep = engine.evaluate_email(raw, yara_engine=yara_engine)
        severe = [f.rule_id for f in rep.findings if f.severity in {"HIGH", "CRITICAL"}]
        assert severe == [], f"{path.name} produced unexpected HIGH/CRITICAL findings: {severe}"


def test_standalone_auth_and_yara_are_not_high_or_critical():
    engine = RuleEngine()
    by_id = {r.id: r for r in engine.get_rule_inventory().rules}
    for rid in ("AUTH_001", "AUTH_002", "AUTH_003", "YARA_001", "YARA_002"):
        assert by_id[rid].severity in {"INFO", "LOW", "MEDIUM"}
