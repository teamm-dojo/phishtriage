"""Unit tests for Module 11 RiskScoringEngine: capping, bands, classes, confidence, determinism."""

from __future__ import annotations

import pytest

from app.scoring import (
    DEFAULT_CATEGORY_CAPS,
    RiskScoringEngine,
    ScoringConfig,
    ScoringValidationError,
    classify_risk_band,
)


def _rule_finding(
    rule_id: str,
    category: str,
    weight: int,
    *,
    severity: str = "MEDIUM",
    source_modules: list[int] | None = None,
    target: str = "email",
    finding_id: str | None = None,
) -> dict:
    return {
        "finding_id": finding_id or f"RF-{rule_id}-{target}",
        "rule_id": rule_id,
        "rule_name": f"Rule {rule_id}",
        "description": f"Description for {rule_id}",
        "category": category,
        "source_modules": source_modules or [2],
        "severity": severity,
        "weight": weight,
        "analyst_explanation": f"Matched {rule_id}",
        "affected_target": target,
        "mitre_attack": ["T1566"],
    }


def _rule_report(findings: list[dict], *, yara_available: bool = True) -> dict:
    return {
        "catalog_version": "1.0-test",
        "findings": findings,
        "analyzer_availability": {
            "email_parser": {"available": True, "status": "COMPLETED"},
            "email_auth": {"available": True, "status": "COMPLETED"},
            "url_analyzer": {"available": True, "status": "COMPLETED"},
            "attachment_inspector": {"available": True, "status": "COMPLETED"},
            "yara_engine": {"available": yara_available, "status": "COMPLETED" if yara_available else "UNAVAILABLE"},
        },
    }


def test_risk_band_thresholds():
    assert classify_risk_band(0) == "Benign"
    assert classify_risk_band(19.99) == "Benign"
    assert classify_risk_band(20) == "Low"
    assert classify_risk_band(39.99) == "Low"
    assert classify_risk_band(40) == "Suspicious"
    assert classify_risk_band(69.99) == "Suspicious"
    assert classify_risk_band(70) == "High"
    assert classify_risk_band(100) == "High"
    assert classify_risk_band(140) == "High"
    assert classify_risk_band(-5) == "Benign"


def test_category_capping_and_duplicate_deduplication():
    engine = RiskScoringEngine()
    findings = [
        _rule_finding("ATT_001", "attachments", 18, severity="HIGH", source_modules=[7], target="attachment:a.exe"),
        # Duplicate finding_id should be deduplicated and add 0 effective weight
        _rule_finding("ATT_001", "attachments", 18, severity="HIGH", source_modules=[7], target="attachment:a.exe"),
        _rule_finding("ATT_002", "attachments", 18, severity="HIGH", source_modules=[7], target="attachment:a.exe"),
        _rule_finding("ATT_003", "attachments", 22, severity="HIGH", source_modules=[7], target="attachment:a.exe"),
        _rule_finding("ATT_004", "attachments", 20, severity="HIGH", source_modules=[7], target="attachment:a.exe"),
    ]
    # Raw unique attachment weights = 18 + 18 + 22 + 20 = 78, capped at 40.0
    assessment = engine.score_from_reports(rule_report=_rule_report(findings))
    att_cat = assessment.category_breakdown["attachments"]
    assert att_cat.raw_score == 78.0
    assert att_cat.capped_score == DEFAULT_CATEGORY_CAPS["attachments"] == 40.0
    assert att_cat.cap_applied is True
    assert att_cat.deduplicated_count == 1
    assert assessment.risk_score == 40.0
    assert assessment.risk_band == "Suspicious"
    assert assessment.threat_class == "malware"


def test_total_score_capped_at_100_and_deterministic():
    engine = RiskScoringEngine()
    findings = [
        _rule_finding("HDR_001", "headers", 12, source_modules=[2]),
        _rule_finding("HDR_002", "headers", 8, source_modules=[2]),
        _rule_finding("AUTH_001", "authentication", 10, source_modules=[5]),
        _rule_finding("AUTH_002", "authentication", 10, source_modules=[5]),
        _rule_finding("AUTH_003", "authentication", 12, source_modules=[5]),
        _rule_finding("URL_001", "urls", 14, source_modules=[6]),
        _rule_finding("URL_003", "urls", 18, severity="HIGH", source_modules=[6]),
        _rule_finding("URL_005", "urls", 14, source_modules=[6]),
        _rule_finding("ATT_003", "attachments", 22, severity="HIGH", source_modules=[7]),
        _rule_finding("ATT_004", "attachments", 20, severity="HIGH", source_modules=[7]),
        _rule_finding("YARA_001", "yara", 14, source_modules=[8]),
        _rule_finding("COMP_001", "composite", 22, severity="HIGH", source_modules=[2, 5]),
        _rule_finding("COMP_002", "composite", 24, severity="HIGH", source_modules=[6, 8]),
    ]
    a1 = engine.score_from_reports(rule_report=_rule_report(findings))
    a2 = engine.score_from_reports(rule_report=_rule_report(list(reversed(findings))))

    assert a1.risk_score == 100.0
    assert a1.overall_cap_applied is True
    assert a1.risk_band == "High"
    assert a1.confidence_level == "high"
    # Deterministic regardless of input ordering
    assert a1.risk_score == a2.risk_score
    assert a1.threat_class == a2.threat_class
    assert a1.confidence_level == a2.confidence_level
    assert [c.signal_id for c in a1.contributions] == [c.signal_id for c in a2.contributions]


def test_threat_classification_bec_credential_phish_malware_and_benign():
    engine = RiskScoringEngine()

    # 1. Benign (<20)
    benign = engine.score_from_reports(rule_report=_rule_report([]))
    assert benign.risk_score == 0.0
    assert benign.risk_band == "Benign"
    assert benign.threat_class == "benign"
    assert benign.confidence_level == "high"

    # 2. BEC (Reply-To mismatch + auth spoofing + wire/invoice context)
    bec = engine.score_from_reports(
        rule_report=_rule_report(
            [
                _rule_finding("HDR_001", "headers", 12, source_modules=[2]),
                _rule_finding("AUTH_003", "authentication", 12, source_modules=[5]),
                _rule_finding("COMP_001", "composite", 22, severity="HIGH", source_modules=[2, 5]),
            ]
        ),
        parsed_email={
            "headers": {"subject": "Urgent Wire Transfer Request (Confidential)"},
            "body": {"plain_text": "Please update ACH routing number and wire payment today."},
        },
    )
    assert bec.risk_score == 46.0
    assert bec.risk_band == "Suspicious"
    assert bec.threat_class == "bec"

    # 3. Credential Phish
    phish = engine.score_from_reports(
        rule_report=_rule_report(
            [
                _rule_finding("HDR_002", "headers", 8, source_modules=[2]),
                _rule_finding("URL_003", "urls", 18, severity="HIGH", source_modules=[6]),
                _rule_finding("URL_005", "urls", 14, source_modules=[6]),
                _rule_finding("COMP_001", "composite", 22, severity="HIGH", source_modules=[2, 5]),
                _rule_finding("YARA_001", "yara", 14, source_modules=[8]),
            ]
        ),
        parsed_email={
            "headers": {"subject": "Action Required: Verify Your Corporate Password"},
            "body": {"plain_text": "Sign in to verify your SSO account credentials."},
        },
    )
    assert phish.risk_score == 76.0
    assert phish.risk_band == "High"
    assert phish.threat_class == "credential_phish"
    assert phish.confidence_level == "high"

    # 4. Malware
    malware = engine.score_from_reports(
        rule_report=_rule_report(
            [
                _rule_finding("ATT_004", "attachments", 20, severity="HIGH", source_modules=[7], target="attachment:inv.docm"),
                _rule_finding("YARA_002", "yara", 16, source_modules=[8], target="attachment:inv.docm"),
                _rule_finding("COMP_003", "composite", 28, severity="CRITICAL", source_modules=[7, 8], target="attachment:inv.docm"),
                _rule_finding("HDR_001", "headers", 12, source_modules=[2]),
            ]
        )
    )
    assert malware.risk_score == 76.0
    assert malware.risk_band == "High"
    assert malware.threat_class == "malware"
    assert malware.confidence_level == "high"


def test_confidence_from_signal_corroboration_and_ioc_contributions():
    engine = RiskScoringEngine()

    # Single uncorroborated signal -> low confidence
    single = engine.score_from_reports(
        rule_report=_rule_report(
            [_rule_finding("ATT_003", "attachments", 22, severity="HIGH", source_modules=[7])],
            yara_available=False,
        )
    )
    assert single.risk_score == 22.0
    assert single.risk_band == "Low"
    assert single.confidence_level == "low"

    # Multi-domain corroboration including Module 10 feed match + cross-case correlation
    iocs = [
        {
            "ioc_id": "IOC-DOMAIN-1",
            "indicator_type": "domain",
            "canonical_value": "verify-login.invalid",
            "display_value": "verify-login[.]invalid",
            "distinct_case_count": 3,
            "significance": "strong",
            "feed_match_status": "matched",
            "feed_matches": [{"feed_name": "Synthetic Feed", "classification": "credential_phishing", "is_expired": False}],
            "is_internal_or_special": False,
            "is_common_infrastructure": False,
        },
        # Internal IP must NOT contribute to ioc_intelligence
        {
            "ioc_id": "IOC-IPV4-PRIV",
            "indicator_type": "ipv4",
            "canonical_value": "10.0.0.5",
            "display_value": "10[.]0[.]0[.]5",
            "distinct_case_count": 10,
            "significance": "informational",
            "feed_match_status": "matched",
            "feed_matches": [{"feed_name": "Bad", "classification": "c2", "is_expired": False}],
            "is_internal_or_special": True,
            "is_common_infrastructure": False,
        },
    ]
    corroborated = engine.score_from_reports(
        rule_report=_rule_report(
            [
                _rule_finding("URL_003", "urls", 18, severity="HIGH", source_modules=[6]),
                _rule_finding("HDR_002", "headers", 8, source_modules=[2]),
            ]
        ),
        ioc_records=iocs,
    )
    # 18 (urls) + 8 (headers) + 15 (feed) + 10 (strong corr) = 51
    assert corroborated.category_breakdown["ioc_intelligence"].capped_score == 25.0
    assert corroborated.risk_score == 51.0
    assert corroborated.risk_band == "Suspicious"
    assert corroborated.threat_class == "credential_phish"
    assert corroborated.confidence_level == "high"
    assert corroborated.corroboration_count >= 3
    assert not any("10[.]0[.]0[.]5" in c.affected_target for c in corroborated.contributions)


def test_direct_yara_fallback_and_conflicting_expired_feeds():
    engine = RiskScoringEngine()
    yara_rep = {
        "status": "MATCHED",
        "yara_available": True,
        "matches": [
            {"target_type": "body_html", "rule_id": "phish_form"},
            {"target_type": "attachment", "rule_id": "macro_lure"},
        ],
    }
    iocs = [
        {
            "ioc_id": "IOC-DOMAIN-CONFLICT",
            "indicator_type": "domain",
            "canonical_value": "conflict-source.example",
            "display_value": "conflict-source[.]example",
            "distinct_case_count": 1,
            "significance": "moderate",
            "feed_match_status": "conflicting_match",
            "feed_matches": [],
            "is_internal_or_special": False,
            "is_common_infrastructure": False,
        },
        {
            "ioc_id": "IOC-DOMAIN-EXPIRED",
            "indicator_type": "domain",
            "canonical_value": "expired-lure.example",
            "display_value": "expired-lure[.]example",
            "distinct_case_count": 1,
            "significance": "informational",
            "feed_match_status": "expired_match",
            "feed_matches": [],
            "is_internal_or_special": False,
            "is_common_infrastructure": False,
        },
        # Common infra must be excluded
        {
            "ioc_id": "IOC-DOMAIN-COMMON",
            "indicator_type": "domain",
            "canonical_value": "gmail.com",
            "display_value": "gmail[.]com",
            "distinct_case_count": 50,
            "significance": "informational",
            "feed_match_status": "matched",
            "feed_matches": [],
            "is_internal_or_special": False,
            "is_common_infrastructure": True,
        },
    ]
    res = engine.score_from_reports(yara_report=yara_rep, ioc_records=iocs)
    # 14 (YARA_001_DIRECT) + 16 (YARA_002_DIRECT) = 30 -> capped at 20.0 + 8 (conflict) + 3 (expired) = 31.0
    assert res.category_breakdown["yara"].capped_score == 20.0
    assert res.category_breakdown["yara"].cap_applied is True
    assert res.category_breakdown["ioc_intelligence"].capped_score == 11.0
    assert res.risk_score == 31.0
    assert res.risk_band == "Low"
    assert res.threat_class == "malware"
    assert any("Conflicting" in r for r in res.confidence_reasons)


def test_validation_and_config_guards():
    with pytest.raises(ValueError):
        ScoringConfig(category_caps={"headers": 0})
    with pytest.raises(ScoringValidationError):
        RiskScoringEngine().score_from_reports()
    with pytest.raises(ScoringValidationError):
        RiskScoringEngine().score_email(None)
