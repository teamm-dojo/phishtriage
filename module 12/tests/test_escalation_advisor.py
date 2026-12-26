"""Unit tests for Module 12 EscalationAdvisor: tiers, control planes, P1-P3, defanging."""

from __future__ import annotations

import pytest

from app.escalation import EscalationAdvisor, EscalationValidationError


def _assessment(score: float, band: str, threat_class: str, *, contrib_ids: list[str] | None = None) -> dict:
    return {
        "risk_score": score,
        "risk_band": band,
        "threat_class": threat_class,
        "threat_class_label": threat_class.replace("_", " ").title(),
        "confidence_level": "high" if score >= 70 else "medium",
        "corroboration_count": 3 if score >= 70 else 1,
        "contributions": [
            {"signal_id": rid, "deduplicated": False}
            for rid in (contrib_ids or [])
        ],
    }


def test_tier_mapping_from_tier1_close_to_tier3_csirt():
    advisor = EscalationAdvisor()

    # 1. Benign -> Tier 1 Close
    t1_close = advisor.advise(assessment=_assessment(0.0, "Benign", "benign"))
    assert t1_close.soc_tier == "TIER_1_CLOSE"
    assert t1_close.recommended_case_status == "CLOSED"
    assert t1_close.user_advisory.send_recommended is False
    assert t1_close.action_items[0].priority == "P3"

    # 2. Low -> Tier 1 Monitor
    t1_mon = advisor.advise(
        assessment=_assessment(25.0, "Low", "suspicious", contrib_ids=["HDR_001", "HDR_002"])
    )
    assert t1_mon.soc_tier == "TIER_1_MONITOR"
    assert t1_mon.recommended_case_status == "UNDER_REVIEW"

    # 3. Suspicious -> Tier 2 IR
    t2_ir = advisor.advise(
        assessment=_assessment(52.0, "Suspicious", "bec", contrib_ids=["HDR_001", "COMP_001"])
    )
    assert t2_ir.soc_tier == "TIER_2_IR"
    assert t2_ir.recommended_case_status == "IN_PROGRESS"
    assert t2_ir.user_advisory.send_recommended is True

    # 4. High -> Tier 3 CSIRT (guaranteed P1 containment step even with zero IOCs!)
    t3_csirt = advisor.advise(
        assessment=_assessment(82.0, "High", "credential_phish", contrib_ids=["COMP_001", "URL_003"])
    )
    assert t3_csirt.soc_tier == "TIER_3_CSIRT"
    assert t3_csirt.recommended_case_status == "ESCALATED"
    assert t3_csirt.actions_by_priority["P1"] >= 1
    assert any(a.priority == "P1" for a in t3_csirt.action_items)


def test_ioc_containment_routing_exclusions_and_strict_defanging():
    advisor = EscalationAdvisor()
    iocs = [
        {
            "ioc_id": "IOC-URL-1",
            "indicator_type": "url",
            "canonical_value": "https://verify-login.invalid/session",
            "display_value": "hxxps://verify-login[.]invalid/session",
            "feed_match_status": "matched",
            "distinct_case_count": 3,
            "significance": "strong",
            "is_internal_or_special": False,
            "is_common_infrastructure": False,
            "classification": "credential_phishing",
        },
        {
            "ioc_id": "IOC-SHA-1",
            "indicator_type": "sha256",
            "canonical_value": "a" * 64,
            "display_value": "a" * 64,
            "feed_match_status": "matched",
            "distinct_case_count": 2,
            "significance": "strong",
            "is_internal_or_special": False,
            "is_common_infrastructure": False,
            "classification": "malware",
        },
        {
            "ioc_id": "IOC-EMAIL-1",
            "indicator_type": "email",
            "canonical_value": "alerts@evil.invalid",
            "display_value": "alerts@evil.invalid",
            "feed_match_status": "no_match",
            "distinct_case_count": 1,
            "significance": "weak",
            "is_internal_or_special": False,
            "is_common_infrastructure": False,
            "classification": "suspicious",
        },
        {
            "ioc_id": "IOC-PRIV-1",
            "indicator_type": "ipv4",
            "canonical_value": "10.0.0.5",
            "display_value": "10[.]0[.]0[.]5",
            "feed_match_status": "matched",
            "distinct_case_count": 5,
            "significance": "informational",
            "is_internal_or_special": True,
            "is_common_infrastructure": False,
        },
        {
            "ioc_id": "IOC-COMMON-1",
            "indicator_type": "domain",
            "canonical_value": "gmail.com",
            "display_value": "gmail[.]com",
            "feed_match_status": "no_match",
            "distinct_case_count": 10,
            "significance": "informational",
            "is_internal_or_special": False,
            "is_common_infrastructure": True,
        },
    ]

    plan = advisor.advise(
        assessment=_assessment(88.0, "High", "malware", contrib_ids=["ATT_004", "URL_003", "COMP_003"]),
        ioc_records=iocs,
        correlations={"related_case_count": 2},
        subject="Verify https://verify-login.invalid/session",
        sender="alerts@evil.invalid",
        recipient="victim@northwind.example",
    )

    assert plan.all_iocs_defanged is True
    assert len(plan.excluded_iocs) == 2
    target_planes = {t.control_plane for t in plan.containment_targets}
    assert {"proxy", "edr", "gateway"} <= target_planes
    # Email and URL strictly defanged in advisory and targets
    assert "https://" not in plan.user_advisory.body.lower()
    assert "http://" not in plan.user_advisory.body.lower()
    assert "alerts[@]evil[.]invalid" in plan.user_advisory.body
    assert any(t.defanged_value == "alerts[@]evil[.]invalid" for t in plan.containment_targets)
    assert not any(t.defanged_value.startswith("10") or "gmail" in t.defanged_value for t in plan.containment_targets)
    # Action items cover gateway, proxy, edr, iam, soc and P1-P3 order is strictly monotonic
    action_planes = {a.control_plane for a in plan.action_items}
    assert {"gateway", "proxy", "edr", "iam", "soc"} <= action_planes
    prios = [a.priority for a in plan.action_items]
    assert prios == sorted(prios, key=lambda p: {"P1": 0, "P2": 1, "P3": 2}[p])


def test_validation_guard():
    with pytest.raises(EscalationValidationError):
        EscalationAdvisor().advise(assessment={})
