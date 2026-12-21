"""Unit tests for RuleEngine operators, 3-valued logic, determinism, and bounding (Module 09)."""

from __future__ import annotations

import pytest

from app.detection import (
    NormalizedEvidence,
    RuleConfig,
    RuleEngine,
    validate_rule_dict,
)


def _make_evidence(**fields) -> NormalizedEvidence:
    ev = NormalizedEvidence(
        analyzer_availability={
            "email_parser": {"available": True, "status": "COMPLETED"},
            "email_auth": {"available": True, "status": "COMPLETED"},
            "url_analyzer": {"available": True, "status": "COMPLETED"},
            "attachment_inspector": {"available": True, "status": "COMPLETED"},
            "yara_engine": {"available": True, "status": "COMPLETED"},
        }
    )
    for k, v in fields.items():
        ev.set_field(
            k,
            v,
            source_module=2,
            location="test",
            trust_level="structural",
            verification_status="not_verified",
        )
    return ev


def _rule(rule_id: str, conditions: dict, *, evidence=None, enabled=True, severity="MEDIUM", weight=10, source_modules=None):
    return validate_rule_dict(
        {
            "id": rule_id,
            "name": f"Rule {rule_id}",
            "description": f"Test rule {rule_id}.",
            "category": "headers",
            "source_modules": source_modules or [2],
            "severity": severity,
            "weight": weight,
            "enabled": enabled,
            "conditions": conditions,
            "evidence": evidence or ["headers.hop_count"],
            "explanation": "Unit test explanation.",
            "version": "1.0",
        }
    )


@pytest.mark.parametrize(
    "op,expected,actual,should_match",
    [
        ("eq", "fail", "FAIL", True),
        ("eq", "fail", "pass", False),
        ("ne", "pass", "fail", True),
        ("ne", "pass", "pass", False),
        ("gt", 2, 3, True),
        ("gt", 2, 2, False),
        ("gte", 2, 2, True),
        ("gte", 2, 1, False),
        ("lt", 5, 3, True),
        ("lt", 5, 5, False),
        ("lte", 5, 5, True),
        ("lte", 5, 6, False),
        ("in", ["fail", "softfail"], "softfail", True),
        ("in", ["fail", "softfail"], "pass", False),
        ("not_in", ["fail", "softfail"], "pass", True),
        ("not_in", ["fail", "softfail"], "fail", False),
        ("contains", "mismatch", ["reply_to_domain_mismatch:a!=b"], True),
        ("contains", "nope", ["reply_to_domain_mismatch:a!=b"], False),
        ("exists", True, "present", True),
        ("exists", False, "present", False),
    ],
)
def test_all_supported_operators(op, expected, actual, should_match):
    engine = RuleEngine(auto_load=False)
    rule = _rule("OP_TEST", {"all": [{"field": "headers.subject", "operator": op, "value": expected}]})
    ev = _make_evidence(**{"headers.subject": actual, "headers.hop_count": 1})
    entry, findings = engine.evaluate_rule(rule, ev)
    assert entry.state == ("MATCHED" if should_match else "NOT_MATCHED")
    assert len(findings) == (1 if should_match else 0)


def test_kleene_three_valued_logic_semantics():
    engine = RuleEngine(auto_load=False)

    # all: [FALSE, UNKNOWN] -> NOT_MATCHED (definite false dominates)
    r_all_false = _rule(
        "LOG_ALL_F",
        {
            "all": [
                {"field": "headers.hop_count", "operator": "gt", "value": 10},  # False
                {"field": "authentication.spf.reported_result", "operator": "eq", "value": "fail"},  # Unknown
            ]
        },
        source_modules=[2, 5],
    )
    ev = _make_evidence(**{"headers.hop_count": 1, "authentication.spf.reported_result": None})
    entry, _ = engine.evaluate_rule(r_all_false, ev)
    assert entry.state == "NOT_MATCHED"

    # all: [TRUE, UNKNOWN] -> INDETERMINATE
    r_all_unk = _rule(
        "LOG_ALL_U",
        {
            "all": [
                {"field": "headers.hop_count", "operator": "eq", "value": 1},  # True
                {"field": "authentication.spf.reported_result", "operator": "eq", "value": "fail"},  # Unknown
            ]
        },
        source_modules=[2, 5],
    )
    entry, _ = engine.evaluate_rule(r_all_unk, ev)
    assert entry.state == "INDETERMINATE"
    assert "authentication.spf.reported_result" in entry.missing_fields

    # any: [TRUE, UNKNOWN] -> MATCHED (definite true dominates)
    r_any_true = _rule(
        "LOG_ANY_T",
        {
            "any": [
                {"field": "headers.hop_count", "operator": "eq", "value": 1},  # True
                {"field": "authentication.spf.reported_result", "operator": "eq", "value": "fail"},  # Unknown
            ]
        },
        source_modules=[2, 5],
    )
    entry, findings = engine.evaluate_rule(r_any_true, ev)
    assert entry.state == "MATCHED"
    assert len(findings) == 1

    # any: [FALSE, UNKNOWN] -> INDETERMINATE
    r_any_unk = _rule(
        "LOG_ANY_U",
        {
            "any": [
                {"field": "headers.hop_count", "operator": "gt", "value": 10},  # False
                {"field": "authentication.spf.reported_result", "operator": "eq", "value": "fail"},  # Unknown
            ]
        },
        source_modules=[2, 5],
    )
    entry, _ = engine.evaluate_rule(r_any_unk, ev)
    assert entry.state == "INDETERMINATE"


def test_wrong_data_type_yields_indeterminate_not_crash():
    engine = RuleEngine(auto_load=False)
    rule = _rule("TYPE_001", {"all": [{"field": "headers.hop_count", "operator": "gt", "value": 2}]})
    ev = _make_evidence(**{"headers.hop_count": "not-a-number"})
    entry, findings = engine.evaluate_rule(rule, ev)
    assert entry.state == "INDETERMINATE"
    assert findings == []


def test_disabled_rule_is_skipped_and_not_counted_as_evaluated():
    engine = RuleEngine(auto_load=False)
    r_enabled = _rule("EN_001", {"all": [{"field": "headers.hop_count", "operator": "eq", "value": 1}]})
    r_disabled = _rule("DIS_001", {"all": [{"field": "headers.hop_count", "operator": "eq", "value": 1}]}, enabled=False)
    ev = _make_evidence(**{"headers.hop_count": 1})
    rep = engine.generate_findings(ev, rules=[r_enabled, r_disabled])
    assert rep.total_rules == 2
    assert rep.enabled_rules == 1
    assert rep.disabled_rules == 1
    assert rep.rules_evaluated == 1
    assert rep.rules_skipped == 1
    assert rep.rules_matched == 1


def test_deterministic_ordering_stable_ids_and_duplicate_suppression():
    engine = RuleEngine(auto_load=False)
    r_low = _rule("ORD_LOW", {"all": [{"field": "headers.hop_count", "operator": "eq", "value": 2}]}, severity="LOW", weight=5)
    r_hi = _rule("ORD_HI", {"all": [{"field": "headers.hop_count", "operator": "eq", "value": 2}]}, severity="HIGH", weight=20)
    ev = _make_evidence(**{"headers.hop_count": 2})

    rep1 = engine.generate_findings(ev, rules=[r_low, r_hi, r_hi])
    rep2 = engine.generate_findings(ev, rules=[r_hi, r_low])

    assert [f.rule_id for f in rep1.findings] == ["ORD_HI", "ORD_LOW"]
    assert [f.finding_id for f in rep1.findings] == [f.finding_id for f in rep2.findings]
    # Overlapping evidence warning emitted
    assert any("Overlapping evidence" in w for w in rep1.warnings)
    assert rep1.findings[0].overlap_note is not None


def test_evidence_bounding_and_url_defanging():
    engine = RuleEngine(config=RuleConfig(max_evidence_length=30), auto_load=False)
    long_url = "https://phish.invalid/" + "a" * 80
    rule = _rule(
        "DEFANG_001",
        {"all": [{"field": "headers.hop_count", "operator": "eq", "value": 1}]},
        evidence=["headers.subject"],
    )
    ev = _make_evidence(**{"headers.hop_count": 1, "headers.subject": long_url})
    rep = engine.generate_findings(ev, rules=[rule])
    item = rep.findings[0].supporting_evidence[0]
    assert "hxxps://" in item.value
    assert item.truncated is True
    assert item.value.endswith("...")


def test_evaluation_time_budget_skips_remaining_rules(monkeypatch):
    engine = RuleEngine(config=RuleConfig(max_evaluation_seconds=0.05), auto_load=False)
    r1 = _rule("BUD_001", {"all": [{"field": "headers.hop_count", "operator": "eq", "value": 1}]})
    r2 = _rule("BUD_002", {"all": [{"field": "headers.hop_count", "operator": "eq", "value": 1}]})
    ev = _make_evidence(**{"headers.hop_count": 1})

    calls = {"n": 0}

    def fake_monotonic():
        calls["n"] += 1
        # 1st call sets deadline, 2nd call checks r1, 3rd call exceeds budget for r2
        return 100.0 if calls["n"] <= 2 else 101.0

    monkeypatch.setattr("app.detection.rule_engine.time.monotonic", fake_monotonic)
    rep = engine.generate_findings(ev, rules=[r1, r2])
    assert rep.rules_matched == 1
    assert rep.rules_skipped == 1
    assert any("time budget" in w.lower() for w in rep.warnings)
