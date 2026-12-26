"""Tests for YAML detection rule loading, schema validation, and safety checks (Module 09)."""

from __future__ import annotations

import pytest

from app.detection import (
    RuleConfig,
    RuleLoadError,
    RuleSchemaError,
    load_detection_rules,
    load_rules_from_sources,
    safe_load_yaml_text,
    validate_rule_dict,
)


def _valid_rule_yaml(**overrides) -> str:
    base = {
        "id": "TEST_001",
        "name": "Test rule",
        "description": "Detects a synthetic test condition.",
        "category": "headers",
        "source_modules": [2],
        "severity": "MEDIUM",
        "weight": 10,
        "enabled": True,
        "conditions": {
            "all": [
                {
                    "field": "headers.reply_to_domain_mismatch",
                    "operator": "eq",
                    "value": True,
                }
            ]
        },
        "evidence": ["headers.reply_to_domain_mismatch"],
        "explanation": "Synthetic explanation.",
        "version": "1.0",
    }
    base.update(overrides)
    import yaml

    return yaml.safe_dump({"rules": [base]}, sort_keys=False)


def test_load_bundled_detection_rules():
    inventory = load_detection_rules()
    assert inventory.total_rules == 24
    assert inventory.enabled_rules == 24
    assert inventory.disabled_rules == 0
    assert inventory.categories == {
        "attachments": 5,
        "authentication": 5,
        "composite": 3,
        "headers": 4,
        "urls": 5,
        "yara": 2,
    }
    assert inventory.catalog_version.startswith("1.0-")


def test_reject_invalid_yaml_syntax():
    with pytest.raises(RuleLoadError, match="Invalid YAML syntax"):
        safe_load_yaml_text("rules: [unclosed", filename="bad.yaml")


def test_reject_empty_yaml():
    with pytest.raises(RuleLoadError, match="empty"):
        safe_load_yaml_text("   \n  ", filename="empty.yaml")


def test_reject_unsafe_yaml_constructor():
    evil = "!!python/object/apply:os.system ['echo pwned']\n"
    with pytest.raises(RuleLoadError, match="unsafe or invalid YAML"):
        safe_load_yaml_text(evil, filename="evil.yaml")


def test_reject_duplicate_mapping_keys():
    dup_yaml = """
rules:
  - id: DUP_KEY_001
    id: DUP_KEY_002
    name: Duplicate key test
"""
    with pytest.raises(RuleLoadError, match="duplicate mapping key"):
        safe_load_yaml_text(dup_yaml, filename="dup_key.yaml")


def test_reject_excessive_yaml_aliases():
    alias_bomb = """
base: &a ["x", "x"]
l1: &b [*a, *a, *a, *a, *a]
l2: &c [*b, *b, *b, *b, *b]
l3: [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
"""
    with pytest.raises(RuleLoadError, match="alias limit"):
        safe_load_yaml_text(alias_bomb, filename="bomb.yaml", max_aliases=5)


def test_reject_excessive_yaml_nesting():
    nested = "[" * 15 + "1" + "]" * 15
    with pytest.raises(RuleLoadError, match="nesting depth"):
        safe_load_yaml_text(nested, filename="deep.yaml", max_nesting_depth=6)


def test_reject_duplicate_rule_ids_across_files():
    src = _valid_rule_yaml(id="SAME_ID_001")
    with pytest.raises(RuleSchemaError, match="Duplicate rule identifier 'SAME_ID_001'"):
        load_rules_from_sources({"a.yaml": src, "b.yaml": src})


def test_reject_oversized_rule_file():
    cfg = RuleConfig(max_rule_file_bytes=64)
    with pytest.raises(RuleLoadError, match="exceeds maximum size"):
        load_rules_from_sources({"big.yaml": _valid_rule_yaml()}, config=cfg)


def test_reject_excessive_rule_count():
    cfg = RuleConfig(max_rules_total=1)
    with pytest.raises(RuleLoadError, match="exceed maximum limit"):
        load_rules_from_sources(
            {
                "a.yaml": _valid_rule_yaml(id="CNT_001"),
                "b.yaml": _valid_rule_yaml(id="CNT_002"),
            },
            config=cfg,
        )


def test_reject_invalid_severity_and_weight():
    with pytest.raises(RuleSchemaError, match="invalid severity"):
        load_rules_from_sources({"bad.yaml": _valid_rule_yaml(severity="EXTREME")})
    with pytest.raises(RuleSchemaError, match="out of bounds"):
        load_rules_from_sources({"bad.yaml": _valid_rule_yaml(weight=31)})
    with pytest.raises(RuleSchemaError, match="weight"):
        load_rules_from_sources({"bad.yaml": _valid_rule_yaml(weight=True)})


def test_reject_invalid_operator_and_evidence_path():
    bad_op = {
        "all": [
            {
                "field": "headers.reply_to_domain_mismatch",
                "operator": "regex_eval",
                "value": ".*",
            }
        ]
    }
    with pytest.raises(RuleSchemaError, match="unsupported operator"):
        load_rules_from_sources({"bad.yaml": _valid_rule_yaml(conditions=bad_op)})

    bad_field = {
        "all": [
            {
                "field": "nonexistent.magic_field",
                "operator": "eq",
                "value": True,
            }
        ]
    }
    with pytest.raises(RuleSchemaError, match="not in the approved allowlist"):
        load_rules_from_sources({"bad.yaml": _valid_rule_yaml(conditions=bad_field)})


def test_reject_invalid_category_module_version_and_mitre():
    with pytest.raises(RuleSchemaError, match="invalid category"):
        load_rules_from_sources({"bad.yaml": _valid_rule_yaml(category="unknown")})
    with pytest.raises(RuleSchemaError, match="invalid source module"):
        load_rules_from_sources({"bad.yaml": _valid_rule_yaml(source_modules=[99])})
    with pytest.raises(RuleSchemaError, match="version"):
        load_rules_from_sources({"bad.yaml": _valid_rule_yaml(version="v1-beta")})
    with pytest.raises(RuleSchemaError, match="MITRE"):
        load_rules_from_sources({"bad.yaml": _valid_rule_yaml(mitre_attack=["INVALID"])})


def test_reject_attachment_field_without_correlate_on():
    raw = {
        "id": "ATT_BAD_001",
        "name": "Missing correlate_on",
        "description": "Attachment field used globally.",
        "category": "composite",
        "source_modules": [7, 8],
        "severity": "HIGH",
        "weight": 20,
        "enabled": True,
        "conditions": {
            "all": [{"field": "attachment.has_yara_match", "operator": "eq", "value": True}]
        },
        "evidence": ["attachment.filename"],
        "explanation": "Should fail.",
        "version": "1.0",
    }
    with pytest.raises(RuleSchemaError, match="correlate_on: attachment"):
        validate_rule_dict(raw, filename="att_bad.yaml")


def test_disabled_rule_loads_and_counts_accurately():
    inv = load_rules_from_sources({"dis.yaml": _valid_rule_yaml(id="DIS_001", enabled=False)})
    assert inv.total_rules == 1
    assert inv.enabled_rules == 0
    assert inv.disabled_rules == 1
    assert inv.rules[0].enabled is False


def test_reject_excessive_condition_nesting_and_ambiguous_group():
    deep = {"all": [{"all": [{"all": [{"all": [{"all": [{"field": "headers.hop_count", "operator": "gt", "value": 0}]}]}]}]}]}
    with pytest.raises(RuleLoadError, match="nesting"):
        load_rules_from_sources({"deep.yaml": _valid_rule_yaml(conditions=deep)})

    with pytest.raises(RuleSchemaError, match="condition nesting exceeds"):
        validate_rule_dict(
            {
                "id": "DEEP_001",
                "name": "Deep condition",
                "description": "Too deeply nested.",
                "category": "headers",
                "source_modules": [2],
                "severity": "LOW",
                "weight": 5,
                "enabled": True,
                "conditions": deep,
                "evidence": ["headers.hop_count"],
                "explanation": "Too deep.",
                "version": "1.0",
            },
            filename="deep_schema.yaml",
        )

    ambig = {
        "all": [{"field": "headers.hop_count", "operator": "gt", "value": 0}],
        "any": [{"field": "headers.hop_count", "operator": "lt", "value": 5}],
    }
    with pytest.raises(RuleSchemaError, match="both 'all' and 'any'"):
        load_rules_from_sources({"ambig.yaml": _valid_rule_yaml(conditions=ambig)})


def test_reject_invalid_condition_value_types():
    bad_gt = {"all": [{"field": "headers.hop_count", "operator": "gt", "value": "two"}]}
    with pytest.raises(RuleSchemaError, match="numeric value"):
        load_rules_from_sources({"bad.yaml": _valid_rule_yaml(conditions=bad_gt)})

    bad_in = {"all": [{"field": "authentication.spf.reported_result", "operator": "in", "value": []}]}
    with pytest.raises(RuleSchemaError, match="non-empty list"):
        load_rules_from_sources({"bad.yaml": _valid_rule_yaml(conditions=bad_in)})

    bad_exists = {"all": [{"field": "headers.from_domain", "operator": "exists", "value": "yes"}]}
    with pytest.raises(RuleSchemaError, match="boolean"):
        load_rules_from_sources({"bad.yaml": _valid_rule_yaml(conditions=bad_exists)})
