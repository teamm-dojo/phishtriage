"""Typed, JSON-ready data models and constants for PhishTriage Module 09 (Rule Engine)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

RULE_CATEGORIES: tuple[str, ...] = (
    "headers",
    "authentication",
    "urls",
    "attachments",
    "yara",
    "composite",
)

RULE_SEVERITIES: tuple[str, ...] = (
    "INFO",
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
)

SEVERITY_RANK: dict[str, int] = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

EVAL_STATES: tuple[str, ...] = (
    "MATCHED",
    "NOT_MATCHED",
    "SKIPPED",
    "INDETERMINATE",
    "ERROR",
)

SUPPORTED_OPERATORS: tuple[str, ...] = (
    "eq",
    "ne",
    "gt",
    "gte",
    "lt",
    "lte",
    "in",
    "not_in",
    "contains",
    "exists",
)

SUPPORTED_SOURCE_MODULES: frozenset[int] = frozenset({2, 5, 6, 7, 8})

TRUST_LEVELS: tuple[str, ...] = (
    "verified",
    "reported",
    "structural",
    "derived",
    "incomplete",
    "unavailable",
)

VERIFICATION_STATUSES: tuple[str, ...] = (
    "verified",
    "reported",
    "not_verified",
    "incomplete",
    "unavailable",
)

DEFAULT_MAX_RULE_FILE_BYTES = 256 * 1024
DEFAULT_MAX_RULES_TOTAL = 200
DEFAULT_MAX_NESTING_DEPTH = 4
DEFAULT_MAX_YAML_ALIASES = 20
DEFAULT_MAX_YAML_EVENTS = 5000
DEFAULT_MAX_CONDITIONS_PER_RULE = 32
DEFAULT_MAX_EVALUATION_SECONDS = 5.0
DEFAULT_MAX_EVIDENCE_LENGTH = 256
DEFAULT_MIN_WEIGHT = 0
DEFAULT_MAX_WEIGHT = 30


def default_detection_rules_dir() -> Path:
    """Return the bundled default YAML detection rules directory inside Module 09."""
    return Path(__file__).resolve().parents[2] / "rules" / "detection"


def stable_finding_id(
    *,
    rule_id: str,
    rule_version: str,
    affected_target: str,
    evidence_fingerprint: dict[str, Any],
) -> str:
    """Generate a deterministic finding ID excluding timestamps and execution durations."""
    canonical = json.dumps(
        {
            "rule_id": rule_id,
            "rule_version": rule_version,
            "affected_target": affected_target,
            "evidence": evidence_fingerprint,
        },
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        default=str,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    return f"RF-{rule_id}-{digest}"


@dataclass(frozen=True, slots=True)
class RuleConfig:
    """Server-enforced resource and safety limits for the YAML Rule Engine."""

    rules_dir: str | None = None
    max_rule_file_bytes: int = DEFAULT_MAX_RULE_FILE_BYTES
    max_rules_total: int = DEFAULT_MAX_RULES_TOTAL
    max_nesting_depth: int = DEFAULT_MAX_NESTING_DEPTH
    max_yaml_aliases: int = DEFAULT_MAX_YAML_ALIASES
    max_yaml_events: int = DEFAULT_MAX_YAML_EVENTS
    max_conditions_per_rule: int = DEFAULT_MAX_CONDITIONS_PER_RULE
    max_evaluation_seconds: float = DEFAULT_MAX_EVALUATION_SECONDS
    max_evidence_length: int = DEFAULT_MAX_EVIDENCE_LENGTH

    def __post_init__(self) -> None:
        if self.max_rule_file_bytes <= 0:
            raise ValueError("max_rule_file_bytes must be positive.")
        if self.max_rules_total <= 0:
            raise ValueError("max_rules_total must be positive.")
        if self.max_nesting_depth <= 0:
            raise ValueError("max_nesting_depth must be positive.")
        if self.max_yaml_aliases < 0:
            raise ValueError("max_yaml_aliases cannot be negative.")
        if self.max_yaml_events <= 0:
            raise ValueError("max_yaml_events must be positive.")
        if self.max_conditions_per_rule <= 0:
            raise ValueError("max_conditions_per_rule must be positive.")
        if self.max_evaluation_seconds <= 0:
            raise ValueError("max_evaluation_seconds must be positive.")
        if self.max_evidence_length <= 0:
            raise ValueError("max_evidence_length must be positive.")


@dataclass(frozen=True, slots=True)
class RuleConditionLeaf:
    """Single declarative condition comparing an approved evidence field via an operator."""

    field: str
    operator: str
    value: Any = None
    has_value: bool = True

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"field": self.field, "operator": self.operator}
        if self.has_value:
            data["value"] = self.value
        return data


@dataclass(frozen=True, slots=True)
class RuleConditionGroup:
    """Bounded logical group ('all' or 'any') of leaf conditions and nested groups."""

    combinator: str  # "all" | "any"
    items: tuple[RuleConditionLeaf | RuleConditionGroup, ...]

    def to_dict(self) -> dict[str, Any]:
        return {self.combinator: [item.to_dict() for item in self.items]}


@dataclass(frozen=True, slots=True)
class DetectionRule:
    """Validated declarative YAML detection rule."""

    id: str
    name: str
    description: str
    category: str
    source_modules: tuple[int, ...]
    severity: str
    weight: int
    enabled: bool
    conditions: RuleConditionGroup
    evidence: tuple[str, ...]
    explanation: str
    version: str
    filename: str
    mitre_attack: tuple[str, ...] = ()
    correlate_on: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "source_modules": list(self.source_modules),
            "severity": self.severity,
            "weight": self.weight,
            "enabled": self.enabled,
            "conditions": self.conditions.to_dict(),
            "evidence": list(self.evidence),
            "explanation": self.explanation,
            "version": self.version,
            "filename": self.filename,
            "mitre_attack": list(self.mitre_attack),
            "correlate_on": self.correlate_on,
        }


@dataclass(slots=True)
class RuleInventory:
    """Structured inventory of loaded and validated YAML detection rules."""

    catalog_version: str
    rules_dir: str
    total_rules: int
    enabled_rules: int
    disabled_rules: int
    categories: dict[str, int] = field(default_factory=dict)
    rules: list[DetectionRule] = field(default_factory=list)
    supported_operators: list[str] = field(default_factory=lambda: list(SUPPORTED_OPERATORS))
    loaded_at: str = ""
    errors: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "catalog_version": self.catalog_version,
            "rules_dir": self.rules_dir,
            "total_rules": self.total_rules,
            "enabled_rules": self.enabled_rules,
            "disabled_rules": self.disabled_rules,
            "categories": dict(self.categories),
            "supported_operators": list(self.supported_operators),
            "loaded_at": self.loaded_at,
            "errors": list(self.errors),
            "rules": [rule.to_dict() for rule in self.rules],
        }


@dataclass(slots=True)
class EvidenceRecord:
    """Normalized value + provenance metadata for a single evidence path."""

    path: str
    value: Any
    source_module: int
    location: str
    trust_level: str
    verification_status: str
    execution_status: str = "COMPLETED"
    target: str = "email"
    attachment_sha256: str | None = None
    backend: str | None = None
    rule_version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class RuleEvidenceItem:
    """Bounded, explainable supporting evidence item attached to a RuleFinding."""

    field: str
    value: Any
    source_module: int
    location: str
    trust_level: str
    verification_status: str
    target: str
    attachment_sha256: str | None = None
    backend: str | None = None
    rule_version: str | None = None
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class RuleFinding:
    """Structured, explainable security finding emitted by a matched detection rule."""

    finding_id: str
    rule_id: str
    rule_name: str
    description: str
    category: str
    source_modules: list[int]
    severity: str
    weight: int
    supporting_evidence: list[RuleEvidenceItem]
    analyst_explanation: str
    affected_target: str
    evidence_trust_level: str
    verification_status: str
    rule_version: str
    mitre_attack: list[str] = field(default_factory=list)
    provenance: str = "live_evaluation"
    overlap_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_storage_signal(self) -> dict[str, Any]:
        """Convert to a Module 03 findings table payload using source_module='rule_engine'."""
        return {
            "source_module": "rule_engine",
            "finding_type": "rule_match",
            "title": f"[{self.rule_id}] {self.rule_name}"[:256],
            "description": f"{self.description} {self.analyst_explanation}".strip()[:4000],
            "severity": self.severity,
            "evidence": self.to_dict(),
        }


@dataclass(slots=True)
class RuleEvaluationEntry:
    """Per-rule evaluation outcome preserving skipped/indeterminate/error states."""

    rule_id: str
    rule_name: str
    category: str
    severity: str
    weight: int
    enabled: bool
    state: str  # MATCHED | NOT_MATCHED | SKIPPED | INDETERMINATE | ERROR
    reason: str
    source_modules: list[int] = field(default_factory=list)
    matched_targets: list[str] = field(default_factory=list)
    missing_fields: list[str] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class RuleEvaluationReport:
    """Top-level report returned by RuleEngine.evaluate_email()."""

    catalog_version: str
    total_rules: int
    enabled_rules: int
    disabled_rules: int
    rules_evaluated: int
    rules_matched: int
    rules_not_matched: int
    rules_skipped: int
    rules_indeterminate: int
    rules_errored: int
    severity_breakdown: dict[str, int]
    findings: list[RuleFinding]
    evaluations: list[RuleEvaluationEntry]
    warnings: list[str]
    processing_duration_ms: float
    analyzer_availability: dict[str, Any]
    evaluation_mode: str = "offline"
    provenance: str = "live_evaluation"

    def to_dict(self) -> dict[str, Any]:
        return {
            "catalog_version": self.catalog_version,
            "total_rules": self.total_rules,
            "enabled_rules": self.enabled_rules,
            "disabled_rules": self.disabled_rules,
            "rules_evaluated": self.rules_evaluated,
            "rules_matched": self.rules_matched,
            "rules_not_matched": self.rules_not_matched,
            "rules_skipped": self.rules_skipped,
            "rules_indeterminate": self.rules_indeterminate,
            "rules_errored": self.rules_errored,
            "severity_breakdown": dict(self.severity_breakdown),
            "findings": [f.to_dict() for f in self.findings],
            "evaluations": [e.to_dict() for e in self.evaluations],
            "warnings": list(self.warnings),
            "processing_duration_ms": round(self.processing_duration_ms, 2),
            "analyzer_availability": dict(self.analyzer_availability),
            "evaluation_mode": self.evaluation_mode,
            "provenance": self.provenance,
        }

    def to_finding_signals(self) -> list[dict[str, Any]]:
        """Return Module 03 SQLite finding dicts for all matched rules."""
        return [f.to_storage_signal() for f in self.findings]
