"""Typed, JSON-ready data models and constants for PhishTriage Module 11 (Risk Scoring)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

ENGINE_VERSION = "1.0.0"

SCORE_CATEGORIES: tuple[str, ...] = (
    "headers",
    "authentication",
    "urls",
    "attachments",
    "yara",
    "composite",
    "ioc_intelligence",
)

DEFAULT_CATEGORY_CAPS: dict[str, float] = {
    "headers": 20.0,
    "authentication": 30.0,
    "urls": 40.0,
    "attachments": 40.0,
    "yara": 20.0,
    "composite": 35.0,
    "ioc_intelligence": 25.0,
}

RISK_BANDS: tuple[str, ...] = (
    "Benign",
    "Low",
    "Suspicious",
    "High",
)

# Inclusive lower bound thresholds on the 0-100 scale
BAND_THRESHOLDS: dict[str, tuple[float, float]] = {
    "Benign": (0.0, 20.0),      # [0, 20)
    "Low": (20.0, 40.0),        # [20, 40)
    "Suspicious": (40.0, 70.0), # [40, 70)
    "High": (70.0, 100.0),      # [70, 100]
}

THREAT_CLASSES: tuple[str, ...] = (
    "benign",
    "credential_phish",
    "bec",
    "malware",
    "suspicious",
)

THREAT_CLASS_LABELS: dict[str, str] = {
    "benign": "Benign",
    "credential_phish": "Credential Phish",
    "bec": "BEC",
    "malware": "Malware",
    "suspicious": "Suspicious",
}

CONFIDENCE_LEVELS: tuple[str, ...] = (
    "low",
    "medium",
    "high",
)


def classify_risk_band(score: float) -> str:
    """Map a bounded 0-100 score deterministically into a Roadmap risk band."""
    bounded = max(0.0, min(100.0, float(score)))
    if bounded < 20.0:
        return "Benign"
    if bounded < 40.0:
        return "Low"
    if bounded < 70.0:
        return "Suspicious"
    return "High"


@dataclass(frozen=True, slots=True)
class ScoringConfig:
    """Deterministic configuration for capped additive category scoring."""

    category_caps: dict[str, float] = field(
        default_factory=lambda: dict(DEFAULT_CATEGORY_CAPS)
    )
    max_total_score: float = 100.0
    benign_upper_exclusive: float = 20.0
    low_upper_exclusive: float = 40.0
    suspicious_upper_exclusive: float = 70.0

    def __post_init__(self) -> None:
        for cat in SCORE_CATEGORIES:
            if cat not in self.category_caps:
                raise ValueError(f"Missing category cap for '{cat}'.")
            cap = float(self.category_caps[cat])
            if cap <= 0 or cap > self.max_total_score:
                raise ValueError(
                    f"Category cap for '{cat}' must be in (0, {self.max_total_score}]."
                )
        if self.max_total_score != 100.0:
            raise ValueError("max_total_score must equal 100.0.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine_version": ENGINE_VERSION,
            "categories": list(SCORE_CATEGORIES),
            "category_caps": dict(self.category_caps),
            "max_total_score": self.max_total_score,
            "risk_bands": [
                {"band": "Benign", "min": 0, "max_exclusive": 20},
                {"band": "Low", "min": 20, "max_exclusive": 40},
                {"band": "Suspicious", "min": 40, "max_exclusive": 70},
                {"band": "High", "min": 70, "max_inclusive": 100},
            ],
            "threat_classes": [
                {"id": key, "label": THREAT_CLASS_LABELS[key]}
                for key in THREAT_CLASSES
            ],
            "confidence_levels": list(CONFIDENCE_LEVELS),
        }


@dataclass(slots=True)
class ScoringContribution:
    """Single explainable scoring contribution from a Module 09 rule or Module 10 IOC signal."""

    signal_id: str
    source_module: str
    category: str
    title: str
    severity: str
    raw_weight: float
    effective_weight: float
    affected_target: str
    reason: str
    mitre_attack: list[str] = field(default_factory=list)
    overlap_note: str | None = None
    deduplicated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CategoryScore:
    """Per-category score summary showing raw sum, cap, and capped contribution."""

    category: str
    cap: float
    raw_score: float
    capped_score: float
    cap_applied: bool
    signal_count: int
    deduplicated_count: int = 0
    signal_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class RiskAssessment:
    """Complete, deterministic, explainable risk assessment produced by Module 11."""

    risk_score: float
    risk_band: str
    threat_class: str
    threat_class_label: str
    confidence_level: str
    confidence_score: float
    uncapped_total: float
    total_capped_sum: float
    overall_cap_applied: bool
    category_breakdown: dict[str, CategoryScore]
    contributions: list[ScoringContribution]
    corroborating_domains: list[str]
    corroboration_count: int
    confidence_reasons: list[str]
    threat_class_scores: dict[str, float]
    threat_class_reasons: list[str]
    analyzer_coverage: dict[str, Any]
    warnings: list[str] = field(default_factory=list)
    engine_version: str = ENGINE_VERSION
    catalog_version: str | None = None
    scoring_mode: str = "offline"
    scored_at: str = ""
    case_id: int | None = None
    case_reference: str | None = None
    persisted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_score": self.risk_score,
            "risk_band": self.risk_band,
            "threat_class": self.threat_class,
            "threat_class_label": self.threat_class_label,
            "confidence_level": self.confidence_level,
            "confidence_score": self.confidence_score,
            "uncapped_total": self.uncapped_total,
            "total_capped_sum": self.total_capped_sum,
            "overall_cap_applied": self.overall_cap_applied,
            "category_breakdown": {
                k: v.to_dict() for k, v in self.category_breakdown.items()
            },
            "contributions": [c.to_dict() for c in self.contributions],
            "corroborating_domains": list(self.corroborating_domains),
            "corroboration_count": self.corroboration_count,
            "confidence_reasons": list(self.confidence_reasons),
            "threat_class_scores": dict(self.threat_class_scores),
            "threat_class_reasons": list(self.threat_class_reasons),
            "analyzer_coverage": dict(self.analyzer_coverage),
            "warnings": list(self.warnings),
            "engine_version": self.engine_version,
            "catalog_version": self.catalog_version,
            "scoring_mode": self.scoring_mode,
            "scored_at": self.scored_at,
            "case_id": self.case_id,
            "case_reference": self.case_reference,
            "persisted": self.persisted,
        }
