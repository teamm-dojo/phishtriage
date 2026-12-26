"""Typed, JSON-ready data models and constants for PhishTriage Module 12 (SOC Escalation)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

ADVISOR_VERSION = "1.0.0"

SOC_TIERS: tuple[str, ...] = (
    "TIER_1_CLOSE",
    "TIER_1_MONITOR",
    "TIER_2_IR",
    "TIER_3_CSIRT",
)

SOC_TIER_LABELS: dict[str, str] = {
    "TIER_1_CLOSE": "Tier 1 · Close / Log",
    "TIER_1_MONITOR": "Tier 1 · Triage & Monitor",
    "TIER_2_IR": "Tier 2 · Incident Response",
    "TIER_3_CSIRT": "Tier 3 · CSIRT Escalation",
}

SOC_TIER_SLAS: dict[str, str] = {
    "TIER_1_CLOSE": "Standard closure (no escalation required)",
    "TIER_1_MONITOR": "4 hours (Tier 1 analyst review)",
    "TIER_2_IR": "30 minutes (Tier 2 containment & scope check)",
    "TIER_3_CSIRT": "Immediate / 15 minutes (CSIRT containment & threat hunt)",
}

ACTION_PRIORITIES: tuple[str, ...] = ("P1", "P2", "P3")

PRIORITY_ORDER: dict[str, int] = {"P1": 0, "P2": 1, "P3": 2}

CONTROL_PLANES: tuple[str, ...] = (
    "gateway",
    "proxy",
    "edr",
    "iam",
    "soc",
)

CONTROL_PLANE_LABELS: dict[str, str] = {
    "gateway": "Email Gateway",
    "proxy": "Web Proxy / DNS",
    "edr": "EDR / Endpoint",
    "iam": "IAM / Identity",
    "soc": "SOC Operations",
}

CONTROL_PLANE_ORDER: dict[str, int] = {
    "gateway": 0,
    "proxy": 1,
    "edr": 2,
    "iam": 3,
    "soc": 4,
}


@dataclass(slots=True)
class IOCContainmentTarget:
    """IOC-specific containment recommendation with guaranteed defanged presentation."""

    ioc_id: str
    indicator_type: str
    defanged_value: str
    control_plane: str
    control_plane_label: str
    priority: str
    recommended_action: str
    feed_match_status: str = "no_match"
    distinct_case_count: int = 1
    significance: str = "informational"
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ExcludedIndicatorNote:
    """Internal/common indicator explicitly excluded from automated blocklists."""

    ioc_id: str
    indicator_type: str
    defanged_value: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ContainmentAction:
    """Prioritized (P1-P3) containment or response step mapped to a SOC control plane."""

    action_id: str
    priority: str  # P1 | P2 | P3
    control_plane: str  # gateway | proxy | edr | iam | soc
    control_plane_label: str
    title: str
    instruction: str
    target_iocs: list[str] = field(default_factory=list)
    rationale: str = ""
    automated_safe: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class UserAdvisoryDraft:
    """Safe, defanged end-user communication template."""

    audience: str
    send_recommended: bool
    subject: str
    body: str
    safety_reminders: list[str] = field(default_factory=list)
    defanged_indicators: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class EscalationPlan:
    """Complete Module 12 SOC escalation & containment playbook."""

    soc_tier: str
    soc_tier_label: str
    sla_target: str
    recommended_case_status: str
    recommended_case_priority: str
    risk_score: float
    risk_band: str
    threat_class: str
    threat_class_label: str
    confidence_level: str
    escalation_reasons: list[str]
    action_items: list[ContainmentAction]
    containment_targets: list[IOCContainmentTarget]
    excluded_iocs: list[ExcludedIndicatorNote]
    actions_by_priority: dict[str, int]
    actions_by_control_plane: dict[str, int]
    user_advisory: UserAdvisoryDraft
    all_iocs_defanged: bool = True
    advisor_mode: str = "offline"
    advisor_version: str = ADVISOR_VERSION
    generated_at: str = ""
    case_id: int | None = None
    case_reference: str | None = None
    persisted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "soc_tier": self.soc_tier,
            "soc_tier_label": self.soc_tier_label,
            "sla_target": self.sla_target,
            "recommended_case_status": self.recommended_case_status,
            "recommended_case_priority": self.recommended_case_priority,
            "risk_score": self.risk_score,
            "risk_band": self.risk_band,
            "threat_class": self.threat_class,
            "threat_class_label": self.threat_class_label,
            "confidence_level": self.confidence_level,
            "escalation_reasons": list(self.escalation_reasons),
            "action_items": [a.to_dict() for a in self.action_items],
            "containment_targets": [t.to_dict() for t in self.containment_targets],
            "excluded_iocs": [e.to_dict() for e in self.excluded_iocs],
            "actions_by_priority": dict(self.actions_by_priority),
            "actions_by_control_plane": dict(self.actions_by_control_plane),
            "user_advisory": self.user_advisory.to_dict(),
            "all_iocs_defanged": self.all_iocs_defanged,
            "advisor_mode": self.advisor_mode,
            "advisor_version": self.advisor_version,
            "generated_at": self.generated_at,
            "case_id": self.case_id,
            "case_reference": self.case_reference,
            "persisted": self.persisted,
        }


def get_escalation_config_dict() -> dict[str, Any]:
    """Return read-only Module 12 configuration metadata."""
    return {
        "advisor_version": ADVISOR_VERSION,
        "soc_tiers": [
            {
                "id": t,
                "label": SOC_TIER_LABELS[t],
                "sla": SOC_TIER_SLAS[t],
            }
            for t in SOC_TIERS
        ],
        "priorities": list(ACTION_PRIORITIES),
        "control_planes": [
            {"id": cp, "label": CONTROL_PLANE_LABELS[cp]}
            for cp in CONTROL_PLANES
        ],
    }
