"""Typed models and domain registry for PhishTriage Module 13 reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SUPPORTED_REPORT_FORMATS: tuple[str, ...] = ("json", "markdown", "html")

# Canonical 10 triage domains required across the Module 13 multi-panel workbench
# and exportable case reports (Acceptance: "All 10 domains viewable").
REPORT_DOMAINS: tuple[dict[str, str], ...] = (
    {
        "key": "parser",
        "module": "M02",
        "label": "Email Parser & Headers",
        "short_label": "Parser",
        "description": "Envelope, RFC 5322 headers, delivery hops, and MIME body structure.",
    },
    {
        "key": "auth",
        "module": "M05",
        "label": "Email Authentication",
        "short_label": "Auth",
        "description": "SPF, DKIM, DMARC, and From/Return-Path/Reply-To alignment verdicts.",
    },
    {
        "key": "urls",
        "module": "M06",
        "label": "URL Analysis",
        "short_label": "URLs",
        "description": "Defanged URL extraction, wrapper unrolling, and URL risk signals.",
    },
    {
        "key": "attachments",
        "module": "M07",
        "label": "Attachment Inspection",
        "short_label": "Attachments",
        "description": "Static in-memory magic bytes, entropy, macro, and archive safety signals.",
    },
    {
        "key": "yara",
        "module": "M08",
        "label": "YARA Detection",
        "short_label": "YARA",
        "description": "Offline YARA signature scan state and rule match metadata.",
    },
    {
        "key": "rules",
        "module": "M09",
        "label": "Detection Rules",
        "short_label": "Rules",
        "description": "Explainable YAML detection rules triggered across email evidence.",
    },
    {
        "key": "iocs",
        "module": "M10",
        "label": "IOC Intelligence & Correlation",
        "short_label": "IOCs",
        "description": "Defanged IOC inventory, local threat-feed matches, and cross-case links.",
    },
    {
        "key": "scoring",
        "module": "M11",
        "label": "Risk Scoring",
        "short_label": "Risk Score",
        "description": "Deterministic 0-100 composite risk score, band, threat class, and drivers.",
    },
    {
        "key": "escalation",
        "module": "M12",
        "label": "SOC Escalation & Containment",
        "short_label": "Escalation",
        "description": "Tier assignment, P1-P3 control-plane actions, and defanged user advisory.",
    },
    {
        "key": "workflow",
        "module": "M03",
        "label": "Notes & Investigation Workflow",
        "short_label": "Notes & History",
        "description": "Case status transitions, priority, analyst notes, and audit trail.",
    },
)

REPORT_DOMAIN_KEYS: tuple[str, ...] = tuple(item["key"] for item in REPORT_DOMAINS)


@dataclass(slots=True)
class CaseReport:
    """Normalized, defanged 10-domain investigation report for a single case."""

    report_version: str
    generated_at: str
    case: dict[str, Any]
    domains_included: list[str]
    domain_catalog: list[dict[str, str]]
    security_notices: list[str]
    domains: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_version": self.report_version,
            "generated_at": self.generated_at,
            "case": self.case,
            "domains_included": list(self.domains_included),
            "domain_catalog": [dict(d) for d in self.domain_catalog],
            "security_notices": list(self.security_notices),
            "domains": self.domains,
        }
