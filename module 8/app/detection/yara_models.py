"""Typed, JSON-ready data models and constants for PhishTriage Module 08 (YARA Detection)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SCAN_TARGETS: tuple[str, ...] = (
    "headers",
    "body_text",
    "body_html",
    "attachment",
    "raw_email",
)

SCAN_STATUSES: tuple[str, ...] = (
    "MATCHED",
    "NO_MATCH",
    "TIMEOUT",
    "SKIPPED",
    "ERROR",
    "UNAVAILABLE",
)

SEVERITY_LEVELS: tuple[str, ...] = (
    "INFO",
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
)

REQUIRED_RULE_META: tuple[str, ...] = (
    "description",
    "author",
    "severity",
    "scan_target",
    "version",
    "explanation",
)

BACKEND_NATIVE_YARA = "yara-python"
BACKEND_UNAVAILABLE = "unavailable"

DEFAULT_SCAN_TIMEOUT_SECONDS = 5
DEFAULT_MAX_INPUT_BYTES = 5 * 1024 * 1024
DEFAULT_MAX_ATTACHMENTS = 20
DEFAULT_TOTAL_BUDGET_SECONDS = 15.0
DEFAULT_MAX_EVIDENCE_BYTES = 64
DEFAULT_MAX_STRINGS_PER_MATCH = 10
DEFAULT_MAX_OFFSETS_PER_STRING = 5


def default_rules_dir() -> Path:
    """Return the bundled default YARA rules directory inside Module 08."""
    return Path(__file__).resolve().parents[2] / "rules" / "yara"


@dataclass(frozen=True, slots=True)
class YaraConfig:
    """Server-enforced operational and safety limits for the YARA engine."""

    rules_dir: str | None = None
    scan_timeout_seconds: int = DEFAULT_SCAN_TIMEOUT_SECONDS
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES
    max_attachments: int = DEFAULT_MAX_ATTACHMENTS
    total_budget_seconds: float = DEFAULT_TOTAL_BUDGET_SECONDS
    max_evidence_bytes: int = DEFAULT_MAX_EVIDENCE_BYTES
    max_strings_per_match: int = DEFAULT_MAX_STRINGS_PER_MATCH
    max_offsets_per_string: int = DEFAULT_MAX_OFFSETS_PER_STRING

    def __post_init__(self) -> None:
        if self.scan_timeout_seconds <= 0:
            raise ValueError("scan_timeout_seconds must be positive.")
        if self.max_input_bytes <= 0:
            raise ValueError("max_input_bytes must be positive.")
        if self.max_attachments <= 0:
            raise ValueError("max_attachments must be positive.")
        if self.total_budget_seconds <= 0:
            raise ValueError("total_budget_seconds must be positive.")
        if self.max_evidence_bytes <= 0:
            raise ValueError("max_evidence_bytes must be positive.")
        if self.max_strings_per_match <= 0:
            raise ValueError("max_strings_per_match must be positive.")
        if self.max_offsets_per_string <= 0:
            raise ValueError("max_offsets_per_string must be positive.")


@dataclass(slots=True)
class YaraRuleMetadata:
    """Metadata inventory entry for a single compiled defensive YARA rule."""

    rule_id: str
    namespace: str
    filename: str
    scan_target: str
    description: str
    author: str
    severity: str
    version: str
    explanation: str
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class YaraRuleInventory:
    """Structured inventory of loaded/compiled YARA rules and backend health."""

    yara_available: bool
    backend: str
    yara_version: str | None
    rules_dir: str
    rule_count: int
    namespaces: list[str] = field(default_factory=list)
    rules_by_target: dict[str, int] = field(default_factory=dict)
    rules: list[YaraRuleMetadata] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    loaded_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class YaraEvidenceSnippet:
    """Bounded, safe printable evidence snippet from a single string match instance."""

    identifier: str
    offset: int
    preview: str
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class YaraMatchResult:
    """Structured detection result for a single matched YARA rule against one target."""

    status: str
    backend: str
    target_type: str
    target_id: str
    rule_id: str
    rule_namespace: str
    severity: str
    description: str
    explanation: str = ""
    rule_version: str = ""
    rule_tags: list[str] = field(default_factory=list)
    attachment_filename: str | None = None
    attachment_sha256: str | None = None
    matched_strings: list[str] = field(default_factory=list)
    match_offsets: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[YaraEvidenceSnippet] = field(default_factory=list)
    scan_duration_ms: float = 0.0
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class YaraTargetScanResult:
    """Outcome of scanning a single logical email section or attachment buffer."""

    status: str  # MATCHED | NO_MATCH | TIMEOUT | SKIPPED | ERROR | UNAVAILABLE
    backend: str
    target_type: str
    target_id: str
    attachment_filename: str | None = None
    attachment_sha256: str | None = None
    input_size_bytes: int = 0
    scan_duration_ms: float = 0.0
    matches: list[YaraMatchResult] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class YaraScanReport:
    """Top-level YARA scan report suitable for API, UI, SQLite findings, and Module 09."""

    yara_available: bool
    backend: str
    yara_version: str | None
    status: str  # MATCHED | NO_MATCH | TIMEOUT | SKIPPED | ERROR | UNAVAILABLE
    analysis_mode: str = "offline"
    executed: bool = False
    written_to_disk: bool = False
    rules_loaded: int = 0
    targets_scanned: int = 0
    targets_skipped: int = 0
    targets_timed_out: int = 0
    targets_errored: int = 0
    matched_rule_count: int = 0
    match_count: int = 0
    total_duration_ms: float = 0.0
    matches: list[YaraMatchResult] = field(default_factory=list)
    targets: list[YaraTargetScanResult] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["finding_signals"] = self.to_finding_signals()
        return data

    def to_finding_signals(self) -> list[dict[str, Any]]:
        """Return stable finding payloads ready for Module 03 SQLite and Module 09 Rule Engine."""
        signals: list[dict[str, Any]] = []
        for match in self.matches:
            target_label = (
                f"attachment '{match.attachment_filename}'"
                if match.attachment_filename
                else match.target_type
            )
            signals.append(
                {
                    "source_module": "yara_engine",
                    "finding_type": "yara_rule_match",
                    "title": f"YARA match: {match.rule_id} ({target_label})"[:256],
                    "description": (
                        f"{match.description} {match.explanation}".strip()
                    )[:4000],
                    "severity": match.severity,
                    "evidence": {
                        "backend": match.backend,
                        "status": match.status,
                        "rule_id": match.rule_id,
                        "rule_namespace": match.rule_namespace,
                        "rule_version": match.rule_version,
                        "rule_tags": list(match.rule_tags),
                        "target_type": match.target_type,
                        "target_id": match.target_id,
                        "attachment_filename": match.attachment_filename,
                        "attachment_sha256": match.attachment_sha256,
                        "matched_strings": list(match.matched_strings),
                        "match_offsets": list(match.match_offsets),
                        "evidence": [e.to_dict() for e in match.evidence],
                        "scan_duration_ms": match.scan_duration_ms,
                    },
                }
            )
        return signals
