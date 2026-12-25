"""Typed, JSON-ready data models and constants for Module 10 (IOC Engine)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

IOC_TYPES: tuple[str, ...] = (
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "email",
    "md5",
    "sha1",
    "sha256",
)

IOC_TYPE_SET: frozenset[str] = frozenset(IOC_TYPES)

CLASSIFICATIONS: tuple[str, ...] = (
    "observed",
    "suspicious",
    "feed_listed",
    "unknown",
    "benign",
    "phishing",
    "credential_phishing",
    "malware",
    "spam",
    "c2",
    "impersonation",
    "redirect",
)

CLASSIFICATION_SET: frozenset[str] = frozenset(CLASSIFICATIONS)

SIGNIFICANCE_LEVELS: tuple[str, ...] = (
    "informational",
    "weak",
    "moderate",
    "strong",
)

FEED_MATCH_STATUSES: tuple[str, ...] = (
    "matched",
    "no_match",
    "feed_unavailable",
    "expired_match",
    "conflicting_match",
)

TRUST_LEVELS: tuple[str, ...] = (
    "verified",
    "reported",
    "structural",
    "derived",
    "historical",
    "incomplete",
    "unavailable",
    "untrusted",
)

# Common public email/cloud/infrastructure providers whose bare domains produce
# high false-positive rates if treated as high-significance campaign indicators.
COMMON_INFRASTRUCTURE_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "yahoo.com",
        "ymail.com",
        "icloud.com",
        "me.com",
        "aol.com",
        "protonmail.com",
        "proton.me",
        "zoho.com",
        "gmx.com",
        "mail.com",
        "yandex.com",
        "google.com",
        "microsoft.com",
        "apple.com",
        "amazonaws.com",
        "cloudflare.com",
        "office365.com",
        "protection.outlook.com",
        "sendgrid.net",
        "mailgun.org",
    }
)

# Operational safety bounds
DEFAULT_MAX_FEED_FILE_BYTES = 5 * 1024 * 1024  # 5 MB
DEFAULT_MAX_FEED_RECORDS = 10_000
DEFAULT_MAX_JSON_DEPTH = 6
DEFAULT_MAX_INDICATOR_LENGTH = 2048
DEFAULT_MAX_TAG_LENGTH = 64
DEFAULT_MAX_TAGS_PER_INDICATOR = 20
DEFAULT_MAX_DESCRIPTION_LENGTH = 512
DEFAULT_MAX_FEED_NAME_LENGTH = 128
DEFAULT_MAX_FEED_VERSION_LENGTH = 64
DEFAULT_MAX_SEARCH_LENGTH = 200
DEFAULT_MAX_PAGE_SIZE = 100
DEFAULT_PAGE_SIZE = 20

IOC_SORT_FIELD_MAP: dict[str, str] = {
    "last_seen_at": "r.last_seen_at",
    "first_seen_at": "r.first_seen_at",
    "distinct_case_count": "distinct_case_count",
    "occurrence_count": "occurrence_count",
    "indicator_type": "r.indicator_type",
    "canonical_value": "r.canonical_value",
    "classification": "r.classification",
}

IOC_SORT_DIRECTIONS: frozenset[str] = frozenset({"asc", "desc"})


def default_feeds_dir() -> Path:
    """Return the bundled offline synthetic threat feeds directory."""
    return Path(__file__).resolve().parents[2] / "feeds" / "samples"


def stable_ioc_id(indicator_type: str, canonical_value: str) -> str:
    """Return a deterministic IOC identifier derived solely from type and canonical value.

    Timestamps are intentionally excluded so repeated observations across cases
    always resolve to the same registry identity.
    """
    payload = json.dumps(
        {"type": indicator_type.strip().lower(), "value": canonical_value},
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]
    return f"IOC-{indicator_type.strip().upper()}-{digest}"


def stable_occurrence_id(
    *,
    ioc_id: str,
    case_id: int | None,
    source_module: str,
    source_analyzer: str,
    evidence_location: str,
    target_id: str | None = None,
    related_finding_id: str | None = None,
) -> str:
    """Return a deterministic observation identity excluding timestamps.

    Ensures retries and repeated case indexing do not duplicate identical observations
    while preserving distinct observations from different modules or evidence locations.
    """
    payload = json.dumps(
        {
            "ioc_id": ioc_id,
            "case_id": case_id,
            "source_module": source_module,
            "source_analyzer": source_analyzer,
            "evidence_location": evidence_location,
            "target_id": target_id or "",
            "related_finding_id": related_finding_id or "",
        },
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]
    return f"OCC-{digest}"


@dataclass(slots=True)
class NormalizedIndicator:
    """Canonicalized and safely defanged representation of a validated indicator."""

    ioc_id: str
    indicator_type: str
    canonical_value: str
    display_value: str
    original_value: str
    ip_classification: str | None = None
    is_internal_or_special: bool = False
    is_common_infrastructure: bool = False
    unicode_form: str | None = None
    ascii_form: str | None = None
    redacted: bool = False
    tags: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class IOCObservation:
    """Single extracted indicator observation with full provenance prior to persistence."""

    occurrence_id: str
    ioc_id: str
    indicator_type: str
    canonical_value: str
    display_value: str
    original_value: str
    source_module: str
    source_analyzer: str
    evidence_location: str
    target_id: str | None = None
    related_finding_id: str | None = None
    observed_at: str = ""
    provenance: str = "live_extraction"
    trust_level: str = "reported"
    verification_status: str = "not_verified"
    classification: str = "observed"
    ip_classification: str | None = None
    is_internal_or_special: bool = False
    is_common_infrastructure: bool = False
    tags: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    overlap_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class IOCOccurrenceRecord:
    """Persisted observation record linked to an IOC and optionally a case."""

    occurrence_id: str
    ioc_id: str
    case_id: int | None
    case_reference: str | None
    source_module: str
    source_analyzer: str
    evidence_location: str
    target_id: str | None
    related_finding_id: str | None
    observed_at: str
    provenance: str
    trust_level: str
    verification_status: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class FeedMatchEntry:
    """Single threat intelligence feed match preserving source attribution."""

    feed_id: int
    feed_name: str
    feed_version: str
    classification: str
    confidence: int | None
    tags: list[str]
    imported_at: str
    expires_at: str | None
    is_expired: bool
    description: str | None = None
    provenance_note: str = (
        "Claim supplied by local offline feed; not independently verified."
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class IOCRecord:
    """Aggregated IOC intelligence record returned by APIs and future Module 11."""

    ioc_id: str
    indicator_type: str
    canonical_value: str
    display_value: str
    original_value: str
    first_seen_at: str
    last_seen_at: str
    distinct_case_count: int
    occurrence_count: int
    source_modules: list[str]
    source_locations: list[str]
    classification: str
    verification_status: str
    trust_level: str
    confidence: int | None = None
    ip_classification: str | None = None
    is_internal_or_special: bool = False
    is_common_infrastructure: bool = False
    feed_match_status: str = "no_match"
    feed_matches: list[FeedMatchEntry] = field(default_factory=list)
    significance: str = "informational"
    significance_reason: str = ""
    tags: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    related_finding_ids: list[str] = field(default_factory=list)
    overlapping_evidence: list[str] = field(default_factory=list)
    # Explicit Module 11 boundary fields (never scored here)
    risk_score: float | None = None
    threat_class: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


@dataclass(slots=True)
class FeedRecord:
    """Persisted offline threat intelligence feed metadata."""

    id: int
    feed_key: str
    name: str
    version: str
    source_type: str
    source_name: str
    description: str | None
    indicator_count: int
    imported_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class FeedImportSummary:
    """Actionable summary of an offline JSON or CSV threat feed import."""

    status: str  # COMPLETED | PARTIAL | FAILED | ROLLED_BACK
    feed_id: int | None
    feed_name: str
    feed_version: str
    source_type: str
    source_name: str
    import_mode: str  # strict | partial
    records_received: int = 0
    valid_records: int = 0
    invalid_records: int = 0
    inserted_indicators: int = 0
    updated_indicators: int = 0
    duplicate_records: int = 0
    expired_records: int = 0
    warnings: list[str] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    imported_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class IOCExtractionReport:
    """Top-level output of IOCExtractor.extract_from_email()."""

    mode: str = "offline"
    provenance: str = "live_extraction"
    total_observations: int = 0
    unique_indicator_count: int = 0
    counts_by_type: dict[str, int] = field(default_factory=dict)
    indicators: list[NormalizedIndicator] = field(default_factory=list)
    observations: list[IOCObservation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # Explicit Module 11 boundary fields
    risk_score: float | None = None
    threat_class: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PaginatedIOCs:
    """Paginated IOC registry query response."""

    items: list[dict[str, Any]]
    total: int
    page: int
    page_size: int
    total_pages: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
