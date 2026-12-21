"""Data models, status workflow constants, and serialization helpers for Module 03."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

CASE_STATUSES: tuple[str, ...] = (
    "NEW",
    "IN_PROGRESS",
    "UNDER_REVIEW",
    "ESCALATED",
    "CLOSED",
)

CASE_PRIORITIES: tuple[str, ...] = (
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
)

FINDING_SEVERITIES: tuple[str, ...] = (
    "INFO",
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
)

IOC_TYPES: tuple[str, ...] = (
    "IP",
    "DOMAIN",
    "URL",
    "EMAIL",
    "SHA256",
    "MD5",
)

ALLOWED_STATUS_TRANSITIONS: dict[str, frozenset[str]] = {
    "NEW": frozenset({"IN_PROGRESS", "UNDER_REVIEW", "ESCALATED", "CLOSED"}),
    "IN_PROGRESS": frozenset({"UNDER_REVIEW", "ESCALATED", "CLOSED"}),
    "UNDER_REVIEW": frozenset({"IN_PROGRESS", "ESCALATED", "CLOSED"}),
    "ESCALATED": frozenset({"IN_PROGRESS", "UNDER_REVIEW", "CLOSED"}),
    "CLOSED": frozenset({"IN_PROGRESS", "UNDER_REVIEW"}),
}

# Input length limits to guard against oversized payload abuse
MAX_TITLE_LENGTH = 256
MAX_AUTHOR_LENGTH = 100
MAX_NOTE_LENGTH = 4000
MAX_SEARCH_LENGTH = 200
MAX_FINDING_TITLE_LENGTH = 256
MAX_FINDING_DESCRIPTION_LENGTH = 4000
MAX_SOURCE_MODULE_LENGTH = 64
MAX_FINDING_TYPE_LENGTH = 64
MAX_IOC_VALUE_LENGTH = 2048
MAX_IOC_SOURCE_LENGTH = 100
MAX_METADATA_FIELD_LENGTH = 512

# Allowlisted sort fields mapped to SQL expressions
SORT_FIELD_MAP: dict[str, str] = {
    "created_at": "created_at",
    "updated_at": "updated_at",
    "priority": (
        "CASE priority "
        "WHEN 'CRITICAL' THEN 4 "
        "WHEN 'HIGH' THEN 3 "
        "WHEN 'MEDIUM' THEN 2 "
        "WHEN 'LOW' THEN 1 "
        "ELSE 0 END"
    ),
}

SORT_DIRECTIONS: frozenset[str] = frozenset({"asc", "desc"})


@dataclass(slots=True)
class CaseSummary:
    """Lightweight representation of an investigation case for list views."""

    id: int
    case_reference: str
    title: str
    subject: str | None
    sender: str | None
    recipient: str | None
    message_id: str | None
    raw_sha256: str
    status: str
    priority: str
    risk_score: float | None
    threat_class: str | None
    created_at: str
    updated_at: str
    archived_at: str | None
    is_archived: bool = field(init=False)

    def __post_init__(self) -> None:
        self.is_archived = self.archived_at is not None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CaseRecord:
    """Full persisted investigation case including parsed email JSON data."""

    id: int
    case_reference: str
    title: str
    subject: str | None
    sender: str | None
    recipient: str | None
    message_id: str | None
    raw_sha256: str
    parsed_email: dict[str, Any]
    status: str
    priority: str
    risk_score: float | None
    threat_class: str | None
    created_at: str
    updated_at: str
    archived_at: str | None
    is_archived: bool = field(init=False)

    def __post_init__(self) -> None:
        self.is_archived = self.archived_at is not None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class FindingRecord:
    """Structured analysis finding linked to a case."""

    id: int
    case_id: int
    source_module: str
    finding_type: str
    title: str
    description: str | None
    severity: str
    evidence: dict[str, Any] | list[Any] | None
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class IOCRecord:
    """Normalized indicator of compromise record."""

    id: int
    indicator_type: str
    indicator_value: str
    normalized_value: str
    first_seen_at: str
    last_seen_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CaseIOCRecord:
    """IOC joined with its association metadata for a specific case."""

    id: int
    case_id: int
    indicator_type: str
    indicator_value: str
    normalized_value: str
    source: str
    first_seen_at: str
    last_seen_at: str
    linked_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class NoteRecord:
    """Analyst investigation note linked to a case."""

    id: int
    case_id: int
    author: str
    note: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ActivityRecord:
    """Audit trail entry recording a change to a case."""

    id: int
    case_id: int
    action: str
    previous_value: str | None
    new_value: str | None
    actor: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PaginatedCases:
    """Paginated listing result for investigation cases."""

    items: list[CaseSummary]
    total: int
    page: int
    page_size: int
    total_pages: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "items": [item.to_dict() for item in self.items],
            "total": self.total,
            "page": self.page,
            "page_size": self.page_size,
            "total_pages": self.total_pages,
        }
