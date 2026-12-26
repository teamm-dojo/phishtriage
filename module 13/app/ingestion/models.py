"""Typed data models and constants for PhishTriage Module 04 ingestion."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SOURCE_EML_FILE = "EML_FILE"
SOURCE_MBOX_FILE = "MBOX_FILE"
SOURCE_RAW_EMAIL = "RAW_EMAIL"
SOURCE_SYNTHETIC_SAMPLE = "SYNTHETIC_SAMPLE"
SOURCE_IMAP = "IMAP_SYNC"

SUPPORTED_SOURCES: tuple[str, ...] = (
    SOURCE_EML_FILE,
    SOURCE_MBOX_FILE,
    SOURCE_RAW_EMAIL,
    SOURCE_SYNTHETIC_SAMPLE,
    SOURCE_IMAP,
)

EML_EXTENSIONS: frozenset[str] = frozenset({".eml"})
MBOX_EXTENSIONS: frozenset[str] = frozenset({".mbox", ".mbx"})
ARCHIVE_EXTENSIONS: frozenset[str] = frozenset(
    {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".rar", ".7z"}
)

SAMPLE_CATEGORIES: tuple[str, ...] = (
    "benign",
    "phishing",
    "bec",
    "attachments",
    "malformed",
    "mailboxes",
)

DEFAULT_MAX_UPLOAD_MB = 16
DEFAULT_MAX_MBOX_MESSAGES = 100
DEFAULT_MAX_MESSAGE_MB = 5
DEFAULT_MAX_FILENAME_LENGTH = 255


@dataclass(frozen=True, slots=True)
class IngestionLimits:
    """Server-enforced resource limits for ingestion operations."""

    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_MB * 1024 * 1024
    max_mbox_messages: int = DEFAULT_MAX_MBOX_MESSAGES
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_MB * 1024 * 1024
    max_filename_length: int = DEFAULT_MAX_FILENAME_LENGTH

    def __post_init__(self) -> None:
        if self.max_upload_bytes <= 0:
            raise ValueError("max_upload_bytes must be positive.")
        if self.max_mbox_messages <= 0:
            raise ValueError("max_mbox_messages must be positive.")
        if self.max_message_bytes <= 0:
            raise ValueError("max_message_bytes must be positive.")
        if self.max_filename_length <= 0:
            raise ValueError("max_filename_length must be positive.")


@dataclass(slots=True)
class DuplicateInfo:
    """Duplicate detection metadata for a single ingested message."""

    in_batch: bool = False
    existing_case_references: list[str] = field(default_factory=list)

    @property
    def is_duplicate(self) -> bool:
        return self.in_batch or bool(self.existing_case_references)

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_duplicate": self.is_duplicate,
            "in_batch": self.in_batch,
            "existing_case_references": list(self.existing_case_references),
        }


@dataclass(slots=True)
class IngestedMessageResult:
    """Outcome of processing a single email message within an ingestion operation."""

    index: int
    status: str  # PARSED | SKIPPED | FAILED
    raw_sha256: str | None = None
    raw_size_bytes: int = 0
    subject: str | None = None
    sender: str | None = None
    message_id: str | None = None
    attachment_count: int = 0
    hop_count: int = 0
    sender_mismatch: bool = False
    email_auth: dict[str, Any] | None = None
    url_analysis: dict[str, Any] | None = None
    attachment_inspection: dict[str, Any] | None = None
    yara_scan: dict[str, Any] | None = None
    rule_evaluation: dict[str, Any] | None = None
    ioc_extraction: dict[str, Any] | None = None
    risk_assessment: dict[str, Any] | None = None
    escalation_plan: dict[str, Any] | None = None
    parsed_email: dict[str, Any] | None = None
    persisted: bool = False
    case_id: int | None = None
    case_reference: str | None = None
    duplicate: DuplicateInfo = field(default_factory=DuplicateInfo)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "status": self.status,
            "raw_sha256": self.raw_sha256,
            "raw_size_bytes": self.raw_size_bytes,
            "subject": self.subject,
            "sender": self.sender,
            "message_id": self.message_id,
            "attachment_count": self.attachment_count,
            "hop_count": self.hop_count,
            "sender_mismatch": self.sender_mismatch,
            "email_auth": self.email_auth,
            "url_analysis": self.url_analysis,
            "attachment_inspection": self.attachment_inspection,
            "yara_scan": self.yara_scan,
            "rule_evaluation": self.rule_evaluation,
            "ioc_extraction": self.ioc_extraction,
            "risk_assessment": self.risk_assessment,
            "escalation_plan": self.escalation_plan,
            "parsed_email": self.parsed_email,
            "persisted": self.persisted,
            "case_id": self.case_id,
            "case_reference": self.case_reference,
            "duplicate": self.duplicate.to_dict(),
            "warnings": list(self.warnings),
            "error": self.error,
        }


@dataclass(slots=True)
class IngestionBatchResult:
    """Aggregated summary returned by all Module 04 ingestion operations."""

    batch_id: str
    source_type: str
    source_name: str
    total_discovered: int | None
    processed_count: int
    parsed_count: int
    persisted_count: int
    failed_count: int
    skipped_count: int
    duplicate_count: int
    truncated: bool
    duration_ms: float
    warnings: list[str] = field(default_factory=list)
    items: list[IngestedMessageResult] = field(default_factory=list)

    @property
    def success(self) -> bool:
        return self.parsed_count > 0 or (self.skipped_count > 0 and self.failed_count == 0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "batch_id": self.batch_id,
            "source_type": self.source_type,
            "source_name": self.source_name,
            "total_discovered": self.total_discovered,
            "processed_count": self.processed_count,
            "parsed_count": self.parsed_count,
            "persisted_count": self.persisted_count,
            "failed_count": self.failed_count,
            "skipped_count": self.skipped_count,
            "duplicate_count": self.duplicate_count,
            "truncated": self.truncated,
            "duration_ms": round(self.duration_ms, 2),
            "warnings": list(self.warnings),
            "items": [item.to_dict() for item in self.items],
        }


@dataclass(frozen=True, slots=True)
class SampleDescriptor:
    """Allowlisted metadata entry describing a synthetic email or mailbox sample."""

    id: str
    name: str
    category: str
    description: str
    filename: str
    source_type: str
    expected_observations: tuple[str, ...]
    level: str
    synthetic: bool = True

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["expected_observations"] = list(self.expected_observations)
        return data
