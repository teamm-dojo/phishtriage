"""Data models and exceptions for the PhishTriage email parser."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


class EmailParseError(ValueError):
    """Raised when raw email input is missing, empty, or cannot be parsed."""


@dataclass(slots=True)
class EmailAddress:
    """Structured representation of a parsed RFC 5322 email address."""

    display_name: str | None
    address: str
    domain: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class EmailHeaders:
    """Extracted and normalized header metadata."""

    subject: str | None = None
    sender: EmailAddress | None = None
    envelope_sender: EmailAddress | None = None
    reply_to: list[EmailAddress] = field(default_factory=list)
    return_path: EmailAddress | None = None
    to: list[EmailAddress] = field(default_factory=list)
    cc: list[EmailAddress] = field(default_factory=list)
    bcc: list[EmailAddress] = field(default_factory=list)
    date_raw: str | None = None
    date_utc: str | None = None
    message_id: str | None = None
    in_reply_to: str | None = None
    references: list[str] = field(default_factory=list)
    mime_version: str | None = None
    x_mailer: str | None = None
    user_agent: str | None = None
    authentication_results: list[str] = field(default_factory=list)
    sender_mismatch: bool = False
    mismatch_reasons: list[str] = field(default_factory=list)
    unfolded_headers: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class BodyPart:
    """A single decoded text or HTML body part from the MIME tree."""

    content_type: str
    charset: str | None
    size: int
    content: str
    content_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class EmailBody:
    """Aggregated body content extracted from the email."""

    plain_text: str | None = None
    html: str | None = None
    parts: list[BodyPart] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class EmailAttachment:
    """Metadata and cryptographic digests for an email attachment or inline file."""

    filename: str | None
    content_type: str
    content_disposition: str
    size: int
    sha256: str
    md5: str
    content_id: str | None = None
    is_inline: bool = False
    is_nested_message: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ReceivedHop:
    """Single relay hop parsed from a Received header."""

    hop_index: int
    raw: str
    from_host: str | None = None
    from_ip: str | None = None
    helo: str | None = None
    by_host: str | None = None
    by_ip: str | None = None
    protocol: str | None = None
    id_value: str | None = None
    for_address: str | None = None
    timestamp_raw: str | None = None
    timestamp_utc: str | None = None
    delay_seconds: float | None = None
    is_private_source: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DeliveryPath:
    """Full chronological relay path reconstructed from Received headers."""

    hops: list[ReceivedHop] = field(default_factory=list)
    hop_count: int = 0
    origin_ip: str | None = None
    origin_host: str | None = None
    total_transit_seconds: float | None = None
    anomalies: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ParsedEmail:
    """Top-level parsed representation of a raw RFC 5322 / MIME email."""

    headers: EmailHeaders
    body: EmailBody
    attachments: list[EmailAttachment]
    delivery_path: DeliveryPath
    raw_size_bytes: int
    is_multipart: bool
    content_type: str
    raw_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
