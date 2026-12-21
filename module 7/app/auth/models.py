"""Data models and constants for PhishTriage Module 05 (Email Authentication)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

AUTH_RESULT_VALUES: tuple[str, ...] = (
    "pass",
    "fail",
    "softfail",
    "neutral",
    "none",
    "temperror",
    "permerror",
    "policy",
    "missing",
    "unknown",
)

ALIGNMENT_STATUSES: tuple[str, ...] = (
    "aligned",
    "mismatch",
    "unverified",
    "missing",
)

ANALYSIS_MODES: tuple[str, ...] = (
    "offline",
    "dns_assisted",
)

VERIFICATION_STATUSES: tuple[str, ...] = (
    "not_verified",
    "dns_policy_checked",
)


@dataclass(slots=True)
class AuthMethodEntry:
    """Single authentication mechanism entry parsed from an Authentication-Results header."""

    method: str
    result: str
    authserv_id: str | None = None
    reason: str | None = None
    properties: dict[str, str] = field(default_factory=dict)
    raw_clause: str = ""
    header_index: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ReceivedSpfEntry:
    """Parsed RFC 7208 Received-SPF header metadata."""

    result: str
    comment: str | None = None
    client_ip: str | None = None
    envelope_from: str | None = None
    envelope_domain: str | None = None
    helo: str | None = None
    receiver: str | None = None
    mechanism: str | None = None
    identity: str | None = None
    raw: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DkimSignatureInfo:
    """Structural inspection of a DKIM-Signature header (not cryptographic verification)."""

    version: str | None = None
    algorithm: str | None = None
    signing_domain: str | None = None
    selector: str | None = None
    canonicalization: str | None = None
    signed_headers: list[str] = field(default_factory=list)
    body_hash: str | None = None
    signature_present: bool = False
    identity: str | None = None
    timestamp: int | None = None
    expiration: int | None = None
    structural_valid: bool = False
    structural_issues: list[str] = field(default_factory=list)
    dns_public_key_present: bool | None = None
    dns_key_record: str | None = None
    cryptographic_verified: bool = False
    raw: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SpfEvidence:
    """Consolidated SPF authentication evidence."""

    reported_result: str = "missing"
    raw_result: str | None = None
    source_header: str | None = None
    authenticated_domain: str | None = None
    envelope_from: str | None = None
    client_ip: str | None = None
    helo_domain: str | None = None
    mechanism: str | None = None
    reason: str | None = None
    dns_record: str | None = None
    dns_policy_note: str | None = None
    independent_verification: bool = False
    verification_note: str = (
        "Reported from email headers only; not independently verified."
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DkimEvidence:
    """Consolidated DKIM authentication evidence."""

    reported_result: str = "missing"
    source_header: str | None = None
    signing_domains: list[str] = field(default_factory=list)
    selectors: list[str] = field(default_factory=list)
    signature_count: int = 0
    signatures: list[DkimSignatureInfo] = field(default_factory=list)
    independent_verification: bool = False
    verification_note: str = (
        "Structural DKIM inspection and reported headers only; not cryptographically verified."
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DmarcEvidence:
    """Consolidated DMARC authentication and alignment evidence."""

    reported_result: str = "missing"
    source_header: str | None = None
    header_from_domain: str | None = None
    policy: str | None = None
    subdomain_policy: str | None = None
    disposition: str | None = None
    spf_aligned: bool | None = None
    dkim_aligned: bool | None = None
    alignment_status: str = "missing"
    alignment_details: str = ""
    dns_record: str | None = None
    independent_verification: bool = False
    verification_note: str = (
        "DMARC alignment evaluated from parsed header evidence; reported DMARC result is not independently verified."
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AuthFindingSignal:
    """Security finding produced by Module 05 for display and SQLite persistence."""

    finding_type: str
    title: str
    description: str
    severity: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AuthAnalysisResult:
    """Top-level Module 05 email authentication analysis report."""

    analysis_mode: str
    independent_verification: bool
    verification_status: str
    visible_from_domain: str | None
    envelope_from_domain: str | None
    spf: SpfEvidence
    dkim: DkimEvidence
    dmarc: DmarcEvidence
    domain_alignment: str
    authentication_results_count: int = 0
    received_spf_count: int = 0
    auth_serv_ids: list[str] = field(default_factory=list)
    header_trust_warnings: list[str] = field(default_factory=list)
    findings: list[AuthFindingSignal] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
