"""Data models and constants for PhishTriage Module 06 (URL Analysis)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

KNOWN_SHORTENER_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "bitly.com",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "shorturl.at",
        "cutt.ly",
        "rb.gy",
        "tiny.cc",
        "lnkd.in",
        "t.ly",
        "s.id",
        "v.gd",
        "clck.ru",
        "short.io",
        "bl.ink",
        "trib.al",
        "soo.gd",
        "x.co",
    }
)

LURE_KEYWORDS: frozenset[str] = frozenset(
    {
        "login",
        "signin",
        "sign-in",
        "verify",
        "verification",
        "password",
        "passwd",
        "reset",
        "oauth",
        "sso",
        "webmail",
        "mailbox",
        "billing",
        "invoice",
        "payment",
        "wire",
        "confirm",
        "unlock",
        "suspend",
        "security",
        "account",
        "mfa",
        "2fa",
    }
)

SUSPICIOUS_SCHEMES: frozenset[str] = frozenset(
    {"javascript", "data", "vbscript", "file"}
)


@dataclass(slots=True)
class ExtractedUrlCandidate:
    """Raw extracted URL occurrence before unwrapping and risk scoring."""

    raw_url: str
    source: str
    anchor_text: str | None = None


@dataclass(slots=True)
class UrlFindingSignal:
    """Structured Module 06 URL security finding (all URLs defanged)."""

    finding_type: str
    title: str
    description: str
    severity: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AnalyzedUrl:
    """Defanged and analyzed URL entry extracted from email text or HTML."""

    index: int
    defanged_url: str
    original_defanged_url: str
    scheme: str
    defanged_host: str | None
    host_type: str  # domain | ip_v4 | ip_v6 | none
    port: int | None = None
    path: str = ""
    sources: list[str] = field(default_factory=list)
    anchor_texts: list[str] = field(default_factory=list)
    anchor_mismatch: bool = False
    was_unwrapped: bool = False
    unwrap_depth: int = 0
    unwrap_reasons: list[str] = field(default_factory=list)
    unwrapped_chain: list[str] = field(default_factory=list)
    is_ip_host: bool = False
    is_private_ip: bool | None = None
    is_punycode: bool = False
    punycode_decoded_host: str | None = None
    has_non_ascii_host: bool = False
    is_shortener: bool = False
    has_userinfo_trap: bool = False
    has_suspicious_scheme: bool = False
    is_non_tls_http: bool = False
    matches_sender_domain: bool | None = None
    risk_flags: list[str] = field(default_factory=list)
    risk_level: str = "INFO"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class UrlAnalysisResult:
    """Top-level Module 06 URL analysis report (offline, zero network calls)."""

    analysis_mode: str = "offline"
    network_calls_made: int = 0
    total_extracted: int = 0
    unique_url_count: int = 0
    suspicious_url_count: int = 0
    anchor_mismatch_count: int = 0
    unwrapped_count: int = 0
    ip_host_count: int = 0
    punycode_count: int = 0
    shortener_count: int = 0
    urls: list[AnalyzedUrl] = field(default_factory=list)
    findings: list[UrlFindingSignal] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
