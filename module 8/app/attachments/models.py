"""Data models and constants for PhishTriage Module 07 (Attachment Inspection)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

RISKY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".dll",
        ".scr",
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".psd1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".hta",
        ".lnk",
        ".iso",
        ".img",
        ".vhd",
        ".vhdx",
        ".msi",
        ".msp",
        ".mst",
        ".jar",
        ".com",
        ".pif",
        ".cpl",
        ".reg",
        ".chm",
        ".scf",
        ".inf",
        ".docm",
        ".xlsm",
        ".pptm",
        ".dotm",
        ".xltm",
        ".potm",
        ".xlam",
        ".ppam",
        ".xlsb",
        ".iqy",
        ".slk",
        ".svg",
        ".html",
        ".htm",
        ".mht",
        ".mhtml",
    }
)

EXECUTABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".dll",
        ".scr",
        ".com",
        ".pif",
        ".cpl",
        ".msi",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".hta",
        ".lnk",
        ".jar",
        ".iso",
        ".img",
        ".reg",
        ".chm",
    }
)

MACRO_ENABLED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".docm",
        ".xlsm",
        ".pptm",
        ".dotm",
        ".xltm",
        ".potm",
        ".xlam",
        ".ppam",
        ".doc",
        ".xls",
        ".ppt",
        ".xlsb",
    }
)

ARCHIVE_EXTENSIONS: frozenset[str] = frozenset(
    {".zip", ".rar", ".7z", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".cab"}
)

BENIGN_DECOY_EXTENSIONS: frozenset[str] = frozenset(
    {".pdf", ".txt", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".gif", ".csv", ".rtf"}
)

DEFAULT_ZIP_MAX_ENTRIES = 100
DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES = 20 * 1024 * 1024
DEFAULT_ZIP_MAX_RATIO = 100.0
DEFAULT_ZIP_MAX_DEPTH = 2


@dataclass(slots=True)
class AttachmentFindingSignal:
    """Structured Module 07 finding persisted under source_module='attachment_inspector'."""

    finding_type: str
    title: str
    description: str
    severity: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ZipEntrySummary:
    """Metadata summary for a single entry inside an in-memory ZIP archive."""

    filename: str
    compressed_size: int
    uncompressed_size: int
    is_encrypted: bool = False
    is_dir: bool = False
    detected_magic_type: str | None = None
    risk_flags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ZipBombGuardReport:
    """In-memory ZIP structure and bomb-guard inspection report."""

    is_zip: bool = False
    valid_zip: bool = False
    entry_count: int = 0
    compressed_bytes: int = 0
    total_uncompressed_bytes: int = 0
    compression_ratio: float = 0.0
    max_depth_reached: int = 0
    bomb_detected: bool = False
    bomb_reasons: list[str] = field(default_factory=list)
    encrypted_entries: list[str] = field(default_factory=list)
    risky_inner_files: list[str] = field(default_factory=list)
    nested_archives: list[str] = field(default_factory=list)
    entries: list[ZipEntrySummary] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MacroInspectionReport:
    """Static in-memory Office macro / OLE / OOXML inspection report."""

    backend: str = "static_ole_ooxml"
    checked: bool = False
    has_macros: bool = False
    dde_detected: bool = False
    xlm_macro_sheets: bool = False
    vba_streams: list[str] = field(default_factory=list)
    auto_exec_triggers: list[str] = field(default_factory=list)
    suspicious_keywords: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PdfInspectionReport:
    """Static in-memory PDF structure and active-content token inspection."""

    is_pdf: bool = False
    header_version: str | None = None
    has_javascript: bool = False
    has_open_action: bool = False
    has_launch_action: bool = False
    has_embedded_files: bool = False
    has_acroform: bool = False
    has_uri_action: bool = False
    suspicious_tokens: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class HtmlAttachmentReport:
    """Static in-memory HTML/SVG attachment inspection (URLs defanged)."""

    is_html_or_svg: bool = False
    has_script: bool = False
    has_iframe: bool = False
    has_form: bool = False
    has_meta_refresh: bool = False
    has_obfuscation: bool = False
    suspicious_tokens: list[str] = field(default_factory=list)
    defanged_urls: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class InspectedAttachment:
    """Complete static inspection result for a single attachment."""

    index: int
    filename: str | None
    declared_content_type: str
    declared_extension: str | None
    extension_chain: list[str] = field(default_factory=list)
    has_double_extension: bool = False
    has_rtl_override: bool = False
    is_risky_extension: bool = False
    detected_magic_type: str = "unknown"
    detected_extensions: list[str] = field(default_factory=list)
    magic_vs_extension_mismatch: bool = False
    declared_mime_mismatch: bool = False
    size: int = 0
    sha256: str = ""
    md5: str = ""
    entropy: float = 0.0
    is_inline: bool = False
    is_nested_message: bool = False
    inspected_from_bytes: bool = True
    zip_report: ZipBombGuardReport | None = None
    macro_report: MacroInspectionReport | None = None
    pdf_report: PdfInspectionReport | None = None
    html_report: HtmlAttachmentReport | None = None
    risk_flags: list[str] = field(default_factory=list)
    risk_level: str = "INFO"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AttachmentInspectionResult:
    """Top-level Module 07 attachment inspection report (in-memory, zero execution)."""

    analysis_mode: str = "offline"
    executed: bool = False
    written_to_disk: bool = False
    attachment_count: int = 0
    suspicious_count: int = 0
    mismatch_count: int = 0
    double_extension_count: int = 0
    macro_count: int = 0
    zip_bomb_count: int = 0
    attachments: list[InspectedAttachment] = field(default_factory=list)
    findings: list[AttachmentFindingSignal] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
