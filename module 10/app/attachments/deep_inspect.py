"""Deep static in-memory inspection for ZIP (bomb guard), macros (oletools + fallback), PDF, and HTML."""

from __future__ import annotations

import io
import re
import zipfile
from typing import Iterable

from app.attachments.magic import detect_magic_type, extract_extension_info
from app.attachments.models import (
    DEFAULT_ZIP_MAX_DEPTH,
    DEFAULT_ZIP_MAX_ENTRIES,
    DEFAULT_ZIP_MAX_RATIO,
    DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES,
    HtmlAttachmentReport,
    MacroInspectionReport,
    PdfInspectionReport,
    RISKY_EXTENSIONS,
    ZipBombGuardReport,
    ZipEntrySummary,
)
from app.urls.defanger import defang_url
from app.urls.extractor import extract_urls_from_html

try:
    from oletools.olevba import VBA_Parser as _OletoolsVbaParser  # type: ignore[import-not-found]
except Exception:
    _OletoolsVbaParser = None

_AUTO_EXEC_KEYWORDS: tuple[str, ...] = (
    "AutoOpen",
    "AutoExec",
    "AutoClose",
    "AutoExit",
    "Auto_Open",
    "Auto_Close",
    "Document_Open",
    "DocumentOpen",
    "Workbook_Open",
    "Workbook_Activate",
    "Worksheet_Activate",
)

_SUSPICIOUS_MACRO_KEYWORDS: tuple[str, ...] = (
    "WScript.Shell",
    "Shell",
    "CreateObject",
    "GetObject",
    "PowerShell",
    "cmd.exe",
    "URLDownloadToFile",
    "Msxml2.XMLHTTP",
    "WinHttp.WinHttpRequest",
    "Environ",
    "CallByName",
    "ExecuteExcel4Macro",
    "DDEAUTO",
)

_PDF_TOKEN_MAP: tuple[tuple[str, bytes], ...] = (
    ("/JavaScript", rb"/JavaScript\b"),
    ("/JS", rb"/JS\b"),
    ("/OpenAction", rb"/OpenAction\b"),
    ("/AA", rb"/AA\b"),
    ("/Launch", rb"/Launch\b"),
    ("/EmbeddedFile", rb"/EmbeddedFiles?\b"),
    ("/AcroForm", rb"/AcroForm\b"),
    ("/XFA", rb"/XFA\b"),
    ("/URI", rb"/URI\b"),
    ("/RichMedia", rb"/RichMedia\b"),
)

_HTML_SCRIPT_RE = re.compile(rb"<\s*script\b|\bon(?:load|error|click|mouseover)\s*=", re.IGNORECASE)
_HTML_IFRAME_RE = re.compile(rb"<\s*iframe\b", re.IGNORECASE)
_HTML_FORM_RE = re.compile(rb"<\s*form\b", re.IGNORECASE)
_HTML_META_REFRESH_RE = re.compile(rb"http-equiv\s*=\s*['\"]?refresh\b", re.IGNORECASE)
_HTML_OBFUSCATION_RE = re.compile(
    rb"\b(?:eval|atob|unescape|fromCharCode|ActiveXObject|document\.write)\s*\(",
    re.IGNORECASE,
)


def inspect_zip_in_memory(
    payload: bytes,
    *,
    max_entries: int = DEFAULT_ZIP_MAX_ENTRIES,
    max_uncompressed_bytes: int = DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES,
    max_ratio: float = DEFAULT_ZIP_MAX_RATIO,
    max_depth: int = DEFAULT_ZIP_MAX_DEPTH,
    _depth: int = 0,
) -> ZipBombGuardReport:
    """Inspect a ZIP archive completely in memory with ZIP-bomb protections."""
    report = ZipBombGuardReport(
        is_zip=True,
        compressed_bytes=len(payload),
        max_depth_reached=_depth,
    )
    try:
        zf = zipfile.ZipFile(io.BytesIO(payload), "r")
    except (zipfile.BadZipFile, OSError, ValueError):
        report.valid_zip = False
        report.bomb_reasons.append("malformed_zip_header")
        return report

    with zf:
        report.valid_zip = True
        infos = zf.infolist()
        report.entry_count = len(infos)

        if len(infos) > max_entries:
            report.bomb_detected = True
            report.bomb_reasons.append(f"entry_count_exceeded:{len(infos)}>{max_entries}")

        declared_uncompressed = sum(max(0, info.file_size) for info in infos)
        report.total_uncompressed_bytes = declared_uncompressed
        ratio = (
            round(declared_uncompressed / max(len(payload), 1), 2)
            if payload
            else 0.0
        )
        report.compression_ratio = ratio

        if declared_uncompressed > max_uncompressed_bytes:
            report.bomb_detected = True
            report.bomb_reasons.append(
                f"uncompressed_size_exceeded:{declared_uncompressed}>{max_uncompressed_bytes}"
            )
        if ratio > max_ratio and declared_uncompressed > 1024 * 1024:
            report.bomb_detected = True
            report.bomb_reasons.append(f"compression_ratio_exceeded:{ratio}>{max_ratio}")

        # Inspect directory metadata first; only read bounded entries when bomb not triggered
        for info in infos[:max_entries]:
            inner_name = info.filename
            is_dir = info.is_dir()
            is_encrypted = bool(info.flag_bits & 0x1)
            flags: list[str] = []

            if is_encrypted:
                report.encrypted_entries.append(inner_name)
                flags.append("encrypted_entry")

            inner_ext, _chain, inner_double, inner_rtl = extract_extension_info(inner_name)
            if inner_double:
                flags.append("double_extension")
            if inner_rtl:
                flags.append("rtl_override")
            if inner_ext and inner_ext in RISKY_EXTENSIONS:
                report.risky_inner_files.append(inner_name)
                flags.append(f"risky_extension:{inner_ext}")

            detected_magic: str | None = None
            if (
                not report.bomb_detected
                and not is_dir
                and not is_encrypted
                and info.file_size <= min(max_uncompressed_bytes, 4 * 1024 * 1024)
            ):
                try:
                    with zf.open(info, "r") as handle:
                        inner_bytes = handle.read(4 * 1024 * 1024 + 1)
                    if len(inner_bytes) > info.file_size + 4096 and len(inner_bytes) > 1024 * 1024:
                        report.bomb_detected = True
                        report.bomb_reasons.append(f"stream_size_mismatch:{inner_name}")
                    else:
                        detected_magic, _ = detect_magic_type(inner_bytes)
                        if detected_magic in {"pe_executable", "elf_executable", "macho_executable", "lnk_shortcut"}:
                            flags.append(f"inner_executable_magic:{detected_magic}")
                            if inner_name not in report.risky_inner_files:
                                report.risky_inner_files.append(inner_name)
                        if detected_magic == "zip_archive" or (inner_ext == ".zip"):
                            report.nested_archives.append(inner_name)
                            flags.append("nested_zip")
                            if _depth + 1 > max_depth:
                                report.bomb_detected = True
                                report.bomb_reasons.append(f"max_nesting_depth_exceeded:{_depth + 1}>{max_depth}")
                            elif detected_magic in {"zip_archive", "ooxml_docx", "ooxml_xlsx", "ooxml_pptx"}:
                                nested_report = inspect_zip_in_memory(
                                    inner_bytes,
                                    max_entries=max_entries,
                                    max_uncompressed_bytes=max_uncompressed_bytes,
                                    max_ratio=max_ratio,
                                    max_depth=max_depth,
                                    _depth=_depth + 1,
                                )
                                report.max_depth_reached = max(
                                    report.max_depth_reached, nested_report.max_depth_reached
                                )
                                if nested_report.bomb_detected:
                                    report.bomb_detected = True
                                    report.bomb_reasons.extend(nested_report.bomb_reasons)
                except (RuntimeError, zipfile.BadZipFile, OSError, ValueError):
                    flags.append("unreadable_zip_entry")

            report.entries.append(
                ZipEntrySummary(
                    filename=inner_name,
                    compressed_size=max(0, info.compress_size),
                    uncompressed_size=max(0, info.file_size),
                    is_encrypted=is_encrypted,
                    is_dir=is_dir,
                    detected_magic_type=detected_magic,
                    risk_flags=flags,
                )
            )

    return report


def _scan_text_for_macro_keywords(blob: bytes) -> tuple[list[str], list[str]]:
    text_lower = blob.decode("latin-1", errors="ignore").lower()
    auto_exec = [kw for kw in _AUTO_EXEC_KEYWORDS if kw.lower() in text_lower]
    suspicious = [kw for kw in _SUSPICIOUS_MACRO_KEYWORDS if kw.lower() in text_lower]
    return auto_exec, suspicious


def inspect_macros_in_memory(
    payload: bytes,
    *,
    filename: str | None = None,
    detected_magic: str = "unknown",
) -> MacroInspectionReport:
    """Inspect Office/OLE2/OOXML attachments for VBA/XLM macros & DDE in memory.

    Uses ``oletools.olevba.VBA_Parser`` in memory when installed and supplements
    with pure-Python static OLE2/OOXML container checks so offline execution never
    touches disk or fails when optional packages are absent.
    """
    report = MacroInspectionReport(checked=True)

    # 1. Optional oletools in-memory VBA_Parser (passes data=payload, zero disk writes)
    if _OletoolsVbaParser is not None:
        report.backend = "oletools"
        try:
            vba = _OletoolsVbaParser(filename=filename or "memory.bin", data=payload)
            try:
                if vba.detect_vba_macros():
                    report.has_macros = True
                    for _fn, stream_path, _vba_fn, vba_code in vba.extract_macros():
                        if stream_path and stream_path not in report.vba_streams:
                            report.vba_streams.append(str(stream_path))
                        if vba_code:
                            auto_kw, susp_kw = _scan_text_for_macro_keywords(
                                str(vba_code).encode("utf-8", errors="replace")
                            )
                            for kw in auto_kw:
                                if kw not in report.auto_exec_triggers:
                                    report.auto_exec_triggers.append(kw)
                            for kw in susp_kw:
                                if kw not in report.suspicious_keywords:
                                    report.suspicious_keywords.append(kw)
                for kw_type, keyword, _desc in vba.analyze_macros():
                    kl = str(kw_type).lower()
                    if "autoexec" in kl and str(keyword) not in report.auto_exec_triggers:
                        report.auto_exec_triggers.append(str(keyword))
                    elif "suspicious" in kl and str(keyword) not in report.suspicious_keywords:
                        report.suspicious_keywords.append(str(keyword))
            finally:
                vba.close()
        except Exception:
            report.notes.append("oletools_fallback_to_static_scan")

    # 2. Pure-Python OOXML static inspection (word/vbaProject.bin, xl/macrosheets, DDE)
    if detected_magic in {"ooxml_docx", "ooxml_xlsx", "ooxml_pptx", "zip_archive"}:
        try:
            with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
                for name in zf.namelist()[:150]:
                    low = name.lower()
                    if "vbaproject.bin" in low or "vbadata.xml" in low:
                        report.has_macros = True
                        if name not in report.vba_streams:
                            report.vba_streams.append(name)
                        try:
                            with zf.open(name, "r") as h:
                                inner = h.read(2 * 1024 * 1024)
                            auto_kw, susp_kw = _scan_text_for_macro_keywords(inner)
                            for kw in auto_kw:
                                if kw not in report.auto_exec_triggers:
                                    report.auto_exec_triggers.append(kw)
                            for kw in susp_kw:
                                if kw not in report.suspicious_keywords:
                                    report.suspicious_keywords.append(kw)
                        except (RuntimeError, zipfile.BadZipFile, OSError):
                            pass
                    if "xl/macrosheets/" in low:
                        report.has_macros = True
                        report.xlm_macro_sheets = True
                        if name not in report.vba_streams:
                            report.vba_streams.append(name)
                    if low.endswith(".xml") and ("document.xml" in low or "workbook.xml" in low):
                        try:
                            with zf.open(name, "r") as h:
                                xml_bytes = h.read(2 * 1024 * 1024)
                            if b"DDEAUTO" in xml_bytes or b"ddeLink" in xml_bytes:
                                report.dde_detected = True
                                if "DDEAUTO" not in report.suspicious_keywords:
                                    report.suspicious_keywords.append("DDEAUTO")
                        except (RuntimeError, zipfile.BadZipFile, OSError):
                            pass
        except (zipfile.BadZipFile, OSError, ValueError):
            pass

    # 3. Pure-Python OLE2 / RTF static stream & marker inspection
    if detected_magic == "ole2_compound":
        if b"_VBA_PROJECT_CUR" in payload or b"VBA\x00" in payload or b"vbaProject" in payload:
            report.has_macros = True
            if "_VBA_PROJECT_CUR" not in report.vba_streams:
                report.vba_streams.append("_VBA_PROJECT_CUR")
        auto_kw, susp_kw = _scan_text_for_macro_keywords(payload)
        for kw in auto_kw:
            if kw not in report.auto_exec_triggers:
                report.auto_exec_triggers.append(kw)
        for kw in susp_kw:
            if kw not in report.suspicious_keywords:
                report.suspicious_keywords.append(kw)
        if report.auto_exec_triggers and not report.has_macros:
            report.has_macros = True

    if detected_magic == "rtf_document":
        if b"\\objdata" in payload or b"\\objupdate" in payload or b"DDEAUTO" in payload:
            report.dde_detected = True
            report.notes.append("rtf_embedded_object_or_dde")

    return report


def inspect_pdf_in_memory(payload: bytes) -> PdfInspectionReport:
    """Inspect a PDF attachment statically in memory for active-content tokens."""
    report = PdfInspectionReport(is_pdf=True)
    first_line = payload[:32].splitlines()[0] if payload else b""
    if first_line.startswith(b"%PDF-"):
        report.header_version = first_line.decode("ascii", errors="replace").strip()

    found: list[str] = []
    for token_name, pattern in _PDF_TOKEN_MAP:
        if re.search(pattern, payload):
            found.append(token_name)

    report.suspicious_tokens = found
    report.has_javascript = ("/JavaScript" in found) or ("/JS" in found)
    report.has_open_action = ("/OpenAction" in found) or ("/AA" in found)
    report.has_launch_action = "/Launch" in found
    report.has_embedded_files = "/EmbeddedFile" in found
    report.has_acroform = ("/AcroForm" in found) or ("/XFA" in found)
    report.has_uri_action = "/URI" in found
    return report


def inspect_html_attachment_in_memory(payload: bytes) -> HtmlAttachmentReport:
    """Inspect an HTML/SVG attachment statically in memory (all URLs defanged)."""
    report = HtmlAttachmentReport(is_html_or_svg=True)
    tokens: list[str] = []

    if _HTML_SCRIPT_RE.search(payload):
        report.has_script = True
        tokens.append("script_or_event_handler")
    if _HTML_IFRAME_RE.search(payload):
        report.has_iframe = True
        tokens.append("iframe_tag")
    if _HTML_FORM_RE.search(payload):
        report.has_form = True
        tokens.append("html_form")
    if _HTML_META_REFRESH_RE.search(payload):
        report.has_meta_refresh = True
        tokens.append("meta_refresh")
    if _HTML_OBFUSCATION_RE.search(payload):
        report.has_obfuscation = True
        tokens.append("js_obfuscation_api")

    report.suspicious_tokens = tokens
    text = payload.decode("utf-8", errors="replace")
    defanged_urls: list[str] = []
    for cand in extract_urls_from_html(text):
        d = defang_url(cand.raw_url)
        if d and d not in defanged_urls:
            defanged_urls.append(d)
    report.defanged_urls = defanged_urls[:50]
    return report
