"""Static magic-byte, filename extension, MIME, and entropy inspection (in memory)."""

from __future__ import annotations

import io
import math
import re
import zipfile
from collections import Counter

from app.attachments.models import (
    ARCHIVE_EXTENSIONS,
    BENIGN_DECOY_EXTENSIONS,
    EXECUTABLE_EXTENSIONS,
    RISKY_EXTENSIONS,
)

# Map detected magic type -> expected file extensions (lowercase, with leading dot)
MAGIC_EXPECTED_EXTENSIONS: dict[str, frozenset[str]] = {
    "pe_executable": frozenset({".exe", ".dll", ".scr", ".sys", ".cpl", ".ocx", ".drv"}),
    "elf_executable": frozenset({".elf", ".so", ".bin", ""}),
    "macho_executable": frozenset({".dylib", ".bundle", ""}),
    "pdf": frozenset({".pdf"}),
    "zip_archive": frozenset({".zip", ".jar", ".apk", ".epub"}),
    "ooxml_docx": frozenset({".docx", ".docm", ".dotx", ".dotm"}),
    "ooxml_xlsx": frozenset({".xlsx", ".xlsm", ".xltx", ".xltm", ".xlam"}),
    "ooxml_pptx": frozenset({".pptx", ".pptm", ".potx", ".potm", ".ppam"}),
    "ole2_compound": frozenset({".doc", ".xls", ".ppt", ".msi", ".msp", ".msg", ".dot", ".xlt"}),
    "rar_archive": frozenset({".rar"}),
    "sevenz_archive": frozenset({".7z"}),
    "gzip_archive": frozenset({".gz", ".tgz"}),
    "png_image": frozenset({".png"}),
    "jpeg_image": frozenset({".jpg", ".jpeg"}),
    "gif_image": frozenset({".gif"}),
    "bmp_image": frozenset({".bmp"}),
    "webp_image": frozenset({".webp"}),
    "rtf_document": frozenset({".rtf"}),
    "lnk_shortcut": frozenset({".lnk"}),
    "cab_archive": frozenset({".cab"}),
    "html_document": frozenset({".html", ".htm", ".hta", ".mht", ".mhtml"}),
    "svg_image": frozenset({".svg"}),
    "xml_document": frozenset({".xml", ".svg"}),
    "script_shebang": frozenset({".sh", ".py", ".pl", ".rb", ".bash"}),
    "text_plain": frozenset({".txt", ".csv", ".log", ".md", ".json", ".ini", ".cfg", ".eml", ".ics", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".reg"}),
}

# Map MIME prefix/exact type -> compatible extensions
MIME_EXTENSION_COMPATIBILITY: dict[str, frozenset[str]] = {
    "application/pdf": frozenset({".pdf"}),
    "image/png": frozenset({".png"}),
    "image/jpeg": frozenset({".jpg", ".jpeg"}),
    "image/gif": frozenset({".gif"}),
    "image/webp": frozenset({".webp"}),
    "image/bmp": frozenset({".bmp"}),
    "image/svg+xml": frozenset({".svg"}),
    "text/plain": frozenset({".txt", ".csv", ".log", ".md", ".ini", ".cfg", ".ics"}),
    "text/csv": frozenset({".csv", ".txt"}),
    "text/html": frozenset({".html", ".htm"}),
    "application/zip": frozenset({".zip"}),
    "application/x-zip-compressed": frozenset({".zip"}),
    "application/msword": frozenset({".doc", ".dot"}),
    "application/vnd.ms-excel": frozenset({".xls", ".xlt", ".xla"}),
    "application/vnd.ms-powerpoint": frozenset({".ppt", ".pot"}),
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": frozenset({".docx"}),
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": frozenset({".xlsx"}),
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": frozenset({".pptx"}),
    "message/rfc822": frozenset({".eml", ".msg"}),
}

_HTML_SNIFF_RE = re.compile(
    rb"^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b|<script\b|<iframe\b)",
    re.IGNORECASE,
)
_SVG_SNIFF_RE = re.compile(rb"^\s*(?:<\?xml[^>]*>\s*)?<svg\b", re.IGNORECASE)
_XML_SNIFF_RE = re.compile(rb"^\s*<\?xml\b", re.IGNORECASE)


def calculate_shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (0.0 to 8.0 bits/byte) in memory."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def extract_extension_info(filename: str | None) -> tuple[str | None, list[str], bool, bool]:
    """Return (final_ext, extension_chain, has_double_extension, has_rtl_override)."""
    if not filename:
        return None, [], False, False

    has_rtl = any(ch in filename for ch in ("\u202e", "\u202d", "\u202a", "\u202b", "\u202c"))
    cleaned = filename.strip().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    if not cleaned or "." not in cleaned:
        return None, [], False, has_rtl

    parts = [p for p in cleaned.split(".") if p != ""]
    if len(parts) < 2:
        return None, [], False, has_rtl

    chain = [f".{part.lower()}" for part in parts[1:] if len(part) <= 10 and part.isalnum()]
    if not chain:
        return None, [], False, has_rtl

    final_ext = chain[-1]
    has_double = False
    if len(chain) >= 2:
        prev_ext = chain[-2]
        if prev_ext in BENIGN_DECOY_EXTENSIONS or prev_ext in ARCHIVE_EXTENSIONS or final_ext in RISKY_EXTENSIONS:
            if prev_ext != final_ext:
                has_double = True

    return final_ext, chain, has_double, has_rtl


def _disambiguate_zip_magic(payload: bytes) -> str:
    """Distinguish OOXML Office containers from generic ZIP archives in memory."""
    try:
        with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
            names = {name.lower() for name in zf.namelist()[:200]}
    except (zipfile.BadZipFile, OSError, ValueError):
        return "zip_archive"

    if any(n.startswith("word/") for n in names):
        return "ooxml_docx"
    if any(n.startswith("xl/") for n in names):
        return "ooxml_xlsx"
    if any(n.startswith("ppt/") for n in names):
        return "ooxml_pptx"
    return "zip_archive"


def detect_magic_type(payload: bytes) -> tuple[str, list[str]]:
    """Detect file type purely from leading magic bytes in memory."""
    if not payload:
        return "empty", []

    head = payload[:1024]
    if payload.startswith(b"MZ"):
        return "pe_executable", sorted(MAGIC_EXPECTED_EXTENSIONS["pe_executable"])
    if payload.startswith(b"\x7fELF"):
        return "elf_executable", sorted(MAGIC_EXPECTED_EXTENSIONS["elf_executable"])
    if payload[:4] in {
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    }:
        return "macho_executable", sorted(MAGIC_EXPECTED_EXTENSIONS["macho_executable"])
    if payload.startswith(b"%PDF-"):
        return "pdf", sorted(MAGIC_EXPECTED_EXTENSIONS["pdf"])
    if payload.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole2_compound", sorted(MAGIC_EXPECTED_EXTENSIONS["ole2_compound"])
    if payload[:4] in {b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"}:
        ztype = _disambiguate_zip_magic(payload)
        return ztype, sorted(MAGIC_EXPECTED_EXTENSIONS[ztype])
    if payload.startswith(b"Rar!\x1a\x07"):
        return "rar_archive", sorted(MAGIC_EXPECTED_EXTENSIONS["rar_archive"])
    if payload.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "sevenz_archive", sorted(MAGIC_EXPECTED_EXTENSIONS["sevenz_archive"])
    if payload.startswith(b"\x1f\x8b\x08"):
        return "gzip_archive", sorted(MAGIC_EXPECTED_EXTENSIONS["gzip_archive"])
    if payload.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png_image", sorted(MAGIC_EXPECTED_EXTENSIONS["png_image"])
    if payload.startswith(b"\xff\xd8\xff"):
        return "jpeg_image", sorted(MAGIC_EXPECTED_EXTENSIONS["jpeg_image"])
    if payload.startswith((b"GIF87a", b"GIF89a")):
        return "gif_image", sorted(MAGIC_EXPECTED_EXTENSIONS["gif_image"])
    if payload.startswith(b"BM"):
        return "bmp_image", sorted(MAGIC_EXPECTED_EXTENSIONS["bmp_image"])
    if len(payload) >= 12 and payload[:4] == b"RIFF" and payload[8:12] == b"WEBP":
        return "webp_image", sorted(MAGIC_EXPECTED_EXTENSIONS["webp_image"])
    if payload.lstrip().startswith(b"{\\rtf"):
        return "rtf_document", sorted(MAGIC_EXPECTED_EXTENSIONS["rtf_document"])
    if payload.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return "lnk_shortcut", sorted(MAGIC_EXPECTED_EXTENSIONS["lnk_shortcut"])
    if payload.startswith(b"MSCF"):
        return "cab_archive", sorted(MAGIC_EXPECTED_EXTENSIONS["cab_archive"])
    if _SVG_SNIFF_RE.search(head):
        return "svg_image", sorted(MAGIC_EXPECTED_EXTENSIONS["svg_image"])
    if _HTML_SNIFF_RE.search(head):
        return "html_document", sorted(MAGIC_EXPECTED_EXTENSIONS["html_document"])
    if _XML_SNIFF_RE.search(head):
        return "xml_document", sorted(MAGIC_EXPECTED_EXTENSIONS["xml_document"])
    if payload.startswith(b"#!"):
        return "script_shebang", sorted(MAGIC_EXPECTED_EXTENSIONS["script_shebang"])

    # Check if mostly printable UTF-8/ASCII text
    sample = payload[:2048]
    if b"\x00" not in sample:
        non_text = sum(1 for b in sample if b < 9 or (14 <= b < 32) or b == 127)
        if non_text / len(sample) < 0.05:
            return "text_plain", sorted(MAGIC_EXPECTED_EXTENSIONS["text_plain"])

    return "binary_unknown", []


def is_magic_mismatch(
    *,
    detected_magic: str,
    declared_extension: str | None,
    is_nested_message: bool = False,
) -> bool:
    """Return True when declared file extension clearly conflicts with magic bytes."""
    if not declared_extension or detected_magic in {"empty", "binary_unknown"}:
        return False
    if is_nested_message and declared_extension == ".eml":
        return False
    expected = MAGIC_EXPECTED_EXTENSIONS.get(detected_magic)
    if not expected:
        return False
    if declared_extension in expected:
        return False

    # Text-based scripts/HTML/SVG/XML stored as UTF-8 text should not trigger false
    # mismatch against text_plain unless binary magic is present, while binary magic
    # (e.g., PE executable, PDF, PNG, ZIP) claiming an unrelated extension ALWAYS mismatches.
    if detected_magic == "text_plain" and declared_extension in EXECUTABLE_EXTENSIONS:
        # Plain text disguised with .exe/.scr/etc. IS suspicious (unless it's a script ext like .ps1/.bat/.vbs/.js)
        script_exts = {".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".reg"}
        return declared_extension not in script_exts

    if detected_magic == "text_plain":
        return False

    return True


def is_declared_mime_mismatch(
    *,
    declared_content_type: str,
    declared_extension: str | None,
) -> bool:
    """Return True when Content-Type header contradicts the declared filename extension."""
    if not declared_extension:
        return False
    ctype = (declared_content_type or "").strip().lower().split(";", 1)[0]
    if not ctype or ctype in {"application/octet-stream", "binary/octet-stream"}:
        return False
    compatible = MIME_EXTENSION_COMPATIBILITY.get(ctype)
    if not compatible:
        return False
    return declared_extension not in compatible
