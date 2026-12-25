"""Unit tests for Module 07 magic-byte detection, extension checks, and entropy."""

from __future__ import annotations

import io
import zipfile

from app.attachments import (
    calculate_shannon_entropy,
    detect_magic_type,
    extract_extension_info,
    is_declared_mime_mismatch,
    is_magic_mismatch,
)


def test_extract_extension_double_and_rtl_override():
    ext, chain, dbl, rtl = extract_extension_info("delivery_label.pdf.exe")
    assert ext == ".exe"
    assert chain == [".pdf", ".exe"]
    assert dbl is True
    assert rtl is False

    ext2, chain2, dbl2, rtl2 = extract_extension_info("invoice_\u202efdp.exe")
    assert ext2 == ".exe"
    assert rtl2 is True
    assert dbl2 is False

    ext3, chain3, dbl3, rtl3 = extract_extension_info("report.2024.pdf")
    assert ext3 == ".pdf"
    assert chain3 == [".2024", ".pdf"]
    assert dbl3 is False
    assert rtl3 is False


def test_detect_magic_types_and_ooxml_disambiguation():
    assert detect_magic_type(b"MZ\x90\x00dummy")[0] == "pe_executable"
    assert detect_magic_type(b"%PDF-1.7\n")[0] == "pdf"
    assert detect_magic_type(b"\x89PNG\r\n\x1a\n")[0] == "png_image"
    assert detect_magic_type(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")[0] == "ole2_compound"
    assert detect_magic_type(b"<html><body>Hi</body></html>")[0] == "html_document"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("word/document.xml", "<w:document/>")
    assert detect_magic_type(buf.getvalue())[0] == "ooxml_docx"


def test_magic_and_mime_mismatch_detection():
    # Executable PE disguised as .pdf
    assert is_magic_mismatch(detected_magic="pe_executable", declared_extension=".pdf") is True
    assert is_magic_mismatch(detected_magic="pe_executable", declared_extension=".exe") is False
    assert is_magic_mismatch(detected_magic="pdf", declared_extension=".pdf") is False

    # image/png MIME claiming .pdf filename
    assert is_declared_mime_mismatch(
        declared_content_type="image/png",
        declared_extension=".pdf",
    ) is True
    assert is_declared_mime_mismatch(
        declared_content_type="application/pdf",
        declared_extension=".pdf",
    ) is False


def test_shannon_entropy_bounds():
    assert calculate_shannon_entropy(b"") == 0.0
    assert calculate_shannon_entropy(b"A" * 512) == 0.0
    high = calculate_shannon_entropy(bytes(range(256)) * 2)
    assert high > 7.9
