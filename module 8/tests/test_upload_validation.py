"""Tests for centralized upload, filename, size, and path validators (Module 04)."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.ingestion import (
    EML_EXTENSIONS,
    MBOX_EXTENSIONS,
    PayloadTooLargeError,
    UnsupportedMediaError,
    ValidationError,
    resolve_safe_child_path,
    sanitize_display_filename,
    validate_raw_size,
    validate_sample_id,
    validate_upload_filename,
)


def test_valid_filenames_and_sanitization():
    assert validate_upload_filename("suspicious_mail.EML", allowed_extensions=EML_EXTENSIONS) == "suspicious_mail.EML"
    assert validate_upload_filename("Inbox.mbox", allowed_extensions=MBOX_EXTENSIONS) == "Inbox.mbox"
    assert sanitize_display_filename("weird name (1)!.eml") == "weird name _1_.eml"
    assert len(sanitize_display_filename("a" * 300 + ".eml", max_length=64)) <= 64


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "   ",
        "../secret.eml",
        "..\\secret.eml",
        "/etc/passwd.eml",
        "C:\\Windows\\mail.eml",
        "%2e%2e%2fsecret.eml",
        "%252e%252e%252fsecret.eml",
        "bad\x00.eml",
        "subdir/mail.eml",
        "a" * 260 + ".eml",
    ],
)
def test_unsafe_filenames_rejected(bad_name: str):
    with pytest.raises(ValidationError):
        validate_upload_filename(bad_name, allowed_extensions=EML_EXTENSIONS)


@pytest.mark.parametrize("archive_name", ["mails.zip", "dump.tar.gz", "box.rar", "data.7z", "notes.txt"])
def test_unsupported_extensions_and_archives_rejected(archive_name: str):
    with pytest.raises(UnsupportedMediaError):
        validate_upload_filename(archive_name, allowed_extensions=EML_EXTENSIONS)


def test_size_and_sample_id_validation():
    validate_raw_size(10, max_bytes=100)
    with pytest.raises(ValidationError):
        validate_raw_size(0, max_bytes=100)
    with pytest.raises(PayloadTooLargeError):
        validate_raw_size(101, max_bytes=100)

    assert validate_sample_id("phish-account-verify") == "phish-account-verify"
    for bad in ("", "../etc", "bad id", "bad\x00id", "UPPERCASE"):
        with pytest.raises(ValidationError):
            validate_sample_id(bad)


def test_resolve_safe_child_path_blocks_traversal_and_symlinks(tmp_path: Path):
    base = tmp_path / "samples"
    base.mkdir()
    ok_file = base / "benign.eml"
    ok_file.write_bytes(b"ok")

    outside = tmp_path / "outside.eml"
    outside.write_bytes(b"secret")

    link = base / "escape.eml"
    link.symlink_to(outside)

    assert resolve_safe_child_path(base, "benign.eml") == ok_file.resolve()

    for bad_rel in ("../outside.eml", "/etc/passwd", "sub\\file.eml", "escape.eml", "a\x00b.eml"):
        with pytest.raises(ValidationError):
            resolve_safe_child_path(base, bad_rel)
