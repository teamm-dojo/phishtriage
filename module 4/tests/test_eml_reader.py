"""Unit tests for single-message EML reader (Module 04)."""

from __future__ import annotations

import hashlib

import pytest

from app.ingestion import (
    IngestionLimits,
    PayloadTooLargeError,
    UnsupportedMediaError,
    ValidationError,
    read_eml_bytes,
)


def test_read_eml_preserves_bytes_and_handles_uppercase_extension():
    raw = (
        b"From: =?UTF-8?B?VGVzdCBVc2Vy?= <user@northwind.example>\r\n"
        b"To: analyst@northwind.example\r\n"
        b"Subject: Caf\xc3\xa9 Update\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Unicode body: \xe2\x9c\x93\r\n"
    )
    data, display_name = read_eml_bytes(raw, limits=IngestionLimits(), filename="Sample_Mail.EML")
    assert data == raw
    assert display_name == "Sample_Mail.EML"
    assert hashlib.sha256(data).hexdigest() == hashlib.sha256(raw).hexdigest()


def test_read_eml_rejects_empty_oversized_and_bad_extension():
    limits = IngestionLimits(max_upload_bytes=200, max_message_bytes=100)

    with pytest.raises(ValidationError):
        read_eml_bytes(b"", limits=limits, filename="empty.eml")
    with pytest.raises(ValidationError):
        read_eml_bytes(b"   \r\n ", limits=limits, filename="ws.eml")
    with pytest.raises(PayloadTooLargeError):
        read_eml_bytes(b"X" * 150, limits=limits, filename="big.eml")
    with pytest.raises(UnsupportedMediaError):
        read_eml_bytes(b"From: a@example.com\r\n\r\nHi", limits=limits, filename="archive.zip")
    with pytest.raises(ValidationError):
        read_eml_bytes("not bytes", limits=limits, filename="bad.eml")  # type: ignore[arg-type]
