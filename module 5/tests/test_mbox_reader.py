"""Unit tests for Thunderbird-compatible incremental MBOX reader (Module 04)."""

from __future__ import annotations

import io
import os
import tempfile

import pytest

from app.ingestion import (
    IngestionLimits,
    MailboxReadError,
    PayloadTooLargeError,
    ValidationError,
    open_mbox_entries,
)
from app.parser import parse_email


def _build_mbox(messages: list[bytes]) -> bytes:
    out = bytearray()
    for idx, msg in enumerate(messages, start=1):
        out.extend(f"From sender{idx}@northwind.example Tue Jan 15 10:0{idx}:00 2024\n".encode("ascii"))
        lines = msg.replace(b"\r\n", b"\n").split(b"\n")
        for line in lines:
            if line.startswith(b"From "):
                out.extend(b">" + line + b"\n")
            else:
                out.extend(line + b"\n")
        out.extend(b"\n")
    return bytes(out)


def test_mbox_order_and_escaped_from_unescaping():
    m1 = (
        b"From: one@northwind.example\n"
        b"To: dest@northwind.example\n"
        b"Subject: First Message\n\n"
        b"Intro.\nFrom the desk of QA: keep this line.\nOutro.\n"
    )
    m2 = (
        b"From: two@northwind.example\n"
        b"To: dest@northwind.example\n"
        b"Subject: Second Message\n\n"
        b"Second body.\n"
    )
    raw = _build_mbox([m1, m2])
    with open_mbox_entries(raw, limits=IngestionLimits(), filename="inbox.mbox") as (name, total, limit, entries):
        assert name == "inbox.mbox"
        assert total == 2
        assert limit == 100
        collected = list(entries)

    assert len(collected) == 2
    p1 = parse_email(collected[0].raw_bytes or b"")
    p2 = parse_email(collected[1].raw_bytes or b"")
    assert p1.headers.subject == "First Message"
    assert "From the desk of QA" in (p1.body.plain_text or "")
    assert p2.headers.subject == "Second Message"


def test_mbox_truncation_and_oversized_single_message():
    small = b"From: a@northwind.example\nSubject: Small\n\nTiny.\n"
    huge = b"From: b@northwind.example\nSubject: Huge\n\n" + (b"A" * 500) + b"\n"
    third = b"From: c@northwind.example\nSubject: Third\n\nThird.\n"
    raw = _build_mbox([small, huge, third])

    limits = IngestionLimits(max_mbox_messages=2, max_message_bytes=200, max_upload_bytes=10_000)
    with open_mbox_entries(io.BytesIO(raw), limits=limits, filename="stream.mbx") as (_, total, eff, entries):
        assert total == 3
        assert eff == 2
        items = list(entries)

    assert len(items) == 2
    assert items[0].raw_bytes is not None
    assert items[1].raw_bytes is None
    assert "exceeds maximum individual size" in (items[1].skipped_reason or "")


def test_mbox_empty_malformed_and_temp_cleanup():
    before = {f for f in os.listdir(tempfile.gettempdir()) if f.startswith("phishtriage_")}

    with pytest.raises(ValidationError):
        with open_mbox_entries(b"   \n", limits=IngestionLimits(), filename="empty.mbox"):
            pass

    with pytest.raises(MailboxReadError):
        with open_mbox_entries(b"not a valid mailbox file\n", limits=IngestionLimits(), filename="bad.mbox"):
            pass

    with pytest.raises(PayloadTooLargeError):
        with open_mbox_entries(
            io.BytesIO(b"X" * 500),
            limits=IngestionLimits(max_upload_bytes=100),
            filename="toobig.mbox",
        ):
            pass

    after = {f for f in os.listdir(tempfile.gettempdir()) if f.startswith("phishtriage_")}
    assert after == before
