"""Unit tests for Module 02 email parser components."""

from __future__ import annotations

import hashlib
from email.message import EmailMessage

import pytest

from app.parser import (
    EmailParseError,
    EmailParser,
    analyze_received_hops,
    parse_email,
    parse_received_header,
    unfold_raw_headers,
)


def _build_complex_mime_email() -> bytes:
    """Build a realistic multipart email with folded headers, Received hops, and attachments."""
    inner_eml = EmailMessage()
    inner_eml["From"] = "inner@forwarded.example"
    inner_eml["To"] = "someone@example.com"
    inner_eml["Subject"] = "Forwarded Inner Message"
    inner_eml.set_content("This inner body must stay isolated from the outer email.")

    msg = EmailMessage()
    msg["Return-Path"] = "<bounce@attacker-mailer.example>"
    msg["Received"] = (
        "from relay2.target.example (relay2.target.example [10.0.0.5]) "
        "by mx.target.example with ESMTPS id id-hop2 "
        "for <victim@target.example>; Tue, 15 Jan 2024 10:02:30 +0000"
    )
    msg["Received"] = (
        "from mail.evil.example (helo.evil.example [93.184.216.34]) "
        "by relay2.target.example with ESMTP id id-hop1 "
        "for <victim@target.example>; Tue, 15 Jan 2024 10:00:00 +0000"
    )
    msg["From"] = '"=?UTF-8?B?U2VjdXJpdHkgVGVhbQ==?=" <support@bank-secure.example>'
    msg["Reply-To"] = "helpdesk@phish-reply.example"
    msg["To"] = "Victim User <victim@target.example>, audit@target.example"
    msg["Cc"] = "secops@target.example"
    msg["Subject"] = "=?UTF-8?Q?Urgent:_Account_Verification?= Required Immediately"
    msg["Date"] = "Tue, 15 Jan 2024 15:30:00 +0530"
    msg["Message-ID"] = "<msg-001@bank-secure.example>"
    msg["In-Reply-To"] = "<msg-000@target.example>"
    msg["References"] = "<msg-000@target.example> <msg-999@target.example>"
    msg["X-Mailer"] = "PhishMailer 1.0"
    msg["Authentication-Results"] = "mx.target.example; spf=fail; dkim=none"

    msg.set_content("Please verify your account immediately.")
    msg.add_alternative(
        "<html><body><p>Please verify your <b>account</b>.</p></body></html>",
        subtype="html",
    )
    msg.add_attachment(
        b"%PDF-1.4 fake invoice payload",
        maintype="application",
        subtype="pdf",
        filename="invoice.pdf",
    )
    msg.add_attachment(
        b"\x89PNG\r\n\x1a\n",
        maintype="image",
        subtype="png",
        filename="logo.png",
        disposition="inline",
        cid="<logo@bank-secure.example>",
    )
    msg.add_attachment(inner_eml, filename="original.eml")
    return msg.as_bytes()


def test_unfold_raw_headers_collapses_multiline_headers():
    raw = (
        b"Subject: First line\r\n"
        b"\tsecond line\r\n"
        b"  third line\r\n"
        b"Received: from a.example\r\n"
        b" by b.example; Tue, 15 Jan 2024 10:00:00 +0000\r\n"
        b"Received: from b.example\r\n"
        b" by c.example; Tue, 15 Jan 2024 10:01:00 +0000\r\n"
        b"\r\n"
        b"Body text\r\n"
    )
    unfolded = unfold_raw_headers(raw)
    assert unfolded["Subject"] == ["First line second line third line"]
    assert len(unfolded["Received"]) == 2
    assert unfolded["Received"][0] == "from a.example by b.example; Tue, 15 Jan 2024 10:00:00 +0000"


def test_header_extraction_and_sender_mismatch():
    raw_bytes = _build_complex_mime_email()
    parsed = parse_email(raw_bytes)
    headers = parsed.headers

    assert headers.subject == "Urgent: Account Verification Required Immediately"
    assert headers.sender is not None
    assert headers.sender.display_name == "Security Team"
    assert headers.sender.address == "support@bank-secure.example"
    assert headers.sender.domain == "bank-secure.example"

    assert headers.return_path is not None
    assert headers.return_path.address == "bounce@attacker-mailer.example"
    assert headers.reply_to[0].address == "helpdesk@phish-reply.example"
    assert len(headers.to) == 2
    assert headers.cc[0].address == "secops@target.example"

    # 15:30:00 +0530 == 10:00:00+00:00 UTC
    assert headers.date_utc == "2024-01-15T10:00:00+00:00"
    assert headers.message_id == "<msg-001@bank-secure.example>"
    assert headers.in_reply_to == "<msg-000@target.example>"
    assert headers.references == ["<msg-000@target.example>", "<msg-999@target.example>"]
    assert headers.x_mailer == "PhishMailer 1.0"
    assert headers.sender_mismatch is True
    assert any("return_path_domain_mismatch" in r for r in headers.mismatch_reasons)
    assert any("reply_to_domain_mismatch" in r for r in headers.mismatch_reasons)


def test_mime_traversal_separates_body_inline_attachments_and_nested_eml():
    raw_bytes = _build_complex_mime_email()
    parsed = parse_email(raw_bytes)

    assert parsed.is_multipart is True
    assert parsed.body.plain_text.strip() == "Please verify your account immediately."
    assert parsed.body.html is not None
    assert "<b>account</b>" in parsed.body.html
    # Nested .eml body must not leak into outer body
    assert "isolated from the outer email" not in parsed.body.plain_text

    assert len(parsed.attachments) == 3
    by_name = {att.filename: att for att in parsed.attachments}

    pdf = by_name["invoice.pdf"]
    expected_pdf = b"%PDF-1.4 fake invoice payload"
    assert pdf.content_type == "application/pdf"
    assert pdf.content_disposition == "attachment"
    assert pdf.size == len(expected_pdf)
    assert pdf.sha256 == hashlib.sha256(expected_pdf).hexdigest()
    assert pdf.md5 == hashlib.md5(expected_pdf).hexdigest()
    assert pdf.is_inline is False
    assert pdf.is_nested_message is False

    logo = by_name["logo.png"]
    assert logo.is_inline is True
    assert logo.content_id == "logo@bank-secure.example"

    nested = by_name["original.eml"]
    assert nested.content_type == "message/rfc822"
    assert nested.is_nested_message is True


def test_mime_latin1_charset_fallback():
    raw = (
        b"From: sender@example.com\r\n"
        b"To: user@example.com\r\n"
        b"Subject: Charset test\r\n"
        b"Content-Type: text/plain; charset=latin-1\r\n"
        b"\r\n"
        b"Caf\xe9 invoice attached.\r\n"
    )
    parsed = parse_email(raw)
    assert parsed.body.plain_text is not None
    assert "Caf\xe9" in parsed.body.plain_text


def test_received_hop_analysis_chronological_order_and_delays():
    raw_bytes = _build_complex_mime_email()
    parsed = parse_email(raw_bytes)
    path = parsed.delivery_path

    assert path.hop_count == 2
    # Hop 1 is the earliest originating relay
    hop1, hop2 = path.hops
    assert hop1.hop_index == 1
    assert hop1.from_host == "mail.evil.example"
    assert hop1.helo == "helo.evil.example"
    assert hop1.from_ip == "93.184.216.34"
    assert hop1.by_host == "relay2.target.example"
    assert hop1.protocol == "ESMTP"
    assert hop1.id_value == "id-hop1"
    assert hop1.for_address == "victim@target.example"
    assert hop1.is_private_source is False
    assert hop1.delay_seconds is None

    assert hop2.hop_index == 2
    assert hop2.from_ip == "10.0.0.5"
    assert hop2.is_private_source is True
    assert hop2.delay_seconds == 150.0

    assert path.origin_ip == "93.184.216.34"
    assert path.origin_host == "mail.evil.example"
    assert path.total_transit_seconds == 150.0
    assert path.anomalies == []


def test_received_hop_ipv6_and_anomaly_detection():
    hop = parse_received_header(
        "from localhost (localhost [IPv6:::1]) by mx.local with ESMTPS id abc; "
        "Tue, 15 Jan 2024 10:05:00 +0000",
        hop_index=1,
    )
    assert hop.from_ip == "::1"
    assert hop.is_private_source is True

    # Newest-first input with negative time jump (clock skew / forged header)
    path = analyze_received_hops(
        [
            "from relay.example ([192.168.1.10]) by mx.target with SMTP; Tue, 15 Jan 2024 09:50:00 +0000",
            "from origin.example ([10.0.0.2]) by relay.example with SMTP; Tue, 15 Jan 2024 10:00:00 +0000",
        ]
    )
    assert path.hop_count == 2
    assert path.hops[1].delay_seconds == -600.0
    assert any("negative_delay" in a for a in path.anomalies)
    assert "only_private_or_internal_origin_ip" in path.anomalies

    empty_path = analyze_received_hops([])
    assert empty_path.hop_count == 0
    assert empty_path.anomalies == ["no_received_headers"]


def test_parse_file_and_error_handling(tmp_path):
    eml_file = tmp_path / "sample.eml"
    eml_file.write_bytes(
        b"From: a@example.com\r\nTo: b@example.com\r\nSubject: Hi\r\n\r\nHello\r\n"
    )
    parser = EmailParser()
    parsed = parser.parse_file(eml_file)
    assert parsed.headers.subject == "Hi"
    assert parsed.body.plain_text == "Hello\r\n"

    with pytest.raises(EmailParseError):
        parser.parse("")

    with pytest.raises(EmailParseError):
        parser.parse("   \r\n  ")

    with pytest.raises(EmailParseError):
        parser.parse_file(tmp_path / "missing.eml")
