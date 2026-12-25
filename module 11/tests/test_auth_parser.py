"""Unit tests for Module 05 authentication header parsing and domain alignment."""

from __future__ import annotations

from app.auth import (
    domains_align,
    extract_domain,
    organizational_domain,
    parse_all_authentication_results,
    parse_authentication_results_header,
    parse_dkim_signature_header,
    parse_received_spf_header,
)


def test_parse_authentication_results_with_comments_and_quotes():
    header = (
        'mx.target.example; '
        'spf=pass (mx.target.example: domain of "a;b"@mail.bank.example designates 192.0.2.10) '
        'smtp.mailfrom=bounce@mail.bank.example; '
        'dkim=fail reason="body hash; did not verify" header.d=bank.example header.s=sel1; '
        'dmarc=fail (p=REJECT sp=NONE dis=NONE) header.from=bank.example'
    )
    authserv_id, entries = parse_authentication_results_header(header)
    assert authserv_id == "mx.target.example"
    assert len(entries) == 3

    spf, dkim, dmarc = entries
    assert spf.method == "spf"
    assert spf.result == "pass"
    assert spf.properties["smtp.mailfrom"] == "bounce@mail.bank.example"

    assert dkim.method == "dkim"
    assert dkim.result == "fail"
    assert dkim.reason == "body hash; did not verify"
    assert dkim.properties["header.d"] == "bank.example"
    assert dkim.properties["header.s"] == "sel1"

    assert dmarc.method == "dmarc"
    assert dmarc.result == "fail"
    assert dmarc.properties["header.from"] == "bank.example"


def test_parse_authentication_results_none_and_multiple_headers():
    authserv_ids, entries = parse_all_authentication_results(
        [
            "mx1.target.example; spf=fail smtp.mailfrom=spoof@evil.invalid",
            "mx0.upstream.example; spf=pass smtp.mailfrom=spoof@evil.invalid",
            "mx2.target.example; none",
        ]
    )
    assert authserv_ids == ["mx1.target.example", "mx0.upstream.example", "mx2.target.example"]
    assert len(entries) == 2
    assert entries[0].result == "fail"
    assert entries[1].result == "pass"


def test_parse_received_spf_header():
    raw = (
        'softfail (mx.target.example: transitioning domain of user@example.org) '
        'receiver=mx.target.example; client-ip=198.51.100.22; '
        'envelope-from="user@example.org"; helo=relay.example.org; mechanism=~all'
    )
    parsed = parse_received_spf_header(raw)
    assert parsed is not None
    assert parsed.result == "softfail"
    assert parsed.client_ip == "198.51.100.22"
    assert parsed.envelope_from == "user@example.org"
    assert parsed.envelope_domain == "example.org"
    assert parsed.helo == "relay.example.org"
    assert parsed.mechanism == "~all"


def test_parse_dkim_signature_structural_valid_and_invalid():
    valid_sig = parse_dkim_signature_header(
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d=northwind.example; s=s2024; "
        "t=1705312800; bh=abc123==; h=From:To:Subject:Date; b=sigdata=="
    )
    assert valid_sig.structural_valid is True
    assert valid_sig.structural_issues == []
    assert valid_sig.cryptographic_verified is False
    assert valid_sig.signing_domain == "northwind.example"
    assert valid_sig.selector == "s2024"
    assert "from" in valid_sig.signed_headers

    weak_sig = parse_dkim_signature_header(
        "v=1; a=rsa-sha1; d=evil.example; s=s1; bh=abc=; h=To:Subject; b="
    )
    assert weak_sig.structural_valid is False
    assert "weak_algorithm:rsa-sha1" in weak_sig.structural_issues
    assert "from_header_not_signed" in weak_sig.structural_issues
    assert "empty_signature_tag" in weak_sig.structural_issues
    assert weak_sig.signature_present is False


def test_domain_extraction_and_dmarc_alignment():
    assert extract_domain(" <Alice@Mail.Bank.Example.> ") == "mail.bank.example"
    assert organizational_domain("mail.bank.example") == "bank.example"
    assert organizational_domain("sub.corp.co.uk") == "corp.co.uk"

    assert domains_align("mail.bank.example", "bank.example") is True
    assert domains_align("mail.bank.example", "bank.example", strict=True) is False
    assert domains_align("unknown.example", "bank.example") is False
    assert domains_align(None, "bank.example") is None
