"""Unit tests for Module 05 EmailAuthAnalyzer (SPF, DKIM, DMARC, alignment, DNS mock, offline guarantee)."""

from __future__ import annotations

import socket

from app.auth import EmailAuthAnalyzer, analyze_email_auth
from app.parser import parse_email


def test_aligned_pass_email_reports_clean_offline_evidence():
    raw = (
        "Return-Path: <bounce@northwind.example>\r\n"
        "Authentication-Results: mx.northwind.example; "
        "spf=pass smtp.mailfrom=bounce@northwind.example; "
        "dkim=pass header.d=northwind.example header.s=sel1; "
        "dmarc=pass (p=REJECT) header.from=northwind.example\r\n"
        "DKIM-Signature: v=1; a=rsa-sha256; d=northwind.example; s=sel1; "
        "bh=abc=; h=From:To:Subject; b=xyz=\r\n"
        "From: Alice <alice@northwind.example>\r\n"
        "To: Bob <bob@northwind.example>\r\n"
        "Subject: Aligned Pass\r\n"
        "\r\n"
        "Hello.\r\n"
    )
    parsed = parse_email(raw)
    result = analyze_email_auth(parsed)

    assert result.analysis_mode == "offline"
    assert result.independent_verification is False
    assert result.verification_status == "not_verified"
    assert result.spf.reported_result == "pass"
    assert result.dkim.reported_result == "pass"
    assert result.dmarc.reported_result == "pass"
    assert result.dmarc.spf_aligned is True
    assert result.dmarc.dkim_aligned is True
    assert result.domain_alignment == "aligned"
    assert result.findings == []


def test_spec_bank_vs_unknown_alignment_mismatch():
    """Verify the Module 05 spec scenario: SPF=pass on unknown.example while From=bank.example."""
    raw = (
        "Return-Path: <alerts@unknown.example>\r\n"
        "Authentication-Results: mx.target.example; "
        "spf=pass smtp.mailfrom=alerts@unknown.example; "
        "dkim=fail header.d=bank.example; "
        "dmarc=fail header.from=bank.example\r\n"
        "From: Example Bank <support@bank.example>\r\n"
        "To: customer@target.example\r\n"
        "Subject: Security Check\r\n"
        "\r\n"
        "Please sign in.\r\n"
    )
    result = analyze_email_auth(parse_email(raw))

    assert result.visible_from_domain == "bank.example"
    assert result.spf.reported_result == "pass"
    assert result.spf.authenticated_domain == "unknown.example"
    assert result.dkim.reported_result == "fail"
    assert result.dmarc.reported_result == "fail"
    assert result.dmarc.spf_aligned is False
    assert result.dmarc.dkim_aligned is False
    assert result.domain_alignment == "mismatch"
    assert result.independent_verification is False
    assert result.analysis_mode == "offline"

    finding_types = {f.finding_type for f in result.findings}
    assert "dkim_fail" in finding_types
    assert "dmarc_fail" in finding_types
    assert "sender_identity_mismatch" in finding_types
    assert "potential_sender_spoofing" in finding_types


def test_conflicting_auth_headers_and_forged_dmarc_pass_flagged():
    raw = (
        "Return-Path: <spoof@evil.invalid>\r\n"
        "Authentication-Results: mx.target.example; spf=fail smtp.mailfrom=spoof@evil.invalid; dmarc=pass header.from=corp.example\r\n"
        "Authentication-Results: forged.upstream.invalid; spf=pass smtp.mailfrom=spoof@evil.invalid\r\n"
        "From: Corp <ceo@corp.example>\r\n"
        "To: user@target.example\r\n"
        "Subject: Wire Transfer\r\n"
        "\r\n"
        "Urgent.\r\n"
    )
    result = analyze_email_auth(parse_email(raw))
    finding_types = {f.finding_type for f in result.findings}

    assert "conflicting_auth_headers" in finding_types
    assert "dmarc_alignment_inconsistency" in finding_types
    assert "potential_sender_spoofing" in finding_types


def test_missing_auth_headers_reports_not_verified_info_finding():
    raw = (
        "From: Alice <alice@northwind.example>\r\n"
        "To: Bob <bob@northwind.example>\r\n"
        "Subject: Plain\r\n"
        "\r\n"
        "No auth headers.\r\n"
    )
    result = analyze_email_auth(parse_email(raw))
    assert result.spf.reported_result == "missing"
    assert result.dkim.reported_result == "missing"
    assert result.dmarc.reported_result == "missing"
    assert result.domain_alignment == "unverified"
    assert len(result.findings) == 1
    assert result.findings[0].finding_type == "missing_auth_evidence"
    assert result.findings[0].severity == "INFO"


def test_optional_dns_assisted_mode_with_mock_resolver():
    class FakeDnsResolver:
        def __init__(self) -> None:
            self.queried: list[str] = []

        def lookup_txt(self, domain: str) -> list[str]:
            self.queried.append(domain)
            mapping = {
                "northwind.example": ["v=spf1 ip4:192.0.2.0/24 -all"],
                "sel1._domainkey.northwind.example": ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAA=="],
                "_dmarc.northwind.example": ["v=DMARC1; p=reject; sp=quarantine; rua=mailto:dmarc@northwind.example"],
            }
            return mapping.get(domain, [])

    raw = (
        "Return-Path: <alerts@northwind.example>\r\n"
        "DKIM-Signature: v=1; a=rsa-sha256; d=northwind.example; s=sel1; bh=abc=; h=From:Subject; b=sig=\r\n"
        "From: Alerts <alerts@northwind.example>\r\n"
        "Subject: DNS Assisted Test\r\n"
        "\r\n"
        "Body.\r\n"
    )
    resolver = FakeDnsResolver()
    result = EmailAuthAnalyzer(enable_dns=True, dns_resolver=resolver).analyze(parse_email(raw))

    assert result.analysis_mode == "dns_assisted"
    assert result.verification_status == "dns_policy_checked"
    assert result.independent_verification is False
    assert result.spf.dns_record == "v=spf1 ip4:192.0.2.0/24 -all"
    assert result.dkim.signatures[0].dns_public_key_present is True
    assert result.dmarc.policy == "reject"
    assert result.dmarc.subdomain_policy == "quarantine"
    assert "_dmarc.northwind.example" in resolver.queried


def test_offline_mode_never_opens_sockets(monkeypatch):
    def _deny(*_args, **_kwargs):
        raise AssertionError("Network socket access forbidden in offline Module 05 mode!")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)

    raw = (
        "Authentication-Results: mx.target.example; spf=fail; dkim=fail; dmarc=fail header.from=bank.example\r\n"
        "From: Support <support@bank.example>\r\n"
        "Subject: Offline Guarantee\r\n"
        "\r\n"
        "Test.\r\n"
    )
    result = analyze_email_auth(parse_email(raw))
    assert result.analysis_mode == "offline"
