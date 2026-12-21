"""Unit tests for Module 06 UrlAnalyzer (extraction, deception flags, and zero network calls)."""

from __future__ import annotations

import socket
import urllib.request

from app.parser import parse_email
from app.urls import UrlAnalyzer, analyze_email_urls


def _assert_all_urls_defanged(report_dict: dict) -> None:
    for item in report_dict.get("urls", []):
        assert "http://" not in item["defanged_url"].lower()
        assert "https://" not in item["defanged_url"].lower()
        assert "http://" not in item["original_defanged_url"].lower()
        assert "https://" not in item["original_defanged_url"].lower()
        for chain_item in item.get("unwrapped_chain", []):
            assert "http://" not in chain_item.lower()
            assert "https://" not in chain_item.lower()
        for anchor in item.get("anchor_texts", []):
            assert "http://" not in anchor.lower()
            assert "https://" not in anchor.lower()


def test_extracts_text_and_html_urls_and_detects_anchor_mismatch():
    raw = (
        "From: Cloud Drive <noreply@fileshare.example>\r\n"
        "To: alex@northwind.example\r\n"
        "Subject: Shared Doc\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/alternative; boundary=\"b1\"\r\n"
        "\r\n"
        "--b1\r\n"
        "Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n"
        "Open https://login-redirect.invalid/doc\r\n"
        "--b1\r\n"
        "Content-Type: text/html; charset=\"utf-8\"\r\n\r\n"
        "<html><body><p>Open "
        "<a href='https://login-redirect.invalid/doc'>https://drive.northwind.example/shared/Q1.pdf</a>"
        "</p></body></html>\r\n"
        "--b1--\r\n"
    )
    result = analyze_email_urls(parse_email(raw))
    assert result.analysis_mode == "offline"
    assert result.network_calls_made == 0
    assert result.unique_url_count == 1
    assert result.anchor_mismatch_count == 1

    u = result.urls[0]
    assert u.defanged_url == "hxxps://login-redirect[.]invalid/doc"
    assert u.anchor_mismatch is True
    assert u.anchor_texts == ["hxxps://drive[.]northwind[.]example/shared/Q1.pdf"]
    assert "text_plain" in u.sources and "html_a_href" in u.sources
    assert u.risk_level == "HIGH"
    assert any(f.finding_type == "anchor_text_mismatch" for f in result.findings)
    _assert_all_urls_defanged(result.to_dict())


def test_detects_ip_host_punycode_shortener_userinfo_and_script_schemes():
    html = (
        "<p>"
        "<a href='http://203.0.113.55/login'>IP Link</a> "
        "<a href='https://xn--pypal-4ve.invalid/signin'>Punycode</a> "
        "<a href='https://bit.ly/3phish'>Shortener</a> "
        "<a href='https://northwind.example@evil.invalid/oauth'>Trap</a> "
        "<a href='javascript:alert(1)'>JS</a>"
        "</p>"
        "<form action='http://2130706433/submit'></form>"
    )
    result = UrlAnalyzer().analyze_inputs(
        html_content=html,
        sender_domain="northwind.example",
    )
    assert result.unique_url_count == 6
    assert result.ip_host_count == 2  # standard IPv4 + decimal integer IP
    assert result.punycode_count == 1
    assert result.shortener_count == 1
    assert result.suspicious_url_count == 6

    finding_types = {f.finding_type for f in result.findings}
    assert "ip_host_url" in finding_types
    assert "punycode_or_homograph_url" in finding_types
    assert "url_shortener_detected" in finding_types
    assert "userinfo_url_trap" in finding_types
    assert "dangerous_uri_scheme" in finding_types
    _assert_all_urls_defanged(result.to_dict())


def test_benign_aligned_url_has_no_high_findings():
    raw = (
        "From: Alice <alice@northwind.example>\r\n"
        "Subject: Status Notes\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/html; charset=\"utf-8\"\r\n\r\n"
        "<p>See <a href='https://docs.northwind.example/q1'>Q1 Roadmap</a></p>\r\n"
    )
    result = analyze_email_urls(parse_email(raw))
    assert result.unique_url_count == 1
    assert result.suspicious_url_count == 0
    assert result.urls[0].matches_sender_domain is True
    assert result.urls[0].risk_level == "INFO"
    assert result.findings == []
    _assert_all_urls_defanged(result.to_dict())


def test_zero_network_calls_guaranteed_during_url_analysis(monkeypatch):
    def _deny(*_args, **_kwargs):
        raise AssertionError("Outbound network call is strictly forbidden in Module 06!")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)

    raw = (
        "From: Alerts <alerts@northwind.example>\r\n"
        "Subject: Redirect\r\n"
        "Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n"
        "https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fbit.ly%2Fabc\r\n"
        "http://198.51.100.12/verify\r\n"
    )
    result = analyze_email_urls(parse_email(raw))
    assert result.network_calls_made == 0
    assert result.unwrapped_count == 1
    assert result.shortener_count == 1
    assert result.ip_host_count == 1
    _assert_all_urls_defanged(result.to_dict())
