"""Unit tests for Module 10 IOC normalization, validation, defanging, and IDs."""

from __future__ import annotations

import pytest

from app.ioc import (
    IOCNormalizer,
    IOCValidationError,
    defang_email,
    defang_indicator,
    detect_ip_type,
    stable_ioc_id,
)


@pytest.fixture()
def normalizer() -> IOCNormalizer:
    return IOCNormalizer()


def test_ipv4_validation_and_classifications(normalizer: IOCNormalizer):
    # Public IP (note: 93.184.216.34 is RFC 2606 example.com public IP)
    pub = normalizer.normalize("ipv4", "93.184.216.34")
    assert pub.indicator_type == "ipv4"
    assert pub.canonical_value == "93.184.216.34"
    assert pub.display_value == "93[.]184[.]216[.]34"
    assert pub.ip_classification == "public"
    assert pub.is_internal_or_special is False

    # Private RFC1918
    priv = normalizer.normalize("ipv4", "10.0.0.5")
    assert priv.ip_classification == "private"
    assert priv.is_internal_or_special is True
    assert "internal_or_special" in priv.tags

    # Loopback, link-local, multicast, unspecified, documentation
    assert normalizer.normalize("ipv4", "127.0.0.1").ip_classification == "loopback"
    assert normalizer.normalize("ipv4", "169.254.1.1").ip_classification == "link_local"
    assert normalizer.normalize("ipv4", "224.0.0.1").ip_classification == "multicast"
    assert normalizer.normalize("ipv4", "0.0.0.0").ip_classification == "unspecified"
    doc = normalizer.normalize("ipv4", "192.0.2.10")
    assert doc.ip_classification == "documentation"
    assert doc.is_internal_or_special is True
    assert "synthetic_documentation_ip" in doc.tags

    # Legacy generic IP alias and defanged input
    legacy = normalizer.normalize("IP", "198[.]51[.]100[.]25")
    assert legacy.indicator_type == "ipv4"
    assert legacy.canonical_value == "198.51.100.25"

    # CGNAT
    assert normalizer.normalize("ipv4", "100.64.0.1").ip_classification == "private"


def test_ipv6_compression_and_classification(normalizer: IOCNormalizer):
    full = "2001:0db8:0000:0000:0000:0000:0000:0001"
    norm = normalizer.normalize("ipv6", full)
    assert norm.indicator_type == "ipv6"
    assert norm.canonical_value == "2001:db8::1"
    assert norm.ip_classification == "documentation"
    assert norm.is_internal_or_special is True
    assert "[:]" in norm.display_value

    # Loopback IPv6
    loop = normalizer.normalize("IP", "[::1]")
    assert loop.indicator_type == "ipv6"
    assert loop.canonical_value == "::1"
    assert loop.ip_classification == "loopback"

    # Mismatched type
    with pytest.raises(IOCValidationError):
        normalizer.normalize("ipv6", "192.0.2.1")
    with pytest.raises(IOCValidationError):
        normalizer.normalize("ipv4", "2001:db8::1")
    with pytest.raises(IOCValidationError):
        normalizer.normalize("ipv4", "999.999.999.999")
    with pytest.raises(IOCValidationError):
        detect_ip_type("not-an-ip")


def test_domain_normalization_idn_and_subdomain_preservation(normalizer: IOCNormalizer):
    d1 = normalizer.normalize("domain", "Suspicious.Example.")
    d2 = normalizer.normalize("domain", "suspicious[.]example")
    assert d1.canonical_value == d2.canonical_value == "suspicious.example"
    assert d1.ioc_id == d2.ioc_id
    assert d1.display_value == "suspicious[.]example"
    assert "reserved_synthetic_domain" in d1.tags

    # Subdomains must NOT collapse to parent domain
    sub = normalizer.normalize("domain", "login.suspicious.example")
    assert sub.canonical_value == "login.suspicious.example"
    assert sub.ioc_id != d1.ioc_id

    # Common public infrastructure tagged
    common = normalizer.normalize("domain", "GMAIL.COM.")
    assert common.is_common_infrastructure is True
    assert "common_infrastructure" in common.tags

    # Internationalized domain (Unicode and punycode resolve identically)
    idn_uni = normalizer.normalize("domain", "bücher.example")
    idn_puny = normalizer.normalize("domain", "xn--bcher-kva.example")
    assert idn_uni.canonical_value == idn_puny.canonical_value == "xn--bcher-kva.example"
    assert idn_uni.ioc_id == idn_puny.ioc_id
    assert idn_uni.unicode_form == "bücher.example"
    assert "internationalized_domain" in idn_uni.tags
    assert "punycode" in idn_uni.tags

    # Malformed domains rejected
    for bad in ("", "localhost", "bad domain.example", "http://a.example", "-bad.example", "a..example", "192.0.2.1", "123.456"):
        with pytest.raises(IOCValidationError):
            normalizer.normalize("domain", bad)


def test_url_normalization_query_preservation_and_redaction(normalizer: IOCNormalizer):
    u1 = normalizer.normalize("url", "HTTPS://Suspicious.Example:443/login?a=1&b=2")
    u2 = normalizer.normalize("url", "hxxps://suspicious[.]example/login?a=1&b=2")
    assert u1.canonical_value == u2.canonical_value == "https://suspicious.example/login?a=1&b=2"
    assert u1.ioc_id == u2.ioc_id
    assert u1.display_value == "hxxps://suspicious[.]example/login?a=1&b=2"

    # Non-default port preserved
    u_port = normalizer.normalize("url", "http://suspicious.example:8080/panel")
    assert ":8080" in u_port.canonical_value
    assert "non_tls_http" in u_port.tags

    # Different query parameters remain distinct indicators
    u_other = normalizer.normalize("url", "https://suspicious.example/login?a=1&b=9")
    assert u_other.ioc_id != u1.ioc_id

    # Sensitive credentials & query tokens redacted from display value
    u_secret = normalizer.normalize("url", "https://alice:hunter2@suspicious.example/reset?token=SECRET123&ref=mail")
    assert u_secret.redacted is True
    assert "hunter2" not in u_secret.display_value
    assert "SECRET123" not in u_secret.display_value
    assert "REDACTED" in u_secret.display_value
    assert "contains_userinfo" in u_secret.tags
    assert "sensitive_query_redacted" in u_secret.tags

    # Dangerous & unsupported schemes rejected
    for bad in (
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "ftp://files.example/a",
        "https://suspicious.example/with space",
        "not-a-url",
    ):
        with pytest.raises(IOCValidationError):
            normalizer.normalize("url", bad)


def test_email_normalization_preserves_local_part(normalizer: IOCNormalizer):
    e1 = normalizer.normalize("email", "Alice.Smith@Suspicious.Example.")
    e2 = normalizer.normalize("email", "alice.smith@suspicious.example")
    # Local-part case preserved, domain lowercased
    assert e1.canonical_value == "Alice.Smith@suspicious.example"
    assert e2.canonical_value == "alice.smith@suspicious.example"
    assert e1.ioc_id != e2.ioc_id
    assert e1.display_value == "Alice.Smith[@]suspicious[.]example"
    assert defang_email("bob@evil.example") == "bob[@]evil[.]example"

    # Defanged email refanged for parsing
    e_def = normalizer.normalize("email", "user[@]phish[.]example")
    assert e_def.canonical_value == "user@phish.example"

    for bad in ("no-at-sign", "a@@b.example", ".dot@b.example", "a@localhost", "a b@c.example"):
        with pytest.raises(IOCValidationError):
            normalizer.normalize("email", bad)


def test_hash_validation_and_type_separation(normalizer: IOCNormalizer):
    md5_val = "5D41402ABC4B2A76B9719D911017C592"
    sha1_val = "AAF4C61DDCC5E8A2DABEDE0F3B482CD9AEA9434D"
    sha256_val = "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824"

    h_md5 = normalizer.normalize("md5", md5_val)
    h_sha1 = normalizer.normalize("sha1", sha1_val)
    h_sha256 = normalizer.normalize("sha256", sha256_val)

    assert h_md5.canonical_value == md5_val.lower()
    assert h_sha1.canonical_value == sha1_val.lower()
    assert h_sha256.canonical_value == sha256_val.lower()
    assert len({h_md5.ioc_id, h_sha1.ioc_id, h_sha256.ioc_id}) == 3
    assert defang_indicator("sha256", sha256_val.lower()) == sha256_val.lower()

    # Wrong length / non-hex rejected
    with pytest.raises(IOCValidationError):
        normalizer.normalize("md5", sha256_val)
    with pytest.raises(IOCValidationError):
        normalizer.normalize("sha256", "z" * 64)
    with pytest.raises(IOCValidationError):
        normalizer.normalize("sha1", "deadbeef")


def test_deterministic_ids_and_invalid_inputs(normalizer: IOCNormalizer):
    assert stable_ioc_id("domain", "a.example") == stable_ioc_id("DOMAIN", "a.example")
    assert stable_ioc_id("domain", "a.example") != stable_ioc_id("url", "a.example")
    with pytest.raises(IOCValidationError):
        normalizer.normalize("unknown_type", "abc")
    with pytest.raises(IOCValidationError):
        normalizer.normalize("domain", "a.example\x00evil")
    with pytest.raises(IOCValidationError):
        normalizer.normalize("url", "https://a.example/" + "x" * 2100)
