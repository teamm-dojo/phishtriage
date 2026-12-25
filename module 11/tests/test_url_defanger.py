"""Unit tests for Module 06 URL defanging and SafeLinks/redirect unwrapping."""

from __future__ import annotations

from app.urls import defang_host, defang_text, defang_url, unwrap_url_chain


def test_defang_url_schemes_hosts_and_ips():
    assert defang_url("https://verify-login.invalid/session?id=1.2") == (
        "hxxps://verify-login[.]invalid/session?id=1.2"
    )
    assert defang_url("http://203.0.113.45:8080/login") == (
        "hxxp://203[.]0[.]113[.]45:8080/login"
    )
    assert defang_url("https://[2001:db8::1]/admin") == (
        "hxxps://[2001[:]db8[:][:]1]/admin"
    )
    assert defang_url("javascript:alert(1)") == "javascript[:]alert(1)"
    assert defang_url("data:text/html,<script>1</script>") == (
        "data[:]text/html,<script>1</script>"
    )
    assert defang_host("mail.bank.example") == "mail[.]bank[.]example"
    assert defang_text("Open https://drive.northwind.example/doc now") == (
        "Open hxxps://drive[.]northwind[.]example/doc now"
    )


def test_unwrap_microsoft_safelinks_google_and_nested_redirects():
    safelink = (
        "https://nam01.safelinks.protection.outlook.com/"
        "?url=https%3A%2F%2Fwww.google.com%2Furl%3Fq%3Dhttps%253A%252F%252Fevil.invalid%252Flogin"
        "&data=05"
    )
    final_url, chain, reasons = unwrap_url_chain(safelink)
    assert final_url == "https://evil.invalid/login"
    assert len(chain) == 3
    assert reasons == ["microsoft_safelinks", "google_redirect"]


def test_unwrap_proofpoint_v2_v3_and_mimecast():
    pp_v2 = (
        "https://urldefense.proofpoint.com/v2/url"
        "?u=https-3A__login.evil.invalid_auth&d=DwMFAg"
    )
    final_v2, _, reasons_v2 = unwrap_url_chain(pp_v2)
    assert final_v2 == "https://login.evil.invalid/auth"
    assert reasons_v2 == ["proofpoint_urldefense_v2"]

    pp_v3 = (
        "https://urldefense.com/v3/__https://phish.invalid/verify*-3Ftoken*-3D1__;!!ABC!"
    )
    final_v3, _, reasons_v3 = unwrap_url_chain(pp_v3)
    assert final_v3 == "https://phish.invalid/verify?token=1"
    assert reasons_v3 == ["proofpoint_urldefense_v3"]

    mimecast = "https://protect-us.mimecast.com/s/xyz?domain=portal.evil.invalid"
    final_mc, _, reasons_mc = unwrap_url_chain(mimecast)
    assert final_mc == "https://portal.evil.invalid"
    assert reasons_mc == ["mimecast_protect"]


def test_unwrap_prevents_infinite_redirect_loops():
    loop = "https://redir.example/go?url=https%3A%2F%2Fredir.example%2Fgo%3Furl%3Dhttps%253A%252F%252Fredir.example%252Fgo"
    final_url, chain, reasons = unwrap_url_chain(loop, max_depth=3)
    assert len(chain) <= 4
    assert len(reasons) <= 3
    assert final_url.startswith("https://")
