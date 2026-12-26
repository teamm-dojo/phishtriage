"""Security tests for Module 13 escaped reports, URL defanging, and safe DOM UI."""

from __future__ import annotations

from pathlib import Path

from app import create_app

APP_ROOT = Path(__file__).resolve().parents[1] / "app"


def _client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "reporting_security.db"),
        }
    )
    return app.test_client()


def test_reports_escape_xss_markdown_and_defang_all_urls(tmp_path: Path):
    client = _client(tmp_path)

    xss_eml = "\r\n".join(
        [
            'From: "<script>alert(1)</script>" <spoof@phish-sec.example>',
            "To: victim@corp.example",
            'Subject: Urgent <img src=x onerror=alert(2)> [click](https://evil-xss.example/p)',
            "Message-ID: <xss-test-001@phish-sec.example>",
            "MIME-Version: 1.0",
            'Content-Type: text/plain; charset="utf-8"',
            "",
            "Visit https://evil-xss.example/login?user=victim and ```<script>alert(3)</script>```",
        ]
    )

    created = client.post("/api/cases", json={"raw_email": xss_eml, "priority": "HIGH"})
    assert created.status_code == 201
    case_id = created.json["id"]

    client.post(
        f"/api/cases/{case_id}/notes",
        json={
            "author": "<script>xssAuthor()</script>",
            "note": 'Note with <svg onload=alert(4)> and [bad](http://drop.evil.example/a) ```break```',
        },
    )

    # Printable HTML must escape every HTML/JS tag, forbid scripts via CSP, and defang URLs
    html_res = client.get(f"/api/cases/{case_id}/report/html")
    assert html_res.status_code == 200
    html_body = html_res.get_data(as_text=True)

    assert "default-src 'none'" in html_body
    assert "<script" not in html_body.lower()
    assert "<img " not in html_body.lower()
    assert "<svg " not in html_body.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_body
    assert "http://" not in html_body.lower()
    assert "https://" not in html_body.lower()
    assert "hxxps://evil-xss[.]example" in html_body

    # Markdown must escape HTML tags, break [label](url) links, guard triple backticks, and defang URLs
    md_res = client.get(f"/api/cases/{case_id}/report/markdown")
    assert md_res.status_code == 200
    md_body = md_res.get_data(as_text=True)

    assert "<script" not in md_body.lower()
    assert "<img " not in md_body.lower()
    assert "<svg " not in md_body.lower()
    assert "[click](" not in md_body
    assert "[bad](" not in md_body
    assert "http://" not in md_body.lower()
    assert "https://" not in md_body.lower()
    assert "hxxps://evil-xss[.]example" in md_body

    # JSON must defang all URLs
    json_res = client.get(f"/api/cases/{case_id}/report/json")
    assert json_res.status_code == 200
    json_body = json_res.get_data(as_text=True)
    assert "http://" not in json_body.lower()
    assert "https://" not in json_body.lower()
    assert "hxxps://evil-xss[.]example" in json_body


def test_dashboard_js_uses_safe_dom_apis_only():
    dash_js = (APP_ROOT / "static" / "js" / "dashboard.js").read_text(encoding="utf-8")
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in dash_js
