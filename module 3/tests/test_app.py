import io
import pytest
from app import create_app


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


def test_health_endpoint(client):
    response = client.get('/health')
    assert response.status_code == 200
    assert response.json["status"] == "healthy"


def test_parse_endpoint_with_json(client):
    raw_email = (
        "Received: from mail.sender.example ([203.0.113.25]) by mx.target.example "
        "with ESMTPS id xyz; Tue, 15 Jan 2024 10:00:00 +0000\r\n"
        "From: Alice <alice@sender.example>\r\n"
        "To: Bob <bob@target.example>\r\n"
        "Subject: Test PhishTriage\r\n"
        "Date: Tue, 15 Jan 2024 10:00:00 +0000\r\n"
        "\r\n"
        "Hello Bob.\r\n"
    )
    response = client.post('/parse', json={"raw_email": raw_email})
    assert response.status_code == 200
    data = response.json
    assert data["headers"]["subject"] == "Test PhishTriage"
    assert data["headers"]["sender"]["address"] == "alice@sender.example"
    assert data["delivery_path"]["origin_ip"] == "203.0.113.25"
    assert data["body"]["plain_text"] == "Hello Bob.\r\n"


def test_parse_endpoint_with_file_upload(client):
    eml_bytes = (
        b"From: alerts@example.org\r\n"
        b"To: user@example.com\r\n"
        b"Subject: Uploaded EML\r\n"
        b"\r\n"
        b"Uploaded body.\r\n"
    )
    response = client.post(
        '/parse',
        data={"file": (io.BytesIO(eml_bytes), "test.eml")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert response.json["headers"]["subject"] == "Uploaded EML"
    assert response.json["body"]["plain_text"] == "Uploaded body.\r\n"


def test_parse_endpoint_rejects_empty_or_missing_payload(client):
    missing_resp = client.post('/parse')
    assert missing_resp.status_code == 400

    empty_resp = client.post('/parse', json={"raw_email": "   "})
    assert empty_resp.status_code == 400


def test_index_renders_clean_landing_page(client):
    response = client.get('/')
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "PhishTriage" in html
    assert 'id="staggered-menu-mount"' in html
    assert 'id="gradient-ascii-wrapper"' in html
    assert 'id="particle-text-wrapper"' in html
    assert 'href="/workbench"' in html
    # Landing page is clean and redirects/links to /workbench instead of hosting the heavy form directly
    assert 'id="launch-workbench-btn"' in html


def test_workbench_renders_web_frontend(client):
    response = client.get('/workbench')
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "PhishTriage" in html
    assert 'id="parse-form"' in html
    assert 'name="file"' in html


def test_workbench_form_file_upload(client):
    eml_bytes = (
        b"From: sender@example.com\r\n"
        b"To: analyst@example.com\r\n"
        b"Subject: Web Upload Test\r\n"
        b"\r\n"
        b"Uploaded via Flask web form.\r\n"
    )
    response = client.post(
        '/workbench',
        data={"file": (io.BytesIO(eml_bytes), "web_test.eml"), "raw_email": ""},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "Web Upload Test" in html
    assert 'id="initial-result-data"' in html


def test_workbench_form_raw_email_and_empty_error(client):
    ok_resp = client.post(
        '/workbench',
        data={"raw_email": "From: a@example.com\r\nSubject: Form Raw\r\n\r\nBody text"},
    )
    assert ok_resp.status_code == 200
    assert "Form Raw" in ok_resp.get_data(as_text=True)

    err_resp = client.post('/workbench', data={"raw_email": "   "})
    assert err_resp.status_code == 400
    assert "Email content cannot be empty." in err_resp.get_data(as_text=True)


def test_landing_page_assets_and_structure(client):
    response = client.get('/landing')
    assert response.status_code == 200
    html = response.get_data(as_text=True)

    # Required CDN dependencies
    assert "cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/gsap.min.js" in html
    assert "cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" in html
    assert "fonts.googleapis.com/css2?family=Plus+Jakarta+Sans" in html
    assert "JetBrains+Mono" in html

    # Ported static asset references
    assert "/static/css/particle-text.css" in html
    assert "/static/css/staggered-menu.css" in html
    assert "/static/js/gradient-ascii.js" in html
    assert "/static/js/particle-text.js" in html
    assert "/static/js/staggered-menu.js" in html

    # DOM mounts & IDs
    assert 'id="staggered-menu-mount"' in html
    assert 'id="gradient-ascii-wrapper"' in html
    assert 'id="particle-text-wrapper"' in html
    assert 'id="particle-text-container"' in html
    assert 'href="/workbench"' in html

    # Adapted project branding & copy
    assert "PhishTriage" in html
    assert "Autonomous Email Threat Defense" in html


def test_static_assets_serve_successfully(client):
    assets = [
        "/static/css/particle-text.css",
        "/static/css/staggered-menu.css",
        "/static/js/gradient-ascii.js",
        "/static/js/particle-text.js",
        "/static/js/staggered-menu.js",
    ]
    for asset in assets:
        resp = client.get(asset)
        assert resp.status_code == 200, f"Failed to serve asset: {asset}"
        assert len(resp.data) > 0, f"Asset is empty: {asset}"
