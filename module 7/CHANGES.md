# Changes Since Initial Scaffolding

This file tracks all additions and modifications made on top of the initial PhishTriage Flask scaffolding (`run.py`, `app/__init__.py` health endpoint, `app/logger.py`, `requirements.txt`, and `tests/test_app.py`).

---

## Summary of Changes

1. **Added Module 02 (`app/parser/`)** — header unfolding & metadata extraction, MIME tree traversal & attachment hashing, and chronological `Received`-hop delivery-path analysis.
2. **Integrated Parser API & Flask Web UI (`app/__init__.py`, `app/templates/`, `app/static/`)** — added `POST /parse`, `GET /`, and `POST /` with a web upload/inspection interface.
3. **Expanded Test Suite (`tests/`)** — added unit and integration tests covering the parser pipeline and Flask web/API routes.
4. **Added Documentation (`README.md`, `CHANGES.md`)** — project overview, usage instructions, and change tracking.

---

## File-by-File Breakdown

### Added Files

| File | Purpose |
| --- | --- |
| `app/parser/__init__.py` | Public exports for the email parser package (`EmailParser`, `parse_email`, models, and helpers). |
| `app/parser/models.py` | Dataclasses (`ParsedEmail`, `EmailHeaders`, `EmailAddress`, `EmailBody`, `BodyPart`, `EmailAttachment`, `DeliveryPath`, `ReceivedHop`) with `.to_dict()`, plus `EmailParseError`. |
| `app/parser/headers.py` | `unfold_raw_headers()`, `decode_mime_header()`, `parse_timestamp_utc()`, and `extract_headers()` for RFC 5322 unfolding, RFC 2047 decoding, sender/timestamp/metadata extraction, and `sender_mismatch` detection. |
| `app/parser/mime.py` | `extract_mime_content()` for recursive MIME traversal, body extraction (`text/plain`, `text/html`) with charset fallbacks (`utf-8`, `latin-1`, `cp1252`), `message/rfc822` isolation, and attachment SHA-256/MD5 hashing. |
| `app/parser/received.py` | `parse_received_header()` and `analyze_received_hops()` for chronological hop ordering, host/IPv4/IPv6/HELO/protocol parsing, transit-delay computation, origin IP detection, and anomaly flags. |
| `app/parser/email_parser.py` | `EmailParser` (`parse`, `parse_file`) and `parse_email()` orchestrating headers, MIME, and Received-hop analysis with `PhishTriageLogger` logging. |
| `app/templates/index.html` | Flask HTML template providing `.eml` drag-and-drop/file upload, raw RFC 5322 input, sample email loader, and structured result panels (including sandboxed `<iframe sandbox="">` HTML preview). |
| `app/static/css/style.css` | Stylesheet for the PhishTriage web interface. |
| `app/static/js/app.js` | Frontend script connecting the upload form to `POST /parse` and `GET /health` and rendering parsed headers, hops, MIME body tabs, and attachments. |
| `app/static/css/particle-text.css` | Styles for interactive canvas particle text title. |
| `app/static/css/staggered-menu.css` | Styles for GSAP-animated multi-layer drawer navigation menu. |
| `app/static/js/gradient-ascii.js` | WebGL2 interactive ASCII shader background engine with click waves and trail distortion. |
| `app/static/js/particle-text.js` | Canvas2D interactive particle text engine with repel physics and gather intro animation. |
| `app/static/js/staggered-menu.js` | GSAP staggered drawer navigation menu component. |
| `app/templates/base.html` | Base Jinja2 layout template with Bootstrap 5, Google Fonts, and GSAP dependencies. |
| `app/templates/landing.html` | Clean, immersive animated landing page featuring interactive WebGL2 ASCII background, Canvas2D particle text, and GSAP staggered menu. |
| `app/templates/workbench.html` | Dedicated email triage workbench page with header unfolding, MIME body tabs, Received-hops table, and attachment hashes. |
| `tests/test_parser.py` | 7 unit tests covering header unfolding, sender mismatch, MIME traversal/attachments/nested `.eml`, charset fallback, Received-hop ordering/delays, IPv6/anomalies, `parse_file`, and `EmailParseError`. |
| `README.md` | Project documentation, structure overview, and run/test instructions. |
| `CHANGES.md` | Dedicated record of changes from the previous scaffolding. |

### Modified Files

| File | What Changed |
| --- | --- |
| `app/__init__.py` | Preserved `GET /health` and `POST /parse`; `GET /` serves clean `landing.html`; added dedicated `GET` and `POST` `/workbench` serving `workbench.html`; `POST /` delegates directly to `/workbench`. |
| `tests/test_app.py` | Expanded to 10 tests covering `/health`, `POST /parse` (JSON, file upload, empty/missing payload), `GET /` clean landing page, `GET` / `POST` `/workbench` behavior, `/landing` structure, and static asset serving verification. |

### Unchanged Files

- `run.py`
- `app/logger.py`
- `requirements.txt`
- `.env`
- `.gitignore`
- `tests/__init__.py`

---

## Verification Status

- `venv/bin/python -m pytest -v`: **83 passed** (42 Module 01–03 baseline tests + 41 new Module 04 tests across `test_ingestion.py`, `test_eml_reader.py`, `test_mbox_reader.py`, `test_upload_validation.py`, `test_sample_library.py`, `test_ingestion_api.py`, `test_ingestion_security.py`).
- Module 03 added `app/storage/`, `app/cases.py`, `.env.example`, Module 03 UI extensions, 4 test files, and `docs/MODULE_03_*.md`.
- Module 04 added `app/ingestion/`, `app/ingestion_api.py`, `samples/` (21 synthetic fixtures + `manifest.json`), Module 04 UI extensions, 7 test files, and `docs/MODULE_04_*.md`. See `docs/MODULE_04_IMPLEMENTATION.md` and `docs/MODULE_04_TEST_REPORT.md` for full details.
- Module 05 added `app/auth/`, `app/auth_api.py`, 3 synthetic auth fixtures in `samples/`, SQLite `email_auth` findings integration, `IngestedMessageResult.email_auth` enrichment, Workbench auth UI panels, 3 test files (`tests/test_auth_parser.py`, `tests/test_auth_analyzer.py`, `tests/test_auth_api.py`), `CHANGES_MODULE_05.md`, and `docs/MODULE_05_IMPLEMENTATION.md`.
- Module 06 added `app/urls/`, `app/urls_api.py`, 2 synthetic URL fixtures in `samples/`, SQLite `url_analyzer` findings integration, `IngestedMessageResult.url_analysis` enrichment, Workbench defanged URL UI panels, 3 test files (`tests/test_url_defanger.py`, `tests/test_url_analyzer.py`, `tests/test_url_api.py`), `CHANGES_MODULE_06.md`, and `docs/MODULE_06_IMPLEMENTATION.md`.
- Module 07 added `app/attachments/`, `app/attachments_api.py`, dedicated `/attachments` page, 4 synthetic attachment fixtures in `samples/`, SQLite `attachment_inspector` findings integration, `IngestedMessageResult.attachment_inspection` enrichment, 3 test files (`tests/test_attachment_magic.py`, `tests/test_attachment_deep.py`, `tests/test_attachment_api.py`), `CHANGES_MODULE_07.md`, and `docs/MODULE_07_IMPLEMENTATION.md`.
