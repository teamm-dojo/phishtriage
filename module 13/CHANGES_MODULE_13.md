# PhishTriage — Module 13 Changes Summary

Built on top of Module 12 following `PhishTriage_Roadmap.pptx` (M13 · Dashboard and reports).

## Added

### Reporting & Routes (`app/reporting/` & `app/routes/`)
- `app/reporting/__init__.py` — Public exports for Module 13 reporting engine.
- `app/reporting/exceptions.py` — `ReportError`, `ReportValidationError`, `ReportNotFoundError`.
- `app/reporting/models.py` — `REPORT_DOMAINS` (10 canonical domains), `SUPPORTED_REPORT_FORMATS`, and `CaseReport`.
- `app/reporting/builder.py` — `ReportBuilder` & `build_case_report()` assembling all 10 domains offline with graceful degradation and recursive URL defanging.
- `app/reporting/renderers.py` — `render_json_report()`, escaped & defanged `render_markdown_report()`, and printable CSP-hardened `render_html_report()`.
- `app/routes/__init__.py` & `app/routes/reporting.py` — `reporting_bp` exposing `/dashboard`, `/api/dashboard/overview`, `/api/cases/<case_id>/report`, and `/report/{json,markdown,html}`.

### Multi-Panel Workbench UI (Non-Home Only)
- `app/templates/dashboard.html`, `app/static/css/dashboard.css`, `app/static/js/dashboard.js` — Split two-column analyst workbench with **Case Queue / History / Samples** rail tabs, **10-domain** inspector panels, live workflow status/priority updates, analyst notes, report previews, and `.md` / `.json` / printable HTML exports.

### Automated Tests
- `tests/test_reporting_engine.py`
- `tests/test_reporting_api.py`
- `tests/test_reporting_integration.py`
- `tests/test_reporting_security.py`

### Documentation & Study Deliverables
- `docs/MODULE_13_IMPLEMENTATION.md`
- `docs/MODULE_13_REPORTING_REFERENCE.md`
- `docs/MODULE_13_API_REFERENCE.md`
- `docs/MODULE_13_SECURITY_REPORT.md`
- `docs/MODULE_13_TEST_REPORT.md`
- `CHANGES_MODULE_13.md`
- `STUDY_NOTES_MODULE_13.md`
- `PRESENTATION_MODULE_13.md`
- `PRESENTATION_QA_MODULE_13.md`

## Modified
- `app/__init__.py` — Registered `reporting_bp`.
- `app/static/js/common.js`, `app/static/js/agent-relay.js`, `app/templates/workbench.html` — Added `Analyst Dashboard` (`/dashboard`) to the Staggered Menu and `AgentRelay` router (`12 Modules`).
- `app/templates/cases.html`, `app/static/js/cases.js` — Added `Open in Dashboard` and direct `.md` / `.json` / Printable HTML export links on Case Detail.
- `README.md` — Documented Module 13 Analyst Dashboard & Reports.
