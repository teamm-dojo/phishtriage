# PhishTriage — Module 13 Implementation Guide (Dashboard & Reports)

## 1. Objective

Per `PhishTriage_Roadmap.pptx` (Slide 17 · **M13 · Dashboard and reports**):
- Upgrade the UI into a multi-panel analyst workbench (`GET /dashboard`) combining **Case Queue**, **History**, and **Samples** tabs on the left rail with a **10-domain inspector** on the right.
- Expose analyst notes & status workflow alongside all 10 triage domains (**Parser**, **Auth**, **URLs**, **Attachments**, **YARA**, **Rules**, **IOCs**, **Risk Scoring**, **SOC Escalation**, **Notes & History**).
- Export single-case investigation reports in **JSON**, **Markdown**, and **printable HTML** with escaped untrusted content and defanged URLs/IOCs.

## 2. Package Layout (`app/reporting/` & `app/routes/`)

| File | Responsibility |
| --- | --- |
| `app/reporting/exceptions.py` | `ReportError`, `ReportValidationError`, `ReportNotFoundError` |
| `app/reporting/models.py` | `REPORT_DOMAINS`, `REPORT_DOMAIN_KEYS`, `SUPPORTED_REPORT_FORMATS`, `CaseReport` |
| `app/reporting/builder.py` | `ReportBuilder` & `build_case_report()` aggregating all 10 domains offline with graceful degradation |
| `app/reporting/renderers.py` | `render_json_report()`, `render_markdown_report()`, `render_html_report()` |
| `app/reporting/__init__.py` | Public module exports |
| `app/routes/reporting.py` | Flask blueprint `reporting_bp` (`/dashboard`, `/api/dashboard/overview`, `/api/cases/<id>/report*`) |
| `app/routes/__init__.py` | Route blueprint package exports |
| `app/templates/dashboard.html` | Multi-panel analyst workbench template (`workbench-body` scoped; `landing.html` untouched) |
| `app/static/css/dashboard.css` | Concentric segmented tracks, KPI strip, split-rail & 10-domain grid layout |
| `app/static/js/dashboard.js` | Safe DOM client wiring Queue/History/Samples tabs, 10 domain panels, workflow updates & exports |

## 3. Graceful Degradation & Pipeline Consistency

- `ReportBuilder.build_case_report()` inspects each domain independently in memory and degrades gracefully (`status="DEGRADED"` or `UNAVAILABLE` when optional dependencies such as `yara-python` are absent) so the remaining domains still populate and export cleanly.
- All outputs avoid double-defanging (`hxxps://...[.]`) while neutralizing every active `http://`, `https://`, and `ftp://` scheme across headers, MIME bodies, URLs, IOCs, escalation advisories, and analyst notes.
