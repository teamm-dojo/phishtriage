# PhishTriage — Module 13 Presentation Deck Notes

## Slide 1 — Module 13: Dashboard & Multi-Format Reports
- **Goal**: Turn Phases A–E (Modules 01–12) into a cohesive multi-panel analyst workbench with exportable, escaped, defanged investigation reports.

## Slide 2 — Split-Rail Analyst Workbench (`/dashboard`)
- **Left Rail (`Case Queue`, `History`, `Samples`)**: Search active cases, review archived history, or one-click triage synthetic samples directly into persistent cases.
- **Right Inspector (`All 10 Domains`)**: Toggle between full 10-panel view and focused domain tabs, update workflow status/priority, record analyst notes, and export reports.

## Slide 3 — Report Engine (`app/reporting/` & `app/routes/`)
- `ReportBuilder` aggregates Parser (M02), Auth (M05), URLs (M06), Attachments (M07), YARA (M08), Rules (M09), IOCs (M10), Risk Scoring (M11), SOC Escalation (M12), and Notes/Audit History (M03) offline with graceful degradation.
- Exports: JSON (`/report/json`), escaped Markdown (`/report/markdown`), and printable CSP-hardened HTML (`/report/html`).
