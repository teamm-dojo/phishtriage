# PhishTriage — Module 11 Changes Summary

Built on top of Module 10 (`module 10/`) following `PhishTriage_Roadmap.pptx` (M11 · Risk scoring).

## Added

### Risk Scoring Package (`app/scoring/`)
- `app/scoring/__init__.py` — Public exports for Module 11.
- `app/scoring/exceptions.py` — `ScoringError`, `ScoringValidationError`, `CaseAssessmentNotFoundError`.
- `app/scoring/models.py` — Typed JSON-ready models (`RiskAssessment`, `CategoryScore`, `ScoringContribution`, `ScoringConfig`), risk band classifier (`Benign` < 20, `Low` 20–39.99, `Suspicious` 40–69.99, `High` >= 70), threat classes (`benign`, `credential_phish`, `bec`, `malware`, `suspicious`), and confidence levels (`low`, `medium`, `high`).
- `app/scoring/schema.py` — Versioned `scoring_schema_migrations` v1 schema (`case_assessments` table) preserving Module 03 (`schema_migrations`) and Module 10 (`ioc_schema_migrations`).
- `app/scoring/engine.py` — Deterministic, offline `RiskScoringEngine` implementing capped additive category scoring (`headers`: 20, `authentication`: 30, `urls`: 40, `attachments`: 40, `yara`: 20, `composite`: 35, `ioc_intelligence`: 25), duplicate finding deduplication, threat class affinity classification, and corroboration-driven confidence scoring.
- `app/scoring/service.py` — SQLite persistence (`BEGIN IMMEDIATE` + bounded retry), case scoring/rescoring, batch scoring, and aggregate scoring statistics.

### API & Frontend
- `app/scoring_api.py` — Flask blueprint exposing `/api/scoring/config`, `/api/scoring/stats`, `/api/scoring/evaluate`, and `/api/scoring/score-cases`.
- `app/templates/scoring.html` & `app/static/js/scoring.js` — Dedicated `/scoring` Risk Scoring workbench using safe DOM APIs only (`createElement`, `textContent`, `replaceChildren`).

### Automated Tests (16 new Module 11 tests)
- `tests/test_scoring_engine.py`
- `tests/test_scoring_integration.py`
- `tests/test_scoring_api.py`
- `tests/test_scoring_security.py`

### Documentation & Educational Deliverables
- `docs/MODULE_11_IMPLEMENTATION.md`
- `docs/MODULE_11_SCORING_REFERENCE.md`
- `docs/MODULE_11_API_REFERENCE.md`
- `docs/MODULE_11_SECURITY_REPORT.md`
- `docs/MODULE_11_TEST_REPORT.md`
- `CHANGES_MODULE_11.md`
- `STUDY_NOTES_MODULE_11.md`
- `PRESENTATION_MODULE_11.md`
- `PRESENTATION_QA_MODULE_11.md`

## Modified
- `app/__init__.py` — Registered `scoring_bp` and added `/scoring` route.
- `app/storage/migrations.py` — Triggered `apply_scoring_migrations(conn)` automatically.
- `app/storage/repository.py` — Computed and persisted Module 11 `RiskAssessment` (`case_assessments` + `cases.risk_score` / `cases.threat_class`) during `create_case()` reusing precomputed outputs.
- `app/ingestion/models.py` & `app/ingestion/service.py` — Populated `risk_assessment` on `IngestedMessageResult` reusing upstream analyzer outputs.
- `app/cases.py` — Added `GET /api/cases/<case_id>/score` and `POST /api/cases/<case_id>/score`.
- `app/templates/cases.html`, `app/static/js/cases.js`, `app/static/js/common.js` — Added Risk Assessment panel, Re-score button, and `/scoring` navigation link.
- `tests/test_cases_api.py`, `tests/test_storage.py`, `tests/test_rule_api.py`, `tests/test_rule_integration.py`, `tests/test_ioc_correlation.py` — Updated historical `risk_score is None` / `threat_class is None` case assertions to validate populated Module 11 values.
- `README.md` — Documented Module 11 Risk Scoring.
