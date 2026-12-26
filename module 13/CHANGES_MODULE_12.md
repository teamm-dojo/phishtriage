# PhishTriage — Module 12 Changes Summary

Built on top of Module 11 following `PhishTriage_Roadmap.pptx` (M12 · SOC escalation).

## Added

### SOC Escalation Package (`app/escalation/`)
- `app/escalation/__init__.py` — Public exports for Module 12.
- `app/escalation/exceptions.py` — `EscalationError`, `EscalationValidationError`, `EscalationNotFoundError`.
- `app/escalation/models.py` — Typed JSON-ready models (`EscalationPlan`, `ContainmentAction`, `IOCContainmentTarget`, `ExcludedIndicatorNote`, `UserAdvisoryDraft`), SOC tiers (`TIER_1_CLOSE`, `TIER_1_MONITOR`, `TIER_2_IR`, `TIER_3_CSIRT`), control planes (`gateway`, `proxy`, `edr`, `iam`, `soc`), and `P1`–`P3` priorities.
- `app/escalation/schema.py` — Versioned `escalation_schema_migrations` v1 schema (`case_escalations` table).
- `app/escalation/advisor.py` — `EscalationAdvisor` and `advise_escalation()` mapping Module 11 scores and Module 10 IOCs/correlations to SOC tiers, IOC containment targets, P1–P3 actions, and defanged end-user advisories.
- `app/escalation/service.py` — `EscalationService` for SQLite persistence (`BEGIN IMMEDIATE` + bounded retry), case workflow application, batch escalation, and queue/summary stats.

### API & Frontend
- `app/escalation_api.py` — Flask blueprint exposing `/api/escalation/config`, `/api/escalation/stats`, `/api/escalation/advise`, and `/api/escalation/escalate-cases`.
- `app/templates/escalation.html` & `app/static/js/escalation.js` — Dedicated `/escalation` SOC Escalation workbench using safe DOM APIs only.

### Automated Tests (10 new Module 12 tests)
- `tests/test_escalation_advisor.py`
- `tests/test_escalation_integration.py`
- `tests/test_escalation_api.py`
- `tests/test_escalation_security.py`

### Documentation & Educational Deliverables
- `docs/MODULE_12_IMPLEMENTATION.md`
- `docs/MODULE_12_ESCALATION_REFERENCE.md`
- `docs/MODULE_12_API_REFERENCE.md`
- `docs/MODULE_12_SECURITY_REPORT.md`
- `docs/MODULE_12_TEST_REPORT.md`
- `CHANGES_MODULE_12.md`
- `STUDY_NOTES_MODULE_12.md`
- `PRESENTATION_MODULE_12.md`
- `PRESENTATION_QA_MODULE_12.md`

## Modified
- `app/__init__.py` — Registered `escalation_bp` and added `/escalation` route.
- `app/storage/migrations.py` — Triggered `apply_escalation_migrations(conn)` automatically.
- `app/storage/repository.py` — Computed and persisted `EscalationPlan` (`case_escalations`) during `create_case()`.
- `app/ingestion/models.py` & `app/ingestion/service.py` — Added `escalation_plan` to `IngestedMessageResult` and `parsed_email`.
- `app/cases.py` — Added `GET /api/cases/<case_id>/escalation` and `POST /api/cases/<case_id>/escalation`.
- `app/templates/cases.html`, `app/static/js/cases.js`, `app/static/js/common.js`, `app/static/js/agent-relay.js`, `app/templates/workbench.html` — Added Case Detail SOC Escalation Playbook panel, Staggered Menu entry, and `AgentRelay` router entry (`11 Modules`).
- `README.md` — Documented Module 12 SOC Escalation.
