# PhishTriage — Module 11 Presentation: Risk Scoring Engine

## Slide 1: Title
- **PhishTriage — Module 11**
- **Risk Scoring & Threat Classification Engine**
- Turns Module 09 Rule Findings and Module 10 IOC Intelligence into an explainable `0–100` score, risk band, threat class, and corroboration confidence level.

## Slide 2: Objective & Design Goals
- **Deterministic**: Identical inputs always yield identical scores, bands, classes, and ordering.
- **Explainable**: Every point traces back to a category cap, rule/IOC signal, and analyst reason.
- **Corroboration-driven**: Single-category spikes are capped so `High` (`>= 70`) requires multi-domain evidence.
- **Strictly Offline**: Zero outbound network calls, zero attachment execution, zero URL fetches.

## Slide 3: Capped Additive Category Architecture
- 7 bounded categories (`headers` 20, `authentication` 30, `urls` 40, `attachments` 40, `yara` 20, `composite` 35, `ioc_intelligence` 25).
- Deduplicates duplicate findings by `finding_id` / `(rule_id, affected_target)`.
- Excludes internal/private/documentation IPs and common public infrastructure (`gmail.com`, etc.) from IOC score inflation.

## Slide 4: Risk Bands & Threat Classes
- **Bands**: `Benign` (`<20`), `Low` (`20–39`), `Suspicious` (`40–69`), `High` (`>=70`).
- **Classes**: `BEC`, `Credential Phish`, `Malware` (plus `Benign` / `Suspicious`).
- **Confidence**: `low`, `medium`, `high` derived from independent signal domain corroboration and analyzer completeness.

## Slide 5: Workbench & API Integration
- `app/scoring/` (`engine.py`, `service.py`, `models.py`, `schema.py`, `exceptions.py`).
- `app/scoring_api.py`: `/api/scoring/config`, `/api/scoring/stats`, `/api/scoring/evaluate`, `/api/scoring/score-cases`.
- `app/cases.py`: `GET/POST /api/cases/<id>/score` + `cases.risk_score` & `cases.threat_class` populated automatically on case creation.
- Dedicated `/scoring` workbench UI + Case Detail Risk Assessment panel (XSS-safe DOM rendering).

## Slide 6: Verification Results
- 16 new Module 11 tests (`test_scoring_engine.py`, `test_scoring_integration.py`, `test_scoring_api.py`, `test_scoring_security.py`).
- 54 passed in 5.05s across Module 11 + core integration test suite.
- `node --check` passed on `scoring.js`, `cases.js`, `common.js`.
