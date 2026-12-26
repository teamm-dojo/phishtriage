# Module 11 Implementation — Risk Scoring Engine

## 1. Overview

Module 11 extends PhishTriage with an offline, deterministic, and explainable **Risk Scoring Engine** (`app/scoring/`) that transforms Module 09 YAML rule findings and Module 10 IOC intelligence (offline threat feeds and cross-case correlations) into:

- A bounded **0–100 risk score** using capped additive category scoring
- A **risk band**: `Benign` (`< 20`), `Low` (`20–39.99`), `Suspicious` (`40–69.99`), `High` (`70–100`)
- A **threat class**: `benign`, `credential_phish`, `bec`, `malware`, or `suspicious`
- A **corroboration-driven confidence level**: `low`, `medium`, or `high` (with numeric confidence score and explicit reasoning)

## 2. Package Architecture

```text
app/
  scoring/
    __init__.py      # Public package exports
    exceptions.py    # ScoringError, ScoringValidationError, CaseAssessmentNotFoundError
    models.py        # RiskAssessment, CategoryScore, ScoringContribution, ScoringConfig, bands & classes
    schema.py        # Versioned scoring_schema_migrations v1 (case_assessments table)
    engine.py        # RiskScoringEngine (capped additive scoring, threat class, corroboration confidence)
    service.py       # ScoringService (SQLite persistence, case rescoring, aggregate stats)
  scoring_api.py     # Flask blueprint (/api/scoring/*)
  templates/
    scoring.html     # Dedicated /scoring Risk Scoring workbench
  static/js/
    scoring.js       # Safe DOM client (createElement/textContent/replaceChildren)
```

## 3. Integration Points

- **Schema & Migrations (`app/storage/migrations.py`, `app/scoring/schema.py`)**: Automatically applies `scoring_schema_migrations` v1 (`case_assessments` table) without altering Module 03 (`schema_migrations`) or Module 10 (`ioc_schema_migrations`).
- **Case Creation (`app/storage/repository.py`)**: `CaseRepository.create_case()` reuses precomputed Module 09 `rule_report` and Module 10 `case_iocs`, persists the `case_assessments` row, and populates `cases.risk_score` and `cases.threat_class` inside the creation transaction.
- **Ingestion (`app/ingestion/service.py`, `app/ingestion/models.py`)**: Populates `risk_assessment` on `IngestedMessageResult` and `parsed_email` while reusing the single Module 08 YARA scan and Module 09 rule evaluation.
- **Cases API & UI (`app/cases.py`, `app/templates/cases.html`, `app/static/js/cases.js`)**: Added `GET /api/cases/<case_id>/score` and `POST /api/cases/<case_id>/score`, plus Case Detail Risk Assessment summary badges and a **Re-score Case** control.
- **Frontend Navigation (`app/static/js/common.js`, `app/__init__.py`)**: Added `/scoring` route and Staggered Menu navigation entry.
