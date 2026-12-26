# PhishTriage — Module 09 Implementation Guide

## Overview

Module 09 implements a **deterministic, configurable, offline, explainable YAML detection rule engine** on top of the cumulative Modules 01–08 application copied from `module 8/` (submission commit `4a538a5ffb041f9cb77b60e73c6293884be62432`).

All work resides strictly inside `/home/paachu/phishtriage/module 9/`. Earlier module directories remain untouched.

## Environment & Dependencies

- **Python:** `3.12.16` (system Python 3.14 is intentionally avoided due to `yara-python` / OpenSSL 4.1.0 build issues)
- **Flask:** `3.0.2`
- **Native YARA:** `yara-python==4.5.4`
- **YAML Parser:** `PyYAML==6.0.5` (pinned in `requirements.txt`)
- **dotenv / testing:** `python-dotenv==1.0.1`, `pytest==8.0.0` (plus `pytest-cov==7.1.0` in venv for coverage measurement)

## Architecture

```text
EML / Raw Email / MBOX / Synthetic Sample / Stored Case
                        │
        ┌───────────────┼───────────────┬──────────────────┬────────────────┐
        ▼               ▼               ▼                  ▼                ▼
   Module 02        Module 05       Module 06          Module 07        Module 08
  Email Parser     Email Auth      URL Analyzer       Attachments     Native YARA
        └───────────────┴───────────────┴──────────────────┴────────────────┘
                                        ▼
                      app/detection/evidence_adapter.py
            (normalizes fields, trust, verification & per-attachment context)
                                        ▼
                        app/detection/rule_engine.py
           (declarative YAML rules from rules/detection/*.yaml via rule_loader.py
                    and rule_validator.py; Kleene 3-valued logic)
                                        ▼
                   RuleEvaluationReport + RuleFinding[]
        ┌───────────────────────────────┴───────────────────────────────┐
        ▼                                                               ▼
   SQLite `findings` table                                    REST API & /rules UI
   (source_module="rule_engine",                              GET /api/rules
    idempotent finding_id dedup)                              POST /api/rules/evaluate
                                                              GET /api/cases/<id>/rules
                                                              GET /rules
```

## Key Components

| File | Responsibility |
| --- | --- |
| `app/detection/rule_models.py` | Typed dataclasses (`RuleConfig`, `DetectionRule`, `RuleInventory`, `RuleFinding`, `RuleEvaluationEntry`, `RuleEvaluationReport`), constants, and deterministic `stable_finding_id()`. |
| `app/detection/rule_validator.py` | Safe YAML loader (`_SafeUniqueKeyLoader`) rejecting duplicate keys, alias bombs, deep nesting, and unsafe constructors; strict schema, operator, and evidence path allowlist (`APPROVED_EVIDENCE_PATHS`). |
| `app/detection/rule_loader.py` | Approved-root containment, symlink/traversal rejection, file-size and total-rule caps, deterministic sorting, duplicate rule ID rejection, catalog version hashing. |
| `app/detection/evidence_adapter.py` | Normalizes real outputs from Modules 02, 05, 06, 07, and 08 while preserving provenance, trust level, verification status, execution status, and per-attachment SHA-256 correlation. |
| `app/detection/rule_engine.py` | Explicit operator dispatch (`eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `contains`, `exists`), Kleene 3-valued logic (`TRUE` / `FALSE` / `UNKNOWN`), per-attachment correlation (`correlate_on: attachment`), bounded evidence, URL defanging, overlap warnings, evaluation time budget. |
| `app/detection/exceptions.py` | Adds `RuleEngineError`, `RuleLoadError`, `RulePathError`, `RuleSchemaError`, `RuleEvaluationError` alongside unchanged Module 08 YARA exceptions. |
| `app/rules_api.py` | `rules_bp` exposing `GET /api/rules` and `POST /api/rules/evaluate`. |
| `app/cases.py` | Adds `GET /api/cases/<case_id>/rules` reusing persisted `rule_engine` and `yara_engine` findings. |
| `app/storage/repository.py` | Reuses `precomputed_analysis` in `create_case()` (zero redundant YARA scans) and adds idempotent `save_rule_findings()`. No schema migration required. |
| `app/ingestion/service.py` & `models.py` | Adds `rule_evaluation` to `IngestedMessageResult` reusing already-parsed analyzer objects. |
| `app/templates/rules.html` & `app/static/js/rules.js` | Dedicated safe-DOM Rule Engine workbench with catalog & finding filters and expandable details. |

## Configuration (`.env.example`)

- `PHISHTRIAGE_RULES_DIR=rules/detection`
- `PHISHTRIAGE_RULES_MAX_EVAL_SECONDS=5`
- `PHISHTRIAGE_RULES_MAX_EVIDENCE_LEN=256`

## Evaluation Semantics

- **Evaluation states:** `MATCHED`, `NOT_MATCHED`, `SKIPPED`, `INDETERMINATE`, `ERROR`.
- **3-valued logic:**
  - `all`: definite `FALSE` dominates → `NOT_MATCHED`; otherwise any `UNKNOWN` → `INDETERMINATE`; else `MATCHED`.
  - `any`: definite `TRUE` dominates → `MATCHED`; otherwise any `UNKNOWN` → `INDETERMINATE`; else `NOT_MATCHED`.
- **Disabled rules** and **rules whose upstream analyzer is unavailable** are marked `SKIPPED` and are **not** counted in `rules_evaluated`.
- **YARA non-match states** (`TIMEOUT`, `SKIPPED`, `ERROR`, `UNAVAILABLE`) are never converted to `NO_MATCH`.
- **Historical cases:** SQLite does not store raw attachment bytes. `GET /api/cases/<case_id>/rules` reuses persisted Module 08 YARA findings with `provenance="mixed_with_persisted_findings"` and leaves byte-dependent missing checks as `INDETERMINATE`.

## Module 10 & Module 11 Readiness

- `RuleFinding.finding_id` is deterministic and excludes timestamps/durations, supporting clean downstream deduplication.
- `overlap_note` and report warnings flag shared evidence fields so Module 11 can avoid double counting when computing final risk scores.
- `cases.risk_score` and `cases.threat_class` remain `None` (preserved for Module 11).
- Cross-case IOC correlation (Module 10), risk scoring (Module 11), SOC escalation (Module 12), dashboard/reports (Module 13), and pipeline orchestration (Module 14) are intentionally out of scope.
