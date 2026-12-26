# Module 10 Implementation — IOC Extraction and Correlation Engine

## 1. Overview

Module 10 extends the cumulative PhishTriage workbench (`module 10/`, copied from finalized Module 09 commit `d8d1e519382a14742810055c3b9c0d2374c7c7a8`) with an offline **IOC Extraction, Normalization, Offline Threat Feed Matching, and Cross-Case Correlation Engine**.

All 237 inherited tests (Modules 01–09), native `yara-python==4.5.4` (23 rules), and the YAML Detection Rule Engine (24 rules) remain intact and passing without modifying previous module snapshots.

## 2. Package Architecture

```
module 10/
  app/
    ioc/
      __init__.py          # Public package exports
      exceptions.py        # IOCError, IOCValidationError, FeedValidationError, FeedSecurityError
      models.py            # Typed JSON-ready models & deterministic ID builders
      validator.py         # Strict syntax, URL redaction, path/symlink & CSV formula guards
      normalizer.py        # Canonicalization, IP classification, IDNA, defanging
      extractor.py         # Reuses outputs from Modules 02, 05, 06, 07, 08, 09
      schema.py            # Versioned ioc_schema_migrations + non-destructive backfill
      repository.py        # Concurrency-safe SQLite repository & feed matching
      correlator.py        # Cross-case correlation & contextual significance labels
      feed_loader.py       # Bounded offline JSON/CSV feed importer (strict & partial)
      service.py           # High-level orchestration, historical indexing & safe CSV export
    ioc_api.py             # Flask blueprint (/api/iocs/*)
    templates/ioc.html     # IOC Intelligence workbench
    static/js/ioc.js       # Safe DOM client (createElement/textContent/replaceChildren)
  feeds/
    README.md
    samples/
      synthetic_threat_feed.json
      synthetic_threat_feed.csv
      synthetic_secondary_feed.json
```

## 3. Integration Points

- **Case creation (`app/storage/repository.py`)**: Computes each analyzer output at most once, reuses precomputed objects from `IngestionService` (preserving single YARA scan per message), records `finding_identities` for `rule_engine` findings, and indexes extracted IOC observations into `ioc_registry`, `ioc_case_links`, and `ioc_occurrences`.
- **Concurrency-safe Module 09 deduplication**: `CaseRepository.save_rule_findings()` now checks existing IDs strictly inside `BEGIN IMMEDIATE` and enforces DB-level uniqueness via `finding_identities(case_id, source_module, external_finding_id)` with bounded retry on SQLite lock contention. Legacy duplicate rows are preserved without silent deletion.
- **Ingestion (`app/ingestion/service.py`)**: Populates `ioc_extraction` on `IngestedMessageResult` reusing precomputed upstream objects.
- **Backward-compatible Cases API (`app/cases.py`)**: `GET /api/cases/<case_id>/iocs` preserves Module 03's `items` array (`case_iocs`) and adds `extracted_iocs`, `total_extracted`, and `summary`. Added `GET /api/cases/<case_id>/correlations`.
- **Frontend (`app/templates/ioc.html`, `cases.html`, `common.js`)**: Dedicated `/iocs` workbench plus case-detail IOC & correlation panels.

## 4. Module 11 Readiness

Module 10 intentionally does **not** compute final email risk scores or assign threat classes:
- `risk_score = None`
- `threat_class = None`

Every IOC record exposes structured metadata for future Module 11 scoring: `indicator_type`, `classification`, `distinct_case_count`, `significance`, `feed_match_status`, `feed_matches`, `trust_level`, `verification_status`, `source_modules`, `related_finding_ids`, and `overlapping_evidence`.
