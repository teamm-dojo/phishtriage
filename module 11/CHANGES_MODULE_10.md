# PhishTriage — Module 10 Changes Summary

Source Module 09 commit: `d8d1e519382a14742810055c3b9c0d2374c7c7a8`

## Added

### IOC Engine Package (`app/ioc/`)
- `app/ioc/__init__.py` — Public exports for Module 10.
- `app/ioc/exceptions.py` — Typed exceptions for IOC validation, lookup, feed validation, and feed security.
- `app/ioc/models.py` — Typed JSON-ready models and deterministic `stable_ioc_id()` / `stable_occurrence_id()`.
- `app/ioc/validator.py` — Validation for all 8 IOC types, URL credential/token redaction, path/symlink/remote-URL feed guards, JSON depth guard, and CSV formula injection neutralization.
- `app/ioc/normalizer.py` — Canonicalization, IPv4/IPv6 classification (RFC 1918/5737/3849), IDNA/punycode handling, subdomain preservation, query-preserving URL normalization, local-part case-preserving email normalization, and safe defanging.
- `app/ioc/extractor.py` — Reuses outputs from Modules 02, 05, 06, 07, 08, and 09 without duplicate scans or invented hashes.
- `app/ioc/schema.py` — Versioned `ioc_schema_migrations` v1 schema (`finding_identities`, `ioc_registry`, `ioc_case_links`, `ioc_occurrences`, `threat_feeds`, `feed_indicators`, `feed_imports`) plus non-destructive backfill of legacy Module 03 IOCs and Module 09 `rule_engine` findings.
- `app/ioc/repository.py` — Concurrency-safe SQLite repository (`BEGIN IMMEDIATE` + bounded retry), distinct case vs occurrence counts, parameterized search/filter/allowlisted sort, feed matching (`matched`, `no_match`, `feed_unavailable`, `expired_match`, `conflicting_match`), and contextual significance labels.
- `app/ioc/correlator.py` — Cross-case correlation engine with archived case visibility, internal/common infrastructure exclusion defaults, and shared-evidence explanations.
- `app/ioc/feed_loader.py` — Bounded offline JSON/CSV threat feed importer supporting `strict` (atomic rollback) and `partial` modes.
- `app/ioc/service.py` — High-level orchestration, analyze-only mode, idempotent historical case indexing, and formula-safe CSV export.

### API & Frontend
- `app/ioc_api.py` — Flask blueprint exposing `/api/iocs`, `/api/iocs/stats`, `/api/iocs/export`, `/api/iocs/<ioc_id>`, `/api/iocs/<ioc_id>/cases`, `/api/iocs/extract`, `/api/iocs/index-cases`, `/api/iocs/feeds`, `/api/iocs/feeds/import`.
- `app/templates/ioc.html` & `app/static/js/ioc.js` — Dedicated `/iocs` IOC Intelligence workbench using safe DOM APIs only.

### Synthetic Threat Feeds
- `feeds/README.md`
- `feeds/samples/synthetic_threat_feed.json` (11 synthetic indicators including 1 expired and 1 conflict demo)
- `feeds/samples/synthetic_threat_feed.csv` (6 synthetic indicators including 1 expired)
- `feeds/samples/synthetic_secondary_feed.json` (2 synthetic indicators demonstrating corroboration and conflicting classification)

### Automated Tests (34 new tests; 271 total passing, 90% Module 10 coverage)
- `tests/test_ioc_normalizer.py`
- `tests/test_ioc_extractor.py`
- `tests/test_ioc_repository.py`
- `tests/test_ioc_correlation.py`
- `tests/test_ioc_feeds.py`
- `tests/test_ioc_integration.py`
- `tests/test_ioc_api.py`
- `tests/test_ioc_security.py`

### Documentation & Educational Deliverables
- `docs/MODULE_10_IMPLEMENTATION.md`
- `docs/MODULE_10_IOC_REFERENCE.md`
- `docs/MODULE_10_DATABASE_SCHEMA.md`
- `docs/MODULE_10_API_REFERENCE.md`
- `docs/MODULE_10_SECURITY_REPORT.md`
- `docs/MODULE_10_TEST_REPORT.md`
- `CHANGES_MODULE_10.md`
- `STUDY_NOTES_MODULE_10.md`
- `PRESENTATION_MODULE_10.md`
- `PRESENTATION_QA_MODULE_10.md`

## Modified (Inside `module 10/` Only)
- `app/__init__.py` — Configured Module 10 env vars, registered `ioc_bp`, added `/iocs` route.
- `app/storage/migrations.py` & `app/storage/database.py` — Triggered `apply_ioc_migrations(conn)` automatically while keeping Module 03 `schema_migrations` at v1.
- `app/storage/repository.py` — Fixed Module 09 concurrency race via `finding_identities` inside `BEGIN IMMEDIATE` with bounded lock retry; reused analyzer outputs once per `create_case()` and indexed IOC observations.
- `app/ingestion/models.py` & `app/ingestion/service.py` — Added `ioc_extraction` payload reusing precomputed outputs.
- `app/cases.py` — Preserved Module 03 `GET /api/cases/<case_id>/iocs` `items` contract while adding `extracted_iocs` & `summary`; added `GET /api/cases/<case_id>/correlations`.
- `app/templates/cases.html`, `app/static/js/cases.js`, `app/static/js/common.js` — Added IOC summary, cross-case correlation panel, and navigation link.
- `.env.example` & `README.md` — Documented Module 10 configuration and features.
