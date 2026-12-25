# PhishTriage — Module 10 Presentation: IOC Extraction and Correlation Engine

## Slide 1: Title
- **PhishTriage — Module 10**
- **IOC Extraction and Correlation Engine**
- Cumulative build containing Modules 01–10 (Python 3.12, Flask 3.0.2, SQLite, yara-python 4.5.4, PyYAML 6.0.5)

## Slide 2: Problem Statement
- Single-email triage misses **patterns across multiple investigations**.
- Analysts need canonicalized observables, safe defanged presentation, offline threat feed matching, and cross-case linkage — without executing attachments or making outbound network calls.
- Module 09 also documented a concurrency race when saving rule findings under parallel writers.

## Slide 3: Module Objective
- Extract observables from Modules 02, 05, 06, 07, 08, and 09.
- Normalize, validate, deduplicate, and defang 8 indicator types.
- Persist indicators, occurrences, case links, and offline feeds in SQLite.
- Fix concurrency-safe rule finding deduplication.
- Prepare structured inputs for Module 11 risk scoring (keeping `risk_score=None`, `threat_class=None`).

## Slide 4: Architecture
- New `app/ioc/` package: `models`, `exceptions`, `validator`, `normalizer`, `extractor`, `schema`, `repository`, `correlator`, `feed_loader`, `service`.
- New Flask blueprint: `app/ioc_api.py` (`/api/iocs/*`).
- Workbench UI: `app/templates/ioc.html` + `app/static/js/ioc.js` + case detail summary/correlation panels.
- Bundled synthetic feeds: `feeds/samples/` (JSON, CSV, secondary conflict feed).

## Slide 5: IOC Processing Workflow
`Email / Analyzers (M02–M09)` → `IOCExtractor` → `IOCNormalizer` (Canonical + Defanged) → `IOCRepository` (`BEGIN IMMEDIATE` atomic upsert) → `ThreatFeedLoader` matching → `IOCCorrelator` (Cross-Case Links & Significance) → `API / UI / CSV Export`.

## Slide 6: Supported Indicators
- `ipv4`, `ipv6` (canonical compressed, RFC 1918/5737/3849 classified)
- `domain` (IDNA/punycode safe, subdomains preserved, common infra tagged)
- `url` (`http`/`https` only, query preserved, sensitive tokens redacted in display)
- `email` (local-part case preserved, domain lowercased)
- `md5`, `sha1`, `sha256` (exact hex lengths, distinct algorithms)

## Slide 7: Database Design & Concurrency Fix
- Versioned `ioc_schema_migrations` v1 (keeps Module 03 `schema_migrations` at v1).
- Tables: `ioc_registry`, `ioc_case_links`, `ioc_occurrences`, `threat_feeds`, `feed_indicators`, `feed_imports`, and `finding_identities`.
- Non-destructive backfill migrates legacy Module 03 IOCs and preserves legacy Module 09 finding rows.
- Verified with 6-thread concurrent writer test (and 4-thread runtime check): exactly 1 finding row created.

## Slide 8: Cross-Case Correlation Example
- Case 1, Case 2, and Case 3 all contain `shared-camp.example`:
  - **1** canonical row in `ioc_registry`, `distinct_case_count = 3`.
  - Distinct URL paths stay separate indicators while sharing domain correlation.
  - Identical attachment SHA-256 across Case 1 & Case 2 receives `strong` significance.
  - Archived Case 3 is explicitly flagged `[ARCHIVED]`; private/documentation IPs and `gmail.com` excluded by default.

## Slide 9: Offline Threat Intelligence Feeds
- Bundled harmless synthetic feeds:
  - `synthetic_threat_feed.json` (11 indicators, 1 expired)
  - `synthetic_threat_feed.csv` (6 indicators, 1 expired)
  - `synthetic_secondary_feed.json` (2 indicators — corroboration & conflict demo)
- Distinguishes `matched`, `no_match`, `feed_unavailable`, `expired_match`, `conflicting_match`.
- Supports `strict` rollback and explicit `partial` import modes.

## Slide 10: Frontend Functionality
- `/iocs` IOC Intelligence workbench: KPI cards, type distribution, recently observed indicators, search/filter/sort/pagination, expandable details, related case links, safe CSV export, offline feed importer.
- `/cases` detail view: extracted IOC summary and cross-case correlations table.
- Safe DOM only (`createElement`, `textContent`, `replaceChildren`); no clickable suspicious URLs.

## Slide 11: Security Validation
- Zero outbound network calls (verified by socket monkeypatching).
- SQLi, path traversal, symlink escape, remote URL, JSON depth, payload size, and CSV formula injection controls verified.
- No attachment execution or decoded attachment disk writes.
- Credential and sensitive query parameter redaction in display values.

## Slide 12: Testing & Coverage Results
- **271 passed in 13.19s** (237 inherited + 34 new Module 10 tests, exit code `0`).
- **90% measured Module 10 coverage** (target >= 85%; `correlator.py` 100%, `models.py` 99%, `service.py` 98%, `extractor.py` 91%, `ioc_api.py` 91%).
- `node --check` passed on `ioc.js`, `cases.js`, `common.js`.
- Independent runtime validation passed (`yara-python 4.5.4` / 23 rules, YAML Rule Engine / 24 rules).
- Visual browser QA: **NOT TESTED** (headless environment).

## Slide 13: Next Steps (Module 11 Readiness)
- Ready to feed normalized IOC metadata, significance, feed provenance, and evidence-overlap links into **Module 11 — Risk Scoring**.
- No final risk scores (`risk_score=None`) or threat classes (`threat_class=None`) assigned in Module 10.
