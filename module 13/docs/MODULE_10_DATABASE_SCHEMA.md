# Module 10 Database Schema & Migration Strategy

## 1. Non-Destructive Versioned Migration

Module 10 tracks its schema via a dedicated `ioc_schema_migrations` table (`LATEST_IOC_SCHEMA_VERSION = 1`). This preserves Module 03's inherited `schema_migrations` v1 contract intact while running automatically, transactionally (`BEGIN IMMEDIATE`), and idempotently during `init_db(app)` and `apply_migrations(conn)`.

### Legacy Data Backfill
During IOC Migration v1:
1. Existing `rule_engine` rows in `findings` are backfilled into `finding_identities` using `INSERT OR IGNORE`. Pre-existing duplicate rows are preserved untouched and logged with a warning count.
2. Existing Module 03 `iocs` and `case_iocs` rows are non-destructively normalized and copied into `ioc_registry`, `ioc_case_links`, and `ioc_occurrences` with `provenance='migrated_module_03'`.

## 2. Tables

- **`finding_identities`**: `PRIMARY KEY (case_id, source_module, external_finding_id)`, FK `case_id -> cases(id)`. Enforces concurrency-safe deduplication for Module 09 rule findings.
- **`ioc_registry`**: `ioc_id TEXT PRIMARY KEY`, `UNIQUE (indicator_type, canonical_value)`, type CHECK constraint (`ipv4`, `ipv6`, `domain`, `url`, `email`, `md5`, `sha1`, `sha256`), timestamps (`first_seen_at`, `last_seen_at`), classification, verification/trust, IP classification, `is_internal_or_special`, `is_common_infrastructure`, JSON `tags_json` & `warnings_json`.
- **`ioc_case_links`**: `PRIMARY KEY (case_id, ioc_id)`, tracks distinct case membership, per-case `occurrence_count`, `source_modules_json`, `provenance`. Distinct case counts always come from `COUNT(*)` on `ioc_case_links`.
- **`ioc_occurrences`**: `occurrence_id TEXT PRIMARY KEY`, full provenance per observation (`source_module`, `source_analyzer`, `evidence_location`, `target_id`, `related_finding_id`, `observed_at`, `provenance`, `trust_level`, `verification_status`, `metadata_json`).
- **`threat_feeds`**: `feed_key UNIQUE` (SHA-256 of normalized `name::version`), metadata, `indicator_count`, timestamps.
- **`feed_indicators`**: `UNIQUE (feed_id, indicator_type, canonical_value)`, preserves independent per-feed attribution (`classification`, `confidence`, `tags_json`, `expires_at`, `description`).
- **`feed_imports`**: Audit log of every strict/partial/rolled-back import attempt.

## 3. Indexes

- `idx_finding_identities_ext_id`
- `idx_ioc_registry_type_val`, `idx_ioc_registry_type`, `idx_ioc_registry_classification`, `idx_ioc_registry_first_seen`, `idx_ioc_registry_last_seen`
- `idx_ioc_case_links_ioc_id`, `idx_ioc_case_links_case_id`
- `idx_ioc_occ_ioc_id`, `idx_ioc_occ_case_id`, `idx_ioc_occ_observed_at`, `idx_ioc_occ_finding_id`
- `idx_threat_feeds_name`, `idx_feed_indicators_feed_id`, `idx_feed_indicators_ioc_id`, `idx_feed_indicators_lookup`, `idx_feed_imports_imported_at`

## 4. Concurrency Safety

- All writes run inside explicit `BEGIN IMMEDIATE` transactions with bounded exponential retry (up to 5 attempts) on transient `SQLITE_BUSY`/`SQLITE_LOCKED`.
- Verified via multi-threaded concurrent-writer tests opening independent SQLite connections simultaneously.
