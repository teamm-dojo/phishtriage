# Changes Made — Module 03 (Persistence & Case Management)

This file tracks all additions and modifications made on top of **Module 01 (Core App & Logging)** and **Module 02 (Email Parser & Web UI)** to implement **Module 03 — Persistence and Case Management**.

---

## Summary of Changes

1. **Added SQLite Storage Layer (`app/storage/`)** — automatic database initialization, version-controlled migrations, WAL mode, foreign-key enforcement (`ON DELETE RESTRICT`), explicit transactions with rollback, path validation, restrictive file permissions, and a parameterized `CaseRepository`.
2. **Added Case Management REST API (`app/cases.py`)** — 13 endpoints under `/api/cases` for creating, listing, searching, filtering, sorting, paginating, updating, status-transitioning, archiving, restoring, noting, and auditing investigation cases.
3. **Integrated Parser Fingerprint (Backward-Compatible)** — added optional `raw_sha256` to `ParsedEmail`, computed from original raw bytes without changing existing `POST /parse` behavior.
4. **Extended Workbench UI (`/workbench`)** — added Save as Case bar, searchable/filterable Case History table, and Case Detail panel with workflow controls, findings, IOCs, analyst notes, and activity history using safe DOM text rendering.
5. **Added Configuration & Git Exclusions** — added `.env.example` with safe defaults and updated `.gitignore` to exclude SQLite database files, WAL/SHM sidecars, `instance/`, and `venv/`.
6. **Added Automated Tests & Documentation** — added 25 new tests across 4 test files (**17 → 42 passing tests**) plus 4 technical docs in `docs/`.

---

## File-by-File Breakdown

### Added Files

| File | Purpose |
| --- | --- |
| `app/storage/__init__.py` | Public exports for the storage package (`CaseRepository`, database helpers, models, migrations, exceptions). |
| `app/storage/exceptions.py` | Domain exceptions: `StorageError`, `DatabasePathError`, `CaseNotFoundError`, `ValidationError`, `InvalidStatusTransitionError`, `ConflictError`. |
| `app/storage/models.py` | Dataclasses (`CaseSummary`, `CaseRecord`, `FindingRecord`, `IOCRecord`, `CaseIOCRecord`, `NoteRecord`, `ActivityRecord`, `PaginatedCases`), status/priority/severity/IOC constants, `ALLOWED_STATUS_TRANSITIONS`, `SORT_FIELD_MAP`, and input length limits. |
| `app/storage/schema.py` | DDL statements for `schema_migrations`, `cases`, `findings`, `iocs`, `case_iocs`, `analyst_notes`, `case_activity`, constraints, and indexes (`LATEST_SCHEMA_VERSION = 1`). |
| `app/storage/migrations.py` | Idempotent, atomic, version-controlled migration runner (`apply_migrations`, `get_applied_versions`, `get_current_schema_version`). |
| `app/storage/database.py` | `validate_db_path()`, `connect_sqlite()`, `transaction()`, Flask app-context lifecycle (`get_db`, `close_db`, `init_db`, `init_app`, `get_app_db`), WAL mode, `busy_timeout`, `foreign_keys`, and POSIX `0700`/`0600` permissions. |
| `app/storage/repository.py` | `CaseRepository` with 100% parameterized SQL for case CRUD, duplicate-safe IOC upsert/linking, parser findings mapping, note add/edit, activity trail, search/filter/sort/pagination, and archive/restore. |
| `app/cases.py` | Flask Blueprint (`cases_bp`) serving `/api/cases` REST endpoints with strict input/JSON validation and sanitized error handlers. |
| `.env.example` | Safe default environment variables for Flask and Module 03 SQLite settings. |
| `tests/test_storage.py` | 9 unit tests for WAL/foreign keys/permissions, delete restriction, transaction rollback, reconnect persistence, CRUD, duplicate fingerprints, status transitions, archive/restore, findings/IOC deduplication, notes, and search/filter/sort/pagination. |
| `tests/test_migrations.py` | 3 tests for idempotent migrations, incremental migration data preservation, and atomic rollback on failure. |
| `tests/test_cases_api.py` | 7 integration tests for automatic DB creation, full REST lifecycle, multipart upload/search, persistence across app restart, `/parse` backward compatibility, `/iocs`, and error status codes. |
| `tests/test_case_security.py` | 6 security tests for SQL injection payloads, stored XSS handling, invalid JSON/oversized inputs, invalid case IDs/sort fields, DB path traversal protection, static route exposure checks, and `413` JSON handling. |
| `docs/MODULE_03_IMPLEMENTATION.md` | Architecture, lifecycle diagram, configuration, security controls, limitations, and Module 04 readiness. |
| `docs/MODULE_03_DATABASE_SCHEMA.md` | Full SQLite schema documentation with Mermaid ER diagram. |
| `docs/MODULE_03_API_REFERENCE.md` | REST API reference with request/response examples and status codes. |
| `docs/MODULE_03_TEST_REPORT.md` | Baseline vs. final test results, coverage breakdown, and live runtime validation table. |

### Modified Files

| File | What Changed |
| --- | --- |
| `app/parser/models.py` | Added optional `raw_sha256: str | None = None` field to `ParsedEmail`. |
| `app/parser/email_parser.py` | Imported `hashlib` and computed `raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()`. |
| `app/__init__.py` | Added optional `config` parameter to `create_app()`, loaded Module 03 env settings, registered `init_storage(app)` and `cases_bp`, and added JSON error handlers (`404`, `413`, `500`) for `/api/*` (and `413` for `/parse`). |
| `app/templates/workbench.html` | Updated subtitle to Modules 02–03; added Save as Case bar, Case History card, and Case Detail panel. |
| `app/static/js/app.js` | Added XSS-safe case management client functions using `createElement`, `textContent`, and `replaceChildren()`. |
| `app/static/css/style.css` | Added styles matching the dark slate/sky-blue theme for the case management UI. |
| `.gitignore` | Added `venv/`, `logs/*.log.*`, `instance/`, `*.db`, `*.db-wal`, `*.db-shm`, `*.sqlite*`. |
| `README.md` | Added Module 03 summary and updated test count to 42. |
| `CHANGES.md` | Updated verification status to 42 passed and cross-referenced Module 03 docs. |

### Unchanged Files

- `run.py`
- `app/logger.py`
- `requirements.txt`
- `.env`
- `app/parser/__init__.py`, `app/parser/headers.py`, `app/parser/mime.py`, `app/parser/received.py`
- `app/templates/base.html`, `app/templates/landing.html`, `app/templates/index.html`
- `tests/test_app.py`, `tests/test_parser.py`

---

## Verification Snapshot

- **Baseline tests (`venv/bin/python -m pytest -v`):** **17 passed** in `0.34s`
- **Final tests (`venv/bin/python -m pytest -v`):** **42 passed** in `0.80s`
- **Module 03 coverage (`stdlib trace + ast`):** **89.9%** (`app/storage/*.py`), **89.3%** combined with `app/cases.py`
- **JS syntax (`node --check app/static/js/app.js`):** Exit code `0`
- **Live runtime validation (`run.py` on port `5059`, fresh temp DB):** All 13 checks **Passed**
