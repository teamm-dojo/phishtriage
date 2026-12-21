# Module 03 — Persistence and Case Management Implementation

## Executive Summary

Module 03 adds a lightweight, local-only, SQLite-backed persistence and case management layer to **PhishTriage** using Python's standard-library `sqlite3` module (zero new third-party dependencies). Analysts can save parsed phishing emails as cases, search/filter/sort/paginate investigations, track workflow statuses, store findings and normalized IOCs, record analyst notes, review activity history, and archive/restore completed cases while preserving Modules 01 and 02 unchanged.

> **Deployment Note:** User authentication is not yet implemented. Author/actor fields are unverified local analyst labels. Do not expose the case management API directly on an untrusted or public network without authentication and access controls.

---

## Initial Repository Assessment

Before implementation:
- Repository contains no `.git` metadata directory (not initialized as a Git repository).
- Python runtime: `Python 3.14.9` in `venv/` (`Flask 3.0.2`, `python-dotenv 1.0.1`, `pytest 8.0.0`).
- Baseline test suite: **17 passed** in `0.34s` (`10` in `tests/test_app.py`, `7` in `tests/test_parser.py`), not the 14 reported in earlier docs.
- Module 01 (`app/__init__.py`, `app/logger.py`) and Module 02 (`app/parser/`) were complete and clean, with `ParsedEmail` lacking only a `raw_sha256` field.
- Frontend templates (`app/templates/workbench.html`, `app/static/js/app.js`, `app/static/css/style.css`) used vanilla JS with safe text rendering and a sandboxed `<iframe sandbox="">` preview.

---

## Implementation Architecture

```text
Email submission (.eml upload / form / JSON / raw RFC 5322)
        |
Existing Flask ingestion helpers
        |
Existing Module 02 EmailParser (+ additive raw_sha256 digest)
        |
app/cases.py (Flask Blueprint: /api/cases)
        |
app/storage/repository.py (CaseRepository, parameterized SQL)
        |
app/storage/database.py (path validation, WAL, foreign_keys, busy_timeout)
        |
SQLite database (instance/phishtriage.db, mode 0600, auto-migrated)
```

### Key Architectural Decisions

1. **Standard-library `sqlite3` with explicit transactions (`isolation_level=None`):** Avoids ORM bloat and ensures deterministic `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK` semantics.
2. **Additive `raw_sha256` on `ParsedEmail`:** Smallest possible backward-compatible addition computed directly from original raw bytes in `EmailParser.parse()`.
3. **Blueprint separation (`app/cases.py`):** Keeps `app/__init__.py` compact and preserves existing `/`, `/landing`, `/workbench`, `/health`, and `/parse` routes intact.
4. **No raw email bytes or attachment binary storage:** Only structured parsed metadata, decoded body text, attachment metadata/digests (`sha256`/`md5`), and the raw email SHA-256 fingerprint are persisted.
5. **Non-destructive archival (`ON DELETE RESTRICT` + `archived_at`):** `DELETE /api/cases/<case_id>` archives by default without destroying investigation status or evidence.
6. **Duplicate fingerprint preservation:** `raw_sha256` is indexed (not `UNIQUE`) so identical emails can be triaged as separate investigations.
7. **No fabricated scores or detections:** `risk_score` and `threat_class` remain `NULL` until Module 11; only genuine Module 02 parser signals (`sender_mismatch` and `relay_anomaly`) are recorded as findings.

---

## Case Lifecycle

Permitted workflow statuses: `NEW`, `IN_PROGRESS`, `UNDER_REVIEW`, `ESCALATED`, `CLOSED`.

```mermaid
stateDiagram-v2
    [*] --> NEW
    NEW --> IN_PROGRESS
    NEW --> UNDER_REVIEW
    NEW --> ESCALATED
    NEW --> CLOSED
    IN_PROGRESS --> UNDER_REVIEW
    IN_PROGRESS --> ESCALATED
    IN_PROGRESS --> CLOSED
    UNDER_REVIEW --> IN_PROGRESS
    UNDER_REVIEW --> ESCALATED
    UNDER_REVIEW --> CLOSED
    ESCALATED --> IN_PROGRESS
    ESCALATED --> UNDER_REVIEW
    ESCALATED --> CLOSED
    CLOSED --> IN_PROGRESS: Reopen
    CLOSED --> UNDER_REVIEW: Reopen
```

Archival (`archived_at`) is tracked independently from `status`. Archiving or restoring a case preserves its current investigation status.

---

## Configuration

| Environment Variable | Default | Purpose |
| --- | --- | --- |
| `PHISHTRIAGE_DB_PATH` | `instance/phishtriage.db` | SQLite database file path (or `:memory:` in tests) |
| `PHISHTRIAGE_DB_TIMEOUT` | `5` | SQLite lock busy timeout (seconds) |
| `PHISHTRIAGE_DEFAULT_PAGE_SIZE` | `20` | Default `GET /api/cases` page size |
| `PHISHTRIAGE_MAX_PAGE_SIZE` | `100` | Maximum allowed `page_size` |

See `.env.example` for safe defaults. Database files and WAL/SHM sidecars are excluded via `.gitignore`.

---

## Database Initialization & Migrations

- Initialization runs automatically inside `create_app()` via `app.storage.init_app(app)`.
- No manual SQL setup is required.
- Migrations are tracked in `schema_migrations` (`LATEST_SCHEMA_VERSION = 1`).
- Re-running startup on an existing database is idempotent and never resets or overwrites data.
- Failed migrations roll back atomically.

---

## Security Controls Implemented

- **Parameterized SQL:** All user-supplied values are bound using `?` placeholders; LIKE wildcards are escaped with `\`.
- **Allowlisted sorting:** `sort_by` (`created_at`, `updated_at`, `priority`) and `sort_dir` (`asc`, `desc`) map to static SQL expressions.
- **Database path validation:** Blocks null bytes, empty paths, non-SQLite extensions, relative `..` traversal outside the project root, and paths inside `app/static` or `app/templates`.
- **Restrictive permissions:** Newly created `instance/` uses mode `0700`; database files use mode `0600` on POSIX systems.
- **Foreign keys & evidence preservation:** `PRAGMA foreign_keys = ON` and `ON DELETE RESTRICT` prevent orphaned records and accidental cascading deletes.
- **Stored XSS prevention:** API returns JSON; frontend uses `createElement`, `textContent`, and `replaceChildren()` (no untrusted `innerHTML`), keeping the sandboxed `<iframe sandbox="">` email preview intact.
- **Input & payload limits:** Enforces 16 MB request limit (JSON `413` on `/api/*` and `/parse`), bounded pagination, field length limits, and strict JSON validation (`allow_nan=False`).
- **Safe logging & error responses:** API errors never expose SQL statements, stack traces, or filesystem paths; full email content is never logged.
- **Safe handling:** No attachments are written to disk or executed, and no extracted URLs are fetched.

---

## Files Created and Modified

### Created Files
- `app/storage/__init__.py`
- `app/storage/exceptions.py`
- `app/storage/models.py`
- `app/storage/schema.py`
- `app/storage/migrations.py`
- `app/storage/database.py`
- `app/storage/repository.py`
- `app/cases.py`
- `.env.example`
- `tests/test_storage.py`
- `tests/test_migrations.py`
- `tests/test_cases_api.py`
- `tests/test_case_security.py`
- `docs/MODULE_03_IMPLEMENTATION.md`
- `docs/MODULE_03_DATABASE_SCHEMA.md`
- `docs/MODULE_03_API_REFERENCE.md`
- `docs/MODULE_03_TEST_REPORT.md`

### Modified Files
- `app/parser/models.py` (added optional `raw_sha256: str | None = None` to `ParsedEmail`)
- `app/parser/email_parser.py` (computed SHA-256 of original raw bytes)
- `app/__init__.py` (optional `config` parameter, storage init, `cases_bp` registration, JSON error handlers)
- `app/templates/workbench.html` (Save as Case bar, Case History table, Case Detail panel)
- `app/static/js/app.js` (XSS-safe case management client integration)
- `app/static/css/style.css` (dark-theme styles for case management UI)
- `.gitignore` (excluded `instance/`, SQLite files, WAL/SHM, `venv/`, rotated logs)
- `README.md` and `CHANGES.md` (updated for verified Module 03 status)

---

## Known Limitations

- No user authentication/authorization (intended for local-only analyst triage).
- Activity history is traceable for auditing but **not** cryptographically tamper-proof.
- Note editing exists in `CaseRepository.update_note()` but has no dedicated HTTP endpoint yet.
- Automatic IOC extraction and cross-case correlation are deferred to later modules (Modules 04–10).
- `risk_score` and `threat_class` remain `NULL` pending Module 11.

---

## Integration Readiness for Module 04

Module 03 exposes reusable `CaseRepository` methods (`create_case`, `get_case`, `add_finding`, `get_findings`, `upsert_ioc`, `associate_ioc`, `get_case_iocs`, `add_note`, `get_activity`) and normalized tables (`cases`, `findings`, `iocs`, `case_iocs`) ready for Module 04 (Ingestion and Samples) and Modules 05–13 without schema churn.
