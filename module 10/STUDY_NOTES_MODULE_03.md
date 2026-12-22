# PhishTriage Study Notes — Module 03 (Persistence & Case Management)

These notes explain the concepts, architecture, database design, security controls, and code structure behind **Module 03 — Persistence and Case Management** in PhishTriage.

---

## 1. Big Picture: How Module 03 Fits In

Modules 01 and 02 parsed emails *in memory* and returned JSON—once you refreshed the page or restarted Flask, the analysis vanished. Module 03 adds **persistent, auditable investigation storage** using SQLite without breaking any existing endpoint.

```text
Browser (/workbench + app.js)  /  API Client (curl, scripts)
        │
        ├── POST /parse         ──▶ Module 02 parser (stateless, unchanged contract + raw_sha256)
        └── /api/cases/*        ──▶ app/cases.py (Flask Blueprint)
                                        │
                                        ▼
                               app/storage/repository.py (CaseRepository)
                                        │
                                        ▼
                               app/storage/database.py (connect, WAL, FK, tx)
                                        │
                                        ▼
                               instance/phishtriage.db (SQLite, mode 0600)
```

**Startup flow:** `run.py` → `create_app()` → `init_storage(app)` → `validate_db_path()` → `connect_sqlite()` → `apply_migrations()`. Zero manual SQL is needed.

---

## 2. Why SQLite (Standard Library) Instead of PostgreSQL / SQLAlchemy?

- **Local-first & zero infrastructure:** Works offline with no external DB server, credentials, or cloud setup.
- **Zero new dependencies:** Python's built-in `sqlite3` keeps `requirements.txt` untouched (`Flask`, `python-dotenv`, `pytest`).
- **Explicit SQL control:** Easier to audit every query for parameterization, constraints, and transaction boundaries—ideal for a cybersecurity project.
- **Future portability:** Clean `CaseRepository` abstraction lets later modules or deployments swap engines behind the same methods.

---

## 3. Database Connection & Lifecycle (`app/storage/database.py`)

Key settings applied on **every** SQLite connection:

1. **`isolation_level=None` (manual transactions):** Python's `sqlite3` disables implicit autocommit magic so our `transaction(conn)` context manager explicitly executes `BEGIN IMMEDIATE`, `COMMIT` on success, and `ROLLBACK` on any exception.
2. **`PRAGMA foreign_keys = ON;`:** SQLite disables foreign-key enforcement by default per connection! Enabling it ensures orphan records and illegal deletes are blocked.
3. **`PRAGMA busy_timeout = 5000;`:** Prevents instant `"database is locked"` errors when concurrent requests briefly contend for writes (configurable via `PHISHTRIAGE_DB_TIMEOUT`).
4. **`PRAGMA journal_mode = WAL;`:** Write-Ahead Logging lets readers read while a writer writes on file-backed databases, improving concurrency and crash recovery.
5. **`row_factory = sqlite3.Row`:** Lets repository code access columns by name (`row["case_reference"]`) rather than fragile numeric indexes.
6. **Path validation (`validate_db_path`):**
   - Allows `:memory:` for unit tests.
   - Rejects empty strings, null bytes (`\x00`), non-SQLite extensions, directories, relative `..` traversal escaping project root, and anything inside `app/static/` or `app/templates/`.
7. **Restrictive POSIX permissions:** Newly created `instance/` directory gets `0o700` (`drwx------`), and the `.db` file gets `0o600` (`-rw-------`).
8. **Flask app-context lifecycle:** `get_app_db()` stores the connection in Flask's `g`, and `teardown_appcontext(close_db)` closes it cleanly at request end (for `:memory:`, it reuses the single connection held in `app.extensions`).

---

## 4. Schema & Normalization (`app/storage/schema.py`)

Module 03 creates **7 tables** (6 domain tables + 1 migration tracking table):

| Table | Role | Key Constraint / Design Choice |
| --- | --- | --- |
| `schema_migrations` | Tracks applied migration versions | `version INTEGER PRIMARY KEY` |
| `cases` | Core investigation metadata + `parsed_email_json` | `case_reference UNIQUE`; `raw_sha256` indexed (NOT unique so duplicate emails can be separate cases); `risk_score` & `threat_class` nullable for Module 11 |
| `findings` | Structured signals from parser & future modules | `CHECK` on `severity`; `ON DELETE RESTRICT` |
| `iocs` | Normalized IOC catalog (`IP`, `DOMAIN`, `URL`, `EMAIL`, `SHA256`, `MD5`) | `UNIQUE (indicator_type, normalized_value)` prevents duplicates |
| `case_iocs` | Many-to-many join between `cases` and `iocs` | Composite `PRIMARY KEY (case_id, ioc_id)` prevents duplicate links; ready for Module 10 correlation |
| `analyst_notes` | Local analyst observations | `CHECK (length(trim(note)) > 0)`; `author` is an unverified local label |
| `case_activity` | Audit trail of case changes | Tracks action, previous value, new value, actor, UTC timestamp (traceable, **not** tamper-proof) |

**Why `ON DELETE RESTRICT`?** It prevents accidentally wiping child findings/notes/activity by deleting a parent case row, enforcing evidence preservation even at the SQL engine level.

**Why no raw email bytes or attachment binaries?** To avoid storing executable malware payloads on disk or bloating the DB; Module 03 stores parsed metadata, decoded text bodies, attachment metadata/hashes (`sha256`/`md5`), and the raw email's `raw_sha256`.

**Why 9 indexes on `cases`?** Speeds up filtering/searching on `status`, `priority`, `created_at`, `updated_at`, `archived_at`, `raw_sha256`, `message_id`, `sender`, and `subject`.

---

## 5. Migrations (`app/storage/migrations.py`)

- Each migration is a frozen `Migration(version, name, statements)` dataclass.
- `apply_migrations()` creates `schema_migrations` if absent, checks already applied versions, and runs only pending migrations in ascending order inside `BEGIN ... COMMIT` (with `ROLLBACK` on `sqlite3.Error`).
- **Idempotent:** Starting the app 10 times applies migration v1 only once and never resets or overwrites existing rows.
- **Data-preserving:** Future modules (04–14) simply append `Migration(version=2, ...)` without touching existing records.

---

## 6. Case Workflow & Repository (`app/storage/models.py`, `repository.py`)

### Status State Machine
Allowed statuses: `NEW`, `IN_PROGRESS`, `UNDER_REVIEW`, `ESCALATED`, `CLOSED`.

- `NEW` → `IN_PROGRESS`, `UNDER_REVIEW`, `ESCALATED`, `CLOSED`
- `IN_PROGRESS` / `UNDER_REVIEW` / `ESCALATED` → any of the other active/closed states
- `CLOSED` → `IN_PROGRESS`, `UNDER_REVIEW` (reopening supported)
- Same-status transitions (e.g. `NEW → NEW`) and invalid transitions (e.g. `CLOSED → ESCALATED`) raise `InvalidStatusTransitionError` → HTTP `409`.
- **Archival is separate from status:** Archiving sets `archived_at` (UTC ISO-8601) without changing `status`; restoring sets `archived_at = NULL` without changing `status`.

### Parser Findings (No Fake Results!)
When `create_case()` saves a `ParsedEmail`, `_extract_parser_findings()` ONLY records actual Module 02 outputs:
- `headers.sender_mismatch == True` → `source_module="parser"`, `finding_type="sender_mismatch"`, `severity="MEDIUM"`.
- Each entry in `delivery_path.anomalies` → `source_module="parser"`, `finding_type="relay_anomaly"`, `severity="MEDIUM"` for `negative_delay` (clock skew) else `"LOW"`.

### Safe Search, Filtering & Sorting
- User search terms are bound with `?` placeholders in `LIKE ? ESCAPE '\'` after `_escape_like()` escapes `\`, `%`, and `_`.
- Sort column (`created_at`, `updated_at`, `priority`) and direction (`asc`, `desc`) are validated against static allowlists (`SORT_FIELD_MAP`, `SORT_DIRECTIONS`)—never interpolated raw from user input.
- Pagination enforces `page >= 1` and `1 <= page_size <= PHISHTRIAGE_MAX_PAGE_SIZE`.

### IOC Normalization (`_normalize_ioc`)
- `IP`: canonicalized with `ipaddress.ip_address()`
- `DOMAIN`: lowercased + trailing dot stripped
- `EMAIL`: lowercased + must contain `@`
- `URL`: lowercased + no spaces
- `SHA256` / `MD5`: lowercased + exact hex regex validation (64 / 32 chars)
- Upsert uses `ON CONFLICT(indicator_type, normalized_value) DO UPDATE SET last_seen_at = excluded.last_seen_at`.
- Association uses `ON CONFLICT(case_id, ioc_id) DO NOTHING`.

---

## 7. REST API (`app/cases.py`)

Uses Flask `Blueprint("cases", __name__, url_prefix="/api/cases")`.

- **Error mapping via Blueprint handlers:**
  - `ValidationError` → `400`
  - `CaseNotFoundError` → `404`
  - `InvalidStatusTransitionError` / `ConflictError` → `409`
  - `StorageError` → `500` (sanitized message; details logged server-side only)
  - `RequestEntityTooLarge` (in `app/__init__.py`) → `413` JSON on `/api/*` and `/parse`
- **String `<case_id>` route converter + `_parse_case_id()`:** Returns clean JSON `400` for bad IDs like `/api/cases/abc` or `/api/cases/1;DROP` instead of Flask's HTML `404`.
- **`PATCH /api/cases/<id>` rejects `status`:** Forces callers to use dedicated `PATCH /api/cases/<id>/status` so workflow transitions are explicit.
- **`DELETE /api/cases/<id>` archives by default:** Protects evidence from accidental hard deletion.

---

## 8. Security Checklist (Easy to Remember for Viva)

1. **SQL Injection:** Parameterized `?` queries + escaped `LIKE` + allowlisted `ORDER BY`.
2. **Stored XSS:** API serves JSON; JS strictly uses `createElement`, `textContent`, and `replaceChildren()` (no untrusted `innerHTML`); HTML email preview remains in `<iframe sandbox="">`.
3. **Path Traversal / DB Exposure:** `validate_db_path()` blocks `..`, `app/static`, `app/templates`, null bytes, and bad extensions; `instance/` is outside Flask's static folder and excluded from Git.
4. **DoS / Abuse:** 16 MB request limit, bounded `page_size`, max length limits on title/note/author/search/IOC values.
5. **Safe JSON:** `json.dumps(..., allow_nan=False)` rejects non-standard `NaN`/`Infinity`.
6. **Evidence Safety:** `ON DELETE RESTRICT`, soft-delete archival, no attachment disk writes/execution, no URL fetching.
7. **Information Leakage:** Errors never return SQL statements, stack traces, or filesystem paths; logs record IDs/types, never full email bodies.
8. **Auth Limitation (be honest!):** No user auth yet → local-only usage; actor/author fields are unverified labels.

---

## 9. Testing & Verification Highlights

- **42 total tests pass** (`17` baseline + `25` new Module 03 tests):
  - `test_storage.py` (9) — repository, WAL, FK, rollback, reconnect, IOCs, notes, search/sort/pagination
  - `test_migrations.py` (3) — idempotency, upgrade preservation, atomic rollback
  - `test_cases_api.py` (7) — auto DB creation, full REST lifecycle, file upload, restart persistence, `/parse` compatibility
  - `test_case_security.py` (6) — SQLi, XSS, malformed JSON, oversized inputs, bad IDs/sort fields, path protection, static route exposure, `413`
- **Coverage (stdlib `trace` + `ast`):** **89.9%** across `app/storage/*.py` (**89.3%** including `app/cases.py`).
- **Runtime Validation:** Started real `run.py` against a fresh temp DB on port `5059`, ran all 13 checks including full process restart persistence—all passed.

---

## 10. Key Numbers to Recall

- **Schema version:** `1` (`7` tables total: `6` core + `schema_migrations`)
- **REST endpoints added:** `13` under `/api/cases`
- **Workflow statuses:** `5` (`NEW`, `IN_PROGRESS`, `UNDER_REVIEW`, `ESCALATED`, `CLOSED`)
- **Priorities:** `4` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
- **IOC types supported:** `6` (`IP`, `DOMAIN`, `URL`, `EMAIL`, `SHA256`, `MD5`)
- **Tests:** `17` baseline → **`42` total passing** (`0.80s`)
- **Coverage:** **`89.9%`** storage layer / **`89.3%`** combined
- **Default DB path:** `instance/phishtriage.db` (`0600` file, `0700` dir)
- **Max upload size:** `16 MB` (`16 * 1024 * 1024` bytes)
