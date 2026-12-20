# PhishTriage — College Presentation Deck
### Module 03: Persistence & Case Management

---

## Slide 1: Title Slide

- **Project:** **PhishTriage** — Phishing Email Header & Attachment Triage Workbench
- **Stage:** **Module 03 — Persistence and Case Management**
- **Tech Stack:** Python `3.14`, Flask `3.0.2`, SQLite (`sqlite3` stdlib), HTML/CSS/Vanilla JS, Pytest
- **New External Dependencies:** **None**

**Speaker Notes:**
Introduce Module 03 as the transition from a stateless email parser (Modules 01–02) to a persistent, auditable investigation workbench. Emphasize that we used Python's built-in `sqlite3` with zero extra packages and preserved all existing functionality.

---

## Slide 2: Problem Statement & Why Module 03 Was Needed

- In Modules 01–02, parsing was **stateless**:
  - Parsed emails vanished after refreshing the page or restarting Flask.
  - Analysts could not search prior investigations or link related emails.
  - No status tracking, analyst notes, findings storage, or audit trail existed.
- **Goal:** Add a lightweight, secure, local-only SQLite case management system with zero manual DB setup.

**Speaker Notes:**
Contrast "one-off parser" with "triage workbench." In real SOC workflows, analysts need to save evidence metadata, document observations, track status, and revisit cases across restarts.

---

## Slide 3: Progression (Module 02 → Module 03)

| Aspect | After Module 02 | After Module 03 |
| --- | --- | --- |
| Persistence | None (in-memory only) | SQLite (`instance/phishtriage.db`), WAL mode |
| Schema & Migrations | None | 7 normalized tables + versioned migrations |
| API Endpoints | `/health`, `/parse`, `/`, `/workbench` | + 13 REST endpoints under `/api/cases` |
| Parser Fingerprint | Not stored | Additive `raw_sha256` on `ParsedEmail` |
| Web UI | Parse & inspect only | Save as Case, History, Search/Filter, Detail, Notes, Activity |
| Automated Tests | 17 passed | **42 passed** (+25 new) |

**Speaker Notes:**
Walk evaluators through the clear, backward-compatible evolution without rebuilding Modules 01 or 02.

---

## Slide 4: Architecture Overview

```text
  Browser (/workbench + app.js)   /   API Clients (curl, scripts)
                  │
                  ├── POST /parse      ──▶ Module 02 EmailParser (+ raw_sha256)
                  └── /api/cases/*     ──▶ app/cases.py (Flask Blueprint)
                                               │
                                               ▼
                                    CaseRepository (app/storage/repository.py)
                                               │
                                               ▼
                                    database.py (WAL, FK, busy_timeout, tx)
                                               │
                                               ▼
                                    instance/phishtriage.db (mode 0600)
```

**Speaker Notes:**
Highlight separation of concerns: HTTP routing in `app/cases.py`, business rules & SQL in `repository.py`, connection lifecycle & path safety in `database.py`, DDL in `schema.py`, and upgrades in `migrations.py`.

---

## Slide 5: Normalized Database Schema (7 Tables)

- **`schema_migrations`** — Tracks applied versions (`LATEST_SCHEMA_VERSION = 1`).
- **`cases`** — Case ref (`PT-YYYYMMDD-XXXXXX`), email metadata, `raw_sha256`, `parsed_email_json`, `status`, `priority`, nullable `risk_score`/`threat_class`, `archived_at`.
- **`findings`** — Signals from Module 02 (`parser`) and future modules (SPF/URL/YARA/rules).
- **`iocs`** — Normalized IOC index (`IP`, `DOMAIN`, `URL`, `EMAIL`, `SHA256`, `MD5`) with `UNIQUE (indicator_type, normalized_value)`.
- **`case_iocs`** — Many-to-many join preventing duplicate case-to-IOC links (ready for Module 10).
- **`analyst_notes`** — Non-empty analyst notes (local author labels).
- **`case_activity`** — Traceable history of creation, edits, status changes, notes, archive/restore.

**Speaker Notes:**
Emphasize two key design decisions: (1) `raw_sha256` is indexed, **not** unique, so duplicate phishing emails can be tracked as separate investigations; (2) no raw email bytes or attachment binary payloads are stored.

---

## Slide 6: Database Engineering & Migrations

- **Automatic initialization:** `create_app()` calls `init_storage(app)`—no manual SQL required.
- **Idempotent & atomic migrations:** Runs pending migrations in ascending order inside `BEGIN ... COMMIT` with automatic rollback on failure.
- **Reliability settings on every connection:**
  - `PRAGMA foreign_keys = ON`
  - `PRAGMA journal_mode = WAL` (file-backed DBs)
  - `PRAGMA busy_timeout = 5000` (configurable)
  - `isolation_level = None` + explicit `transaction()` context manager
- **Evidence safety:** `ON DELETE RESTRICT` prevents accidental cascading deletion.

**Speaker Notes:**
Mention that SQLite turns foreign keys OFF by default per connection, so explicitly enabling them in `connect_sqlite()` is critical.

---

## Slide 7: Case Workflow & Archival Model

- **5 Statuses:** `NEW`, `IN_PROGRESS`, `UNDER_REVIEW`, `ESCALATED`, `CLOSED`
- **Controlled transitions:**
  - Active states can move to other active states or `CLOSED`.
  - `CLOSED` can reopen to `IN_PROGRESS` or `UNDER_REVIEW`.
  - Same-status or disallowed transitions return HTTP **`409 Conflict`**.
- **Separate archival property:**
  - `DELETE /api/cases/<id>`, `/archive`, and `/restore` toggle `archived_at` without destroying the case's `status` or evidence.

**Speaker Notes:**
Explain why keeping `archived_at` separate from `status` matters: when you restore an archived case, you still know whether it was `CLOSED` or `ESCALATED`.

---

## Slide 8: REST API Summary (13 Endpoints)

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `POST` | `/api/cases` | Parse & save email (`201`) |
| `GET` | `/api/cases` | Search, filter, sort, paginate (`200`) |
| `GET` / `PATCH` / `DELETE` | `/api/cases/<case_id>` | Retrieve, update metadata, archive |
| `PATCH` | `/api/cases/<case_id>/status` | Transition workflow status |
| `POST` | `/api/cases/<case_id>/archive` & `/restore` | Archive / restore |
| `GET` / `POST` | `/api/cases/<case_id>/notes` | List / add analyst notes |
| `GET` | `/api/cases/<case_id>/findings` \| `/iocs` \| `/activity` | Read sub-resources |

- Returns clean JSON status codes: `200`, `201`, `400`, `404`, `409`, `413`, `500`.

**Speaker Notes:**
Point out that `PATCH /api/cases/<id>` intentionally rejects `status` changes so callers must use the dedicated `/status` endpoint, keeping state transitions explicit.

---

## Slide 9: Frontend Integration (`/workbench`)

- Keeps the existing dark slate/sky-blue theme and vanilla JS stack.
- New components:
  - **Save as Case** bar (optional title, priority, analyst label).
  - **Case History** table with search, status filter, active/archived filter, and pagination.
  - **Case Detail** panel showing metadata, status/priority controls, archive/restore, findings, IOCs, analyst notes, and activity timeline.
- **XSS-safe rendering:** All dynamic text uses `createElement`, `textContent`, and `replaceChildren()`; HTML email preview stays inside `<iframe sandbox="">`.

**Speaker Notes:**
Demonstrate how clicking "Save as Case" immediately persists the parsed email and populates Case History and Activity History without leaving the workbench.

---

## Slide 10: Security Controls

- **SQL Injection Defense:** 100% parameterized `?` queries, escaped `LIKE` wildcards (`\`), allowlisted `sort_by` / `sort_dir`.
- **Path Protection:** `validate_db_path()` blocks `..` traversal, null bytes, non-SQLite extensions, `app/static/`, and `app/templates/`.
- **File Permissions:** `instance/` (`0700`) and `phishtriage.db` (`0600`) on POSIX; excluded in `.gitignore`.
- **Input & Payload Limits:** 16 MB limit (`413` JSON), field max lengths, strict JSON (`allow_nan=False`).
- **Safe Handling:** No attachments written/executed, no URLs fetched, no SQL/tracebacks/paths in API errors.
- **Honest Limitation:** No user authentication yet → intended for local-only analyst usage.

**Speaker Notes:**
Faculty appreciate honesty about scope and threat modeling—clearly state that auth is out of scope for Module 03 and `case_activity` is auditable, not cryptographically tamper-proof.

---

## Slide 11: Testing, Coverage & Runtime Validation

- **Automated Tests (`pytest`):**
  - Baseline (Modules 01–02): **17 passed** (`0.34s`)
  - Final (Modules 01–03): **42 passed** (`0.80s`) — 0 regressions
- **Coverage (stdlib `trace` + `ast`):**
  - `app/storage/*.py`: **89.9%** (`614 / 683`)
  - Combined with `app/cases.py`: **89.3%** (`758 / 849`)
- **JS Syntax:** `node --check app/static/js/app.js` → exit `0`
- **Live Server Validation (`run.py`, port `5059`, fresh temp DB):**
  - All **13/13** checks passed, including full process restart persistence.

**Speaker Notes:**
Highlight that every claim is backed by executed command outputs, and note that `trace` + `ast` was used to measure coverage offline without adding external packages.

---

## Slide 12: Demo Flow & Readiness for Module 04

- **Live Demo Script (2 minutes):**
  1. Start `python3 run.py` → `instance/phishtriage.db` auto-created.
  2. Open `/workbench`, click **Load Sample Email**, click **Parse Email**.
  3. Click **Save as Case** → show generated `PT-YYYYMMDD-XXXXXX` reference & parser `sender_mismatch` finding.
  4. Update status to `IN_PROGRESS`, add an analyst note, search by subject.
  5. Archive and restore → confirm status remained `IN_PROGRESS` and Activity History recorded every step.
  6. Restart server → refresh Case History → confirm all data persisted.
- **Module 04 Ready:** `CaseRepository` and normalized `cases`/`findings`/`iocs`/`case_iocs` tables are ready for **Ingestion & Samples** and Modules 05–14.

**Speaker Notes:**
Conclude by summarizing that Module 03 delivers reliable, secure local persistence while keeping Modules 01 and 02 intact and setting a clean foundation for future analysis modules.
