# College Presentation & Viva Q&A — PhishTriage (Module 03)

Likely viva, faculty, and evaluator questions for **Module 03 — Persistence and Case Management**, with concise answers grounded directly in the implemented code.

---

## 1. Architecture & Design Decisions

**Q1. What did Module 03 add on top of Modules 01 and 02?**
> Modules 01 and 02 were stateless—parsed emails disappeared on refresh or server restart. Module 03 adds a persistent SQLite case management system (`app/storage/`), 13 REST API endpoints (`app/cases.py`), backward-compatible `raw_sha256` fingerprinting on `ParsedEmail`, and a Case History/Detail interface inside `/workbench`.

**Q2. Why did you choose Python's built-in `sqlite3` instead of PostgreSQL or SQLAlchemy?**
> PhishTriage is a lightweight, local-first triage tool. Using stdlib `sqlite3` requires zero external database services, zero credentials, and zero new dependencies in `requirements.txt`. Writing explicit parameterized SQL also makes security auditing (SQLi prevention, foreign keys, transactions) straightforward and transparent.

**Q3. How did you integrate Module 03 without breaking existing `POST /parse` clients?**
> `POST /parse` keeps its exact contract and behavior. The only parser change is an additive optional field `raw_sha256` on `ParsedEmail`, calculated from the original raw bytes in `EmailParser.parse()`. Saving a case is an explicit operation via `POST /api/cases`, which reuses the existing parser pipeline.

**Q4. Why did you separate `app/cases.py` as a Flask Blueprint instead of putting all routes in `app/__init__.py`?**
> Using a Blueprint (`url_prefix="/api/cases"`) keeps route handlers modular, scopes case-specific error handlers cleanly (`400`, `404`, `409`, `500`), and leaves `app/__init__.py` focused on app factory setup, configuration, and Module 01/02 routes.

**Q5. How do you ensure the app works on a fresh checkout with no manual SQL?**
> `create_app()` calls `init_app(app)` in `app/storage/database.py`, which validates the DB path, opens SQLite, and calls `apply_migrations()`. The migration runner creates `schema_migrations` and all 6 domain tables idempotently on first startup without overwriting existing data.

---

## 2. Database Schema & Migrations

**Q6. What tables exist in your schema and how are they related?**
> Seven tables total: `schema_migrations`, `cases`, `findings`, `iocs`, `case_iocs`, `analyst_notes`, and `case_activity`. `cases` is the parent entity with one-to-many links to `findings`, `analyst_notes`, and `case_activity`, and a many-to-many link to `iocs` through `case_iocs`.

**Q7. Why is `raw_sha256` indexed but NOT `UNIQUE` on the `cases` table?**
> Multiple analysts or phishing campaigns can submit identical emails as separate investigations (for example, targeted at different users or departments). Making `raw_sha256` non-unique avoids silently discarding evidence while still allowing fast fingerprint search and lookup.

**Q8. Why are `risk_score` and `threat_class` nullable (`NULL`) in Module 03?**
> Risk scoring and threat classification belong to Module 11, which has not been implemented yet. Keeping them `NULL` prevents fabricating fake scores or placeholder verdicts.

**Q9. How do you prevent duplicate IOCs and duplicate case-to-IOC links?**
> The `iocs` table enforces `UNIQUE (indicator_type, normalized_value)` with canonical normalization (for example, lowercasing domains/emails/hashes and canonicalizing IPs via `ipaddress.ip_address()`). The `case_iocs` join table uses `PRIMARY KEY (case_id, ioc_id)` with `ON CONFLICT DO NOTHING` so repeated links are ignored safely.

**Q10. Why did you use `PRAGMA foreign_keys = ON` and `ON DELETE RESTRICT`?**
> SQLite disables foreign-key checks by default on every new connection, so `connect_sqlite()` explicitly enables `PRAGMA foreign_keys = ON`. Using `ON DELETE RESTRICT` prevents accidental cascading deletion of findings, notes, IOCs, or audit logs even if someone runs a raw `DELETE FROM cases`.

**Q11. Why enable WAL mode and `busy_timeout`?**
> `PRAGMA journal_mode = WAL` (Write-Ahead Logging) allows concurrent readers alongside a writer on file-backed databases and improves crash resilience. `PRAGMA busy_timeout = 5000` tells SQLite to wait up to 5 seconds for a lock instead of failing immediately.

**Q12. How do migrations preserve existing data and handle failures?**
> `apply_migrations()` tracks applied version numbers in `schema_migrations`, skips already applied migrations (idempotent), and executes each pending migration inside `BEGIN ... COMMIT`. If any SQL statement fails, it runs `ROLLBACK` so the schema is never left half-migrated.

**Q13. Why don't you store raw `.eml` bytes or attachment binaries in SQLite?**
> Storing raw malicious payloads on disk or bloating the database increases security risk and storage overhead. Module 03 stores structured parsed metadata, decoded text bodies, attachment metadata/hashes (`sha256` and `md5`), and the raw email's `raw_sha256` fingerprint.

---

## 3. Case Lifecycle & REST API

**Q14. What are the case statuses and why is archival separate from `status`?**
> The 5 statuses are `NEW`, `IN_PROGRESS`, `UNDER_REVIEW`, `ESCALATED`, and `CLOSED`. Archival uses a separate `archived_at` timestamp so archiving or restoring a case preserves whether it was previously `CLOSED`, `ESCALATED`, or `IN_PROGRESS`.

**Q15. What does `DELETE /api/cases/<case_id>` do, and why?**
> It performs a non-destructive soft delete (archives the case by setting `archived_at`) rather than permanently deleting investigation evidence, and logs a `CASE_ARCHIVED` entry in `case_activity`.

**Q16. Can a closed case be reopened?**
> Yes. `ALLOWED_STATUS_TRANSITIONS` allows `CLOSED` → `IN_PROGRESS` or `UNDER_REVIEW`. Disallowed transitions (such as `CLOSED` → `ESCALATED` or `NEW` → `NEW`) return HTTP `409 Conflict`.

**Q17. Why does `PATCH /api/cases/<case_id>` reject the `status` field?**
> Status changes follow strict workflow rules and generate explicit `STATUS_CHANGED` audit entries, so they are routed exclusively through `PATCH /api/cases/<case_id>/status`. Metadata edits (`title`, `priority`) stay separate on `PATCH /api/cases/<case_id>`.

**Q18. Why did you use `<case_id>` (string) instead of `<int:case_id>` in Flask routes?**
> With `<int:case_id>`, malformed inputs like `/api/cases/abc` or `/api/cases/1;DROP` trigger Flask's default HTML `404` page. Using `<case_id>` plus `_parse_case_id()` validates strictly and returns a clean JSON `400 Bad Request`.

**Q19. Which parser findings are auto-saved when creating a case?**
> Only real signals produced by Module 02: `sender_mismatch` (`MEDIUM`) and `delivery_path.anomalies` (`MEDIUM` for `negative_delay` clock skew, `LOW` for other anomalies). No fake detections are invented.

**Q20. How do HTTP status codes map to errors in your API?**
> `200` (OK), `201` (case/note created), `400` (validation/bad JSON/bad ID/bad sort/missing email), `404` (nonexistent case or unknown `/api/*` route), `409` (invalid status transition, double archive, restore of active case), `413` (payload > 16 MB), and `500` (sanitized DB/server error).

---

## 4. Security & Safety

**Q21. How do you prevent SQL injection in search, filters, and sorting?**
> Every user-controlled value is passed as a bound `?` parameter—never string-formatted into SQL. In `LIKE` searches, `_escape_like()` escapes `\`, `%`, and `_` with `ESCAPE '\'`. For `ORDER BY`, `sort_by` and `sort_dir` are checked against static allowlists (`SORT_FIELD_MAP` and `SORT_DIRECTIONS`).

**Q22. How do you prevent stored XSS when displaying saved subjects or analyst notes?**
> The API returns raw JSON strings (`application/json`). On `/workbench`, `app.js` renders all untrusted case metadata, subjects, findings, IOCs, notes, and activity entries strictly via `document.createElement()`, `textContent`, and `replaceChildren()`—never `innerHTML`. HTML email bodies stay isolated inside `<iframe sandbox="">`.

**Q23. How is the SQLite database file protected from unauthorized web access or traversal?**
> `validate_db_path()` rejects null bytes, empty strings, non-SQLite extensions, relative `..` traversal escaping the project root, and any path inside `app/static/` or `app/templates/`. By default the DB lives in `instance/phishtriage.db` (`0700` dir, `0600` file), which is outside Flask's static directory and listed in `.gitignore`.

**Q24. Is `case_activity` tamper-proof?**
> No—and we explicitly document that. It provides investigation traceability during normal operation, but without cryptographic hash chaining or write-once external storage, someone with local filesystem access to the SQLite file could modify it.

**Q25. Is the Case Management API safe to expose publicly on the internet?**
> No. Authentication and authorization are not implemented in Module 03, so `author`/`actor` fields are unverified local labels. It is strictly intended for local-only analyst usage until authentication is added.

**Q26. How do you handle `NaN`/`Infinity`, oversized inputs, and database errors?**
> JSON serialization uses `allow_nan=False`. Max length limits guard `title` (256), `author` (100), `note` (4000), `search` (200), and IOC values (2048); pagination caps `page_size` at `PHISHTRIAGE_MAX_PAGE_SIZE` (default 100); request size caps at 16 MB (`413`). Database exceptions log only the exception type server-side and return a generic JSON error without SQL statements or file paths.

---

## 5. Testing & Validation

**Q27. How did you test Module 03 without polluting the real database?**
> Every test fixture uses pytest's isolated `tmp_path` directory (creating a fresh throwaway SQLite file per test) or `:memory:`. Synthetic phishing email fixtures are used—never real malware or live URLs.

**Q28. How did you measure code coverage without `pytest-cov` installed?**
> Because the environment is offline and we avoided adding extra dependencies, we wrote a small script using Python's built-in `trace` and `ast` modules to measure executed statement start lines against all `app/storage/*.py` files and `app/cases.py`. Result: **89.9%** for `app/storage/*.py` (**89.3%** combined).

**Q29. How did you prove persistence across application restarts?**
> Both in automated tests (`test_data_survives_app_restart`) and in live runtime validation (`run.py` on port `5059`): we created a case, added a note, updated status to `IN_PROGRESS`, archived/restored it, terminated the Flask process completely, started a brand new `run.py` process on the same DB file, and confirmed the case, notes (1), activity (5), and parser findings (2) were all intact.

**Q30. How is Module 03 ready for Modules 04–14?**
> Future modules (Ingestion & Samples, Auth Checks, URL Analysis, Attachment Inspection, YARA, Rules, IOC Correlation, Risk Scoring, SOC Escalation) can reuse `CaseRepository` methods (`add_finding`, `upsert_ioc`, `associate_ioc`, `add_note`, `get_case`) and populate the nullable `risk_score`/`threat_class` columns via incremental migrations without breaking Module 03.
