# Module 03 — Test & Validation Report

## Environment

- **Python:** `3.14.9` (`/home/paachu/Desktop/pop (3)/pop (2)/pop/venv/bin/python`)
- **Test Runner:** `pytest 8.0.0`
- **Dependencies:** `Flask 3.0.2`, `python-dotenv 1.0.1`, `pytest 8.0.0` (no new packages installed)
- **Git status:** Not a Git repository (`git status` exited with code `128`).

---

## Baseline Test Run (Before Module 03)

- **Command:** `venv/bin/python -m pytest -v`
- **Exit Code:** `0`
- **Result:** **17 passed in 0.34s** (`10` in `tests/test_app.py`, `7` in `tests/test_parser.py`).

---

## Final Automated Test Suite (After Module 03)

- **Command:** `venv/bin/python -m pytest -v`
- **Exit Code:** `0`
- **Result:** **42 passed in 0.80s** (`10` in `tests/test_app.py`, `7` in `tests/test_parser.py`, `9` in `tests/test_storage.py`, `3` in `tests/test_migrations.py`, `7` in `tests/test_cases_api.py`, `6` in `tests/test_case_security.py`).

---

## Code Coverage (New Module 03 Code)

Measured with Python's standard-library `trace` + `ast` (because `pytest-cov` / `coverage` is not installed in the offline environment).

- **Command:** `venv/bin/python "/home/paachu/.gemini/antigravity-cli/brain/0149250b-9d39-4183-98f9-5771ca687e56/scratch/measure_coverage.py"`
- **Exit Code:** `0`

| File | Hit / Executable Statements | Coverage |
| --- | ---: | ---: |
| `app/storage/__init__.py` | 7 / 7 | 100.0% |
| `app/storage/database.py` | 113 / 133 | 85.0% |
| `app/storage/exceptions.py` | 7 / 7 | 100.0% |
| `app/storage/migrations.py` | 37 / 37 | 100.0% |
| `app/storage/models.py` | 50 / 51 | 98.0% |
| `app/storage/repository.py` | 396 / 444 | 89.2% |
| `app/storage/schema.py` | 4 / 4 | 100.0% |
| `app/cases.py` | 144 / 166 | 86.7% |
| **Storage Layer (`app/storage/*.py`)** | **614 / 683** | **89.9%** |
| **Total Module 03 (`app/storage` + `app/cases.py`)** | **758 / 849** | **89.3%** |

Target was `>= 85%`; achieved **89.9%** on `app/storage/*.py` (**89.3%** combined).

---

## JavaScript Syntax Check

- **Command:** `node --check app/static/js/app.js`
- **Exit Code:** `0` (no syntax errors)

---

## Practical Runtime Validation

Executed against a live `run.py` Flask process on port `5059` backed by a fresh temporary SQLite file.

- **Command:** `venv/bin/python "/home/paachu/.gemini/antigravity-cli/brain/0149250b-9d39-4183-98f9-5771ca687e56/scratch/runtime_validate.py"`
- **Exit Code:** `0`

| # | Validation Check | Status | Evidence |
| --- | --- | --- | --- |
| 1 | App starts with no existing DB | Passed | Started `run.py` with non-existent temp DB path |
| 2 | Database and tables created automatically | Passed | Tables: `analyst_notes`, `case_activity`, `case_iocs`, `cases`, `findings`, `iocs`, `schema_migrations`, `sqlite_sequence` |
| 3 | Synthetic `.eml` parsed via `POST /parse` | Passed | `200 OK`, `raw_sha256` matched original bytes, `sender_mismatch=True`, `attachments=1` |
| 4 | Parsed email saved as case | Passed | `POST /api/cases` -> `201`, `id=1`, `ref=PT-20261220-42675F` |
| 5 | Case retrieved | Passed | `GET /api/cases/1` -> `200 OK`, `risk_score=None`, `threat_class=None` |
| 6 | Analyst note added | Passed | `POST /api/cases/1/notes` -> `201`, `note_id=1` |
| 7 | Case status updated | Passed | `PATCH /api/cases/1/status` -> `IN_PROGRESS` |
| 8 | Search and filtering work | Passed | `GET /api/cases?q=Runtime%20Validation&status=IN_PROGRESS` -> `total=1` |
| 9 | Case archived and restored | Passed | Preserved `status=IN_PROGRESS` across both operations |
| 10 | Data survives app restart | Passed | Restarted `run.py` process; `notes=1`, `activity=5`, `findings=2` persisted |
| 11 | Modules 01 & 02 remain functional | Passed | `/health`, `/parse`, and all 17 baseline tests passed |
| 12 | No attachments written or executed | Passed | `harmless.bin` absent from temp dir and repository root |
| 13 | No extracted URLs fetched | Passed | Code contains zero outbound HTTP client calls; email URL used `.invalid` domain |

### Filesystem Permission Check
Verified `instance/` directory created with mode `0700` (`drwx------`) and `instance/phishtriage.db` created with mode `0600` (`-rw-------`).

### Not Tested / Deferred
- Interactive browser rendering check (automated DOM/template/JS-syntax checks passed; manual visual QA in browser was not run in this headless CLI session).
- Concurrent multi-process stress testing beyond SQLite WAL + `busy_timeout` configuration.
