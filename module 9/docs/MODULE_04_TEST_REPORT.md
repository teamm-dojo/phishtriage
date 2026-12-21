# Module 04 — Test & Runtime Validation Report

## Environment

- **Python:** `3.14.9` (`/home/paachu/Desktop/pop (3)/pop (2)/pop/venv/bin/python`)
- **Test Runner:** `pytest 8.0.0`
- **Dependencies:** `Flask 3.0.2`, `python-dotenv 1.0.1`, `pytest 8.0.0` (no new packages installed)

---

## Baseline Test Suite (Before Module 04)

- **Command:** `venv/bin/python -m pytest -v`
- **Exit Code:** `0`
- **Result:** **42 passed in 1.06s**

---

## Final Test Suite (After Module 04)

- **Command:** `venv/bin/python -m pytest -v`
- **Exit Code:** `0`
- **Result:** **83 passed in 1.65s** (`42` existing Module 01–03 regression tests + `41` new Module 04 tests across 7 files)

---

## Coverage Summary (New Module 04 Code)

Measured with Python standard-library `trace` + `ast` (because `pytest-cov` / `coverage` is not installed offline).

- **Command:** `venv/bin/python "/home/paachu/.gemini/antigravity-cli/brain/0149250b-9d39-4183-98f9-5771ca687e56/scratch/measure_m4_coverage.py"`
- **Exit Code:** `0`

| File | Hit / Executable | Coverage |
| --- | ---: | ---: |
| `app/ingestion/__init__.py` | 8 / 8 | 100.0% |
| `app/ingestion/eml_reader.py` | 15 / 16 | 93.8% |
| `app/ingestion/exceptions.py` | 8 / 8 | 100.0% |
| `app/ingestion/mbox_reader.py` | 110 / 131 | 84.0% |
| `app/ingestion/models.py` | 64 / 68 | 94.1% |
| `app/ingestion/sample_library.py` | 82 / 99 | 82.8% |
| `app/ingestion/service.py` | 117 / 124 | 94.4% |
| `app/ingestion/validators.py` | 76 / 83 | 91.6% |
| `app/ingestion_api.py` | 125 / 158 | 79.1% |
| **`app/ingestion/*.py` TOTAL** | **480 / 537** | **89.4%** |
| **COMBINED TOTAL** | **605 / 695** | **87.1%** |

Uncovered lines are primarily defensive OS/stream error branches (e.g., `chmod`/`unlink` `OSError` handlers, unexpected `mailbox.get_bytes` exceptions, non-object JSON manifest edge cases, and form-encoded raw body branches).

---

## JavaScript Syntax Check

- **Command:** `node --check app/static/js/app.js`
- **Exit Code:** `0`

---

## Live Runtime Validation (`run.py`, Port `5064`, Fresh Temp DB)

- **Command:** `venv/bin/python "/home/paachu/.gemini/antigravity-cli/brain/0149250b-9d39-4183-98f9-5771ca687e56/scratch/runtime_validate_m4.py"`
- **Exit Code:** `0`

| # | Check | Status | Evidence |
| --- | --- | --- | --- |
| 1–2 | App starts & SQLite DB initializes automatically | PASSED | Started `run.py` with non-existent temp DB; DB created |
| 3 | Individual `.eml` upload & persistence | PASSED | `POST /api/ingestion/eml` → `200`, saved `PT-20261220-2037D0` |
| 4 | Raw email ingestion (`/parse` + `/api/ingestion/raw`) | PASSED | Matching `raw_sha256` across both endpoints |
| 5–7 | MBOX split, parse & persist | PASSED | `mbox_mixed_triage.mbox` split into 3 discovered, 2 saved |
| 8 | Persisted cases appear in case history | PASSED | `GET /api/cases` → `total=4` |
| 9 | Synthetic samples listed & imported | PASSED | Listed 21 samples; ingested `att-double-extension-inert` |
| 10 | Duplicate detection | PASSED | Raw re-ingest flagged duplicate against `PT-20261220-2037D0` |
| 11 | Malformed mailbox error | PASSED | Returned controlled HTTP `400` |
| 12 | Upload size limit (`1 MB`) | PASSED | `2 MB` upload returned HTTP `413` JSON |
| 13 | Message count limit (`max=2`) | PASSED | Client `max_messages=99` clamped; `truncated=true` |
| 14 | Path traversal blocked | PASSED | `../escape.eml` → `400`; `/api/samples/..secret` → `400` |
| 15 | Temp MBOX files cleaned up | PASSED | No leftover `phishtriage_*.mbox` files in temp dir |
| 16 | Modules 01–03 regressions | PASSED | All 42 baseline tests passed |
| 17 | No attachments written or executed | PASSED | `delivery_label.pdf.exe` absent from temp dir & repo root |
| 18 | No extracted URLs fetched | PASSED | `socket.create_connection` guard test passed; `.invalid` links |

### Not Tested
- Manual interactive visual browser QA (HTML/CSS/JS syntax verified via tests and `node --check`).
