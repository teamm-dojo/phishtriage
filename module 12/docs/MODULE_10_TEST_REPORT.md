# Module 10 Test & Runtime Validation Report

## 1. Environment

- **Python**: `3.12.16` (isolated `module 10/venv`)
- **Flask**: `3.0.2`
- **python-dotenv**: `1.0.1`
- **pytest**: `8.0.0`
- **yara-python**: `4.5.4` (23 native YARA rules loaded)
- **PyYAML**: `6.0.5` (24 YAML detection rules loaded)

## 2. Automated Test Results

### Baseline (Inherited Modules 01–09)
- Command: `./venv/bin/pytest -q`
- Result: **237 passed in 12.03s** (exit code `0`)

### Final Cumulative Suite (Modules 01–10)
- Command: `./venv/bin/pytest -q`
- Result: **271 passed in 13.19s** (exit code `0`)
  - 237 inherited tests (100% unmodified, all passing)
  - 34 new Module 10 tests across 8 test modules:
    - `tests/test_ioc_normalizer.py`
    - `tests/test_ioc_extractor.py`
    - `tests/test_ioc_repository.py`
    - `tests/test_ioc_correlation.py`
    - `tests/test_ioc_feeds.py`
    - `tests/test_ioc_integration.py`
    - `tests/test_ioc_api.py`
    - `tests/test_ioc_security.py`

## 3. Measured Module 10 Coverage

Command: `./venv/bin/coverage run --source=app.ioc,app.ioc_api -m pytest tests/test_ioc_*.py -q && ./venv/bin/coverage report -m`

| File | Stmts | Miss | Cover |
| --- | ---: | ---: | ---: |
| `app/ioc/__init__.py` | 11 | 0 | 100% |
| `app/ioc/correlator.py` | 56 | 0 | 100% |
| `app/ioc/exceptions.py` | 7 | 0 | 100% |
| `app/ioc/models.py` | 205 | 2 | 99% |
| `app/ioc/service.py` | 87 | 2 | 98% |
| `app/ioc/extractor.py` | 268 | 23 | 91% |
| `app/ioc_api.py` | 265 | 25 | 91% |
| `app/ioc/normalizer.py` | 184 | 19 | 90% |
| `app/ioc/feed_loader.py` | 184 | 24 | 87% |
| `app/ioc/repository.py` | 356 | 48 | 87% |
| `app/ioc/validator.py` | 279 | 44 | 84% |
| `app/ioc/schema.py` | 104 | 18 | 83% |
| **TOTAL** | **2006** | **205** | **90%** |

Target: **>= 85%** — **PASSED (90%)**.

## 4. JavaScript Syntax Validation

- `node --check app/static/js/ioc.js` — **PASSED** (exit code 0)
- `node --check app/static/js/cases.js` — **PASSED** (exit code 0)
- `node --check app/static/js/common.js` — **PASSED** (exit code 0)

## 5. Practical Runtime Validation

Executed directly inside `module 10/` against an isolated temporary SQLite database:
- All routes (`/`, `/workbench`, `/ingestion`, `/auth`, `/urls`, `/attachments`, `/yara`, `/rules`, `/cases`, `/iocs`, `/health`) returned HTTP `200` — **PASSED**
- Native YARA `4.5.4` with `23` rules loaded — **PASSED**
- YAML Rule Engine with `24` enabled rules — **PASSED**
- Bundled feed imports: JSON (`11`), CSV (`6`), Secondary JSON (`2`) — **PASSED**
- Cross-case correlation: `verify-login[.]invalid` matched across `2` distinct cases (`related_case_count=1`) — **PASSED**
- Concurrent rule finding writers (4 independent SQLite connections): `1` persisted row (zero duplicates) — **PASSED**
- `risk_score=None`, `threat_class=None` preserved — **PASSED**
- Offline operation (zero network calls) verified — **PASSED**
- Interactive visual browser QA: **NOT TESTED** (headless environment)
