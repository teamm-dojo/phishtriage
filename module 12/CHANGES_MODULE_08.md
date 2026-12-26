# Changes Made — Module 08 (YARA Detection Engine)

This file tracks all additions and modifications made on top of **Modules 01–07** (source commit `1a2c9adb580ca4ef016c4fb1ddecdfb6d97857e8` under `module 7/`) to implement **Module 08 — YARA Detection Engine** in the cumulative `module 8/` snapshot.

---

## Summary of Changes

1. **Pinned Genuine Native YARA Dependency (`requirements.txt`)** — added `yara-python==4.5.4` (verified with the prebuilt `cp312` manylinux wheel on Python `3.12.16`; graceful `UNAVAILABLE` degradation when missing).
2. **Added Native YARA Detection Package (`app/detection/`)** — containment-hardened rule loading and compilation (`includes=False`, symlink/traversal guards, duplicate ID & required-metadata validation, file/line compiler errors), reusable `YaraEngine` with 5-second native per-scan timeout, 15-second overall budget, 5 MB input cap, 20-attachment cap, bounded printable evidence snippets, explicit statuses (`MATCHED`, `NO_MATCH`, `TIMEOUT`, `SKIPPED`, `ERROR`, `UNAVAILABLE`), and Module 09 signal export.
3. **Added Original Defensive Rule Library (`rules/yara/`)** — 23 harmless defensive rules across `headers` (4), `body_text` (5), `body_html` (4), `attachment` (8), and `raw_email` (2) with **0 false positives** across all benign and harmless attachment fixtures.
4. **Added REST API & Integrated Modules 02, 03, 04, and 07** — added `GET /api/yara/rules`, `POST /api/yara/scan`, `GET /api/cases/<case_id>/yara`, and `GET /yara`; persisted rule matches under `source_module="yara_engine"` in the existing SQLite `findings` table (no schema migrations); enriched `IngestedMessageResult.yara_scan` across EML, raw, MBOX, and synthetic sample ingestion; reused `parse_email()` and `extract_raw_attachments_from_email()` strictly in memory.
5. **Added Dedicated `/yara` UI & Case Detail Integration** — built `app/templates/yara.html` and `app/static/js/yara.js` and updated `/cases` with safe DOM rendering (`createElement`/`textContent`, zero `innerHTML`).
6. **Added Automated Tests & Documentation** — added **25 tests** across 5 test files (**148 total passing**, **91% coverage** on new Module 08 code) plus `docs/MODULE_08_*.md`.

---

## File-by-File Breakdown

### Added Files

| File | Purpose |
| --- | --- |
| `app/detection/__init__.py` | Public exports for Module 08 engine, loader, models, constants, and exceptions. |
| `app/detection/exceptions.py` | Exception hierarchy (`YaraDetectionError`, `YaraUnavailableError`, `YaraRuleError`, `YaraPathError`, `YaraCompileError`, `YaraScanTimeoutError`, `YaraValidationError`) with filename and line metadata. |
| `app/detection/yara_models.py` | Typed dataclasses (`YaraConfig`, `YaraRuleMetadata`, `YaraRuleInventory`, `YaraEvidenceSnippet`, `YaraMatchResult`, `YaraTargetScanResult`, `YaraScanReport`), status/target constants, and `to_finding_signals()` for Module 03 & Module 09. |
| `app/detection/yara_loader.py` | Approved-root containment, symlink rejection, `include` directive blocking, metadata & duplicate-ID validation, deterministic `.yar`/`.yara` discovery, and `yara.compile(..., includes=False)` with file/line errors. |
| `app/detection/yara_engine.py` | Reusable `YaraEngine` (`scan_email`, `scan_headers`, `scan_body`, `scan_attachment`, `scan_bytes`, `validate_rules`, `get_rule_inventory`, `build_report`) with 5s timeout, overall budget, bounded evidence, and error continuation. |
| `app/yara_api.py` | `yara_bp` Blueprint exposing `GET /api/yara/rules` and `POST /api/yara/scan` (rejecting arbitrary rule uploads/filesystem parameters). |
| `app/templates/yara.html` | Dedicated Module 08 YARA Detection Engine page (supports `?case_id=<id>`). |
| `app/static/js/yara.js` | Safe-DOM frontend client for rule inventory, scanning, result tables, and case deep-linking (zero `innerHTML`). |
| `rules/yara/headers/header_suspicious.yar` | 4 defensive header rules (Reply-To anomalies, auth failure headers, bulk mailers, synthetic spoof marker). |
| `rules/yara/body/body_phishing_text.yar` | 5 defensive plain-text body rules (credential harvest, urgent verification, payment/wire redirection, BEC lure, synthetic marker). |
| `rules/yara/body/body_phishing_html.yar` | 4 defensive HTML body rules (password forms, obfuscated scripts, suspicious embeds, synthetic marker). |
| `rules/yara/attachments/attachment_suspicious.yar` | 8 defensive attachment rules (PE, ELF, suspicious scripts, macros/DDE, PDF active tokens, embedded commands, HTML credential form, synthetic marker). |
| `rules/yara/attachments/raw_email_markers.yar` | 2 defensive raw RFC 5322 email rules (double-extension MIME header, synthetic marker). |
| `tests/test_yara_engine.py` | Unit tests for native availability, compilation & line errors, duplicate IDs, all scan targets, empty/oversized/missing bytes, native timeout & budget, bounded evidence, JSON serialization, `UNAVAILABLE` mode, error continuation, and config validation. |
| `tests/test_yara_rules.py` | Rule library tests for deterministic ordering, metadata completeness, 0 false positives on benign samples, suspicious fixture detection, missing metadata/mixed target rejection, and non-mutating `validate_rules()`. |
| `tests/test_yara_security.py` | Security tests for path traversal, symlink rejection, `include` directive blocking, zero network/subprocess/disk writes, no `innerHTML`, and API rejection of arbitrary rules & stack traces. |
| `tests/test_yara_api.py` | API and page tests for `GET /api/yara/rules`, `POST /api/yara/scan` (all input modes & validation), `/yara`, and `/cases`. |
| `tests/test_yara_integration.py` | Integration tests for SQLite `yara_engine` findings persistence, `GET /api/cases/<id>/yara` (stored attachment `SKIPPED`), EML, raw, MBOX, and synthetic sample ingestion. |
| `docs/MODULE_08_IMPLEMENTATION.md` | Architecture, compatibility notes, configuration, API endpoints, and Module 09 readiness. |
| `docs/MODULE_08_RULE_REFERENCE.md` | Complete inventory and false-positive notes for all 23 bundled YARA rules. |
| `docs/MODULE_08_SECURITY_REPORT.md` | Security controls matrix, practical verification evidence, and known limitations. |
| `docs/MODULE_08_TEST_REPORT.md` | Baseline & final test runs, native YARA proof, 91% coverage breakdown, and runtime validation table. |
| `CHANGES_MODULE_08.md` | This change log for Module 08. |

### Modified Files

| File | What Changed |
| --- | --- |
| `requirements.txt` | Added and pinned `yara-python==4.5.4`. |
| `.env.example` | Documented `PHISHTRIAGE_YARA_*` configuration defaults. |
| `app/__init__.py` | Configured `YaraConfig`, compiled `YaraEngine` once into `app.extensions["phishtriage_yara_engine"]`, registered `yara_bp`, and added `GET /yara`. |
| `app/cases.py` | Passed the app's compiled `yara_engine` to `create_case()` and added `GET /api/cases/<case_id>/yara`. |
| `app/storage/repository.py` | Added `_extract_yara_findings()` and optional `yara_engine` / `record_yara_findings` parameters in `CaseRepository.create_case()` (no schema migration). |
| `app/ingestion/models.py` | Added optional `yara_scan` field to `IngestedMessageResult`. |
| `app/ingestion/service.py` | Added `yara_engine` injection, populated `yara_scan` & warnings, and passed `yara_engine` to `create_case()`. |
| `app/ingestion_api.py` | Passed `app.extensions["phishtriage_yara_engine"]` into `IngestionService`. |
| `app/templates/cases.html`, `app/static/js/cases.js` | Added **Open in YARA** link and **YARA Detection** summary/findings badges in Case Detail using safe DOM rendering. |
| `app/static/js/common.js`, `app/templates/landing.html` | Added `YARA Detection (/yara)` to the Staggered Menu drawer. |
| `README.md` | Added section `1g. Module 08 — YARA Detection Engine`. |
