# Changes Made — Module 04 (Ingestion & Samples)

This file tracks all additions and modifications made on top of **Modules 01–03** to implement **Module 04 — Ingestion and Samples**.

---

## Summary of Changes

1. **Added Offline Ingestion Package (`app/ingestion/`)** — unified `IngestionService` supporting `EML_FILE`, Thunderbird-compatible `MBOX_FILE` (`.mbox`/`.mbx`), `RAW_EMAIL`, and allowlisted `SYNTHETIC_SAMPLE`, reusing Module 02 (`parse_email`) and Module 03 (`CaseRepository`).
2. **Added Centralized Upload & Path Validation** — validates extensions, blocks archive formats (`415`), enforces upload/message/count limits (`413`), checks raw `Content-Disposition` headers against traversal, and blocks symlink escapes in `samples/`.
3. **Added Synthetic Sample Library (`samples/`)** — 21 inert, fictional fixtures across 6 categories (`benign`, `phishing`, `bec`, `attachments`, `malformed`, `mailboxes`) governed by `samples/manifest.json`.
4. **Added Ingestion & Sample REST APIs (`app/ingestion_api.py`)** — 6 endpoints under `/api/ingestion/*` and `/api/samples/*`, preserving `GET /health`, `POST /parse`, and all `/api/cases/*` routes.
5. **Extended Workbench UI (`/workbench`)** — added MBOX Batch Import panel, Synthetic Sample Library selector/filter, and Batch Results summary table with clickable Case Ref links using safe DOM text rendering.
6. **Added Automated Tests & Documentation** — added 41 new tests across 7 files (**42 → 83 passing tests**) plus 4 technical reports in `docs/`.

---

## File-by-File Breakdown

### Added Files

| File | Purpose |
| --- | --- |
| `app/ingestion/__init__.py` | Public exports for the ingestion and sample library package. |
| `app/ingestion/exceptions.py` | Domain exceptions: `IngestionError`, `ValidationError`, `UnsupportedMediaError`, `PayloadTooLargeError`, `MailboxReadError`, `SampleNotFoundError`, `SampleLibraryError`. |
| `app/ingestion/models.py` | Dataclasses (`IngestionLimits`, `DuplicateInfo`, `IngestedMessageResult`, `IngestionBatchResult`, `SampleDescriptor`) and source/category/extension constants. |
| `app/ingestion/validators.py` | `sanitize_display_filename()`, `validate_upload_filename()`, `validate_raw_size()`, `validate_sample_id()`, and `resolve_safe_child_path()` (raw, URL-decoded, double-decoded traversal + symlink checks). |
| `app/ingestion/eml_reader.py` | `read_eml_bytes()` for single `.eml` validation preserving original bytes for SHA-256 while ignoring untrusted browser MIME types. |
| `app/ingestion/mbox_reader.py` | `open_mbox_entries()` using stdlib `mailbox.mbox` over a `0600` temp file (`tempfile.mkstemp`), `_toc` byte-offset size pre-check, `>From ` unescaping, truncation, and guaranteed `finally` cleanup. |
| `app/ingestion/sample_library.py` | `SampleLibrary` validating `samples/manifest.json`, enforcing `synthetic: true`, and re-checking path containment/symlinks on every read. |
| `app/ingestion/service.py` | `IngestionService` orchestrating validation, parsing (Module 02), duplicate detection (`in_batch` + Module 03 DB lookup), isolated per-message persistence, and batch summary generation. |
| `app/ingestion_api.py` | Flask Blueprints `ingestion_bp` (`/api/ingestion/{eml,mbox,raw}`) and `samples_bp` (`/api/samples{,/<id>,/<id>/ingest}`) with raw `Content-Disposition` filename extraction and sanitized JSON error handlers. |
| `samples/manifest.json` | Trusted allowlist manifest describing all 21 synthetic fixtures. |
| `samples/benign/*.eml` (3 files) | `benign_plain_business.eml`, `benign_multipart_project.eml`, `benign_service_notification.eml`. |
| `samples/phishing/*.eml` (4 files) | `phish_account_verify.eml`, `phish_display_name_impersonation.eml`, `phish_reply_to_mismatch.eml`, `phish_misleading_anchor.eml`. |
| `samples/bec/*.eml` (3 files) | `bec_urgent_payment.eml`, `bec_executive_impersonation.eml`, `bec_invoice_change.eml`. |
| `samples/attachments/*.eml` (4 files) | `att_harmless_text.eml`, `att_harmless_pdf_fixture.eml`, `att_double_extension_inert.eml`, `att_mime_filename_mismatch.eml`. |
| `samples/malformed/*.eml` (4 files) | `mal_missing_headers.eml`, `mal_broken_mime_boundary.eml`, `mal_invalid_encoded_header.eml`, `mal_empty_body.eml`. |
| `samples/mailboxes/*.mbox` (3 files) | `mbox_mixed_triage.mbox`, `mbox_with_malformed.mbox`, `mbox_with_duplicates.mbox`. |
| `tests/test_ingestion.py` | 5 tests for `IngestionService` (EML/raw/MBOX/samples, duplicates, `skip_duplicates`, persistence failure handling). |
| `tests/test_eml_reader.py` | 2 tests for byte preservation, case-insensitive extensions, empty/oversized/bad extension rejection. |
| `tests/test_mbox_reader.py` | 3 tests for message order, `>From ` unescaping, truncation, oversized skipping, empty/malformed errors, and temp cleanup. |
| `tests/test_upload_validation.py` | 19 parametrized tests for filenames, traversal/encoding, archive rejection (`415`), sample IDs, and symlink guards. |
| `tests/test_sample_library.py` | 2 tests for loading all 6 categories, filtering, invalid/non-synthetic manifests, traversal, and symlink escapes. |
| `tests/test_ingestion_api.py` | 5 integration tests for `/api/ingestion/{eml,mbox,raw}`, `/api/samples/*`, limit clamping, and invalid config rejection. |
| `tests/test_ingestion_security.py` | 5 security tests for traversal, `413` JSON, XSS/SQLi safety, zero outbound network (`socket.create_connection` guard), and temp cleanup. |
| `docs/MODULE_04_IMPLEMENTATION.md` | Architecture, formats, sample inventory, duplicate policy, limits, temp lifecycle, and Module 05 readiness. |
| `docs/MODULE_04_API_REFERENCE.md` | API endpoint reference with request/response examples. |
| `docs/MODULE_04_SECURITY_REPORT.md` | Threat model, security controls table, and raw `Content-Disposition` finding. |
| `docs/MODULE_04_TEST_REPORT.md` | Baseline vs. final test results, coverage table, and live runtime validation evidence. |

### Modified Files

| File | What Changed |
| --- | --- |
| `app/storage/repository.py` | Added read-only `find_case_references_by_sha256(raw_sha256)` helper for duplicate lookup. |
| `app/__init__.py` | Added validated Module 04 settings (`PHISHTRIAGE_MAX_UPLOAD_MB`, `PHISHTRIAGE_MAX_MBOX_MESSAGES`, `PHISHTRIAGE_MAX_MESSAGE_MB`, `PHISHTRIAGE_MAX_FILENAME_LENGTH`, `PHISHTRIAGE_SAMPLES_DIR`), bound `IngestionLimits` & `SampleLibrary` to `app.extensions`, and registered `ingestion_bp` & `samples_bp`. |
| `app/templates/workbench.html` | Updated subtitle to Modules 02–04; added MBOX Batch Import panel, Synthetic Sample Library panel, and Batch Results summary table. |
| `app/static/js/app.js` | Added XSS-safe MBOX upload, sample loading/filtering/importing, and batch results rendering (`createElement`, `textContent`, `replaceChildren`). |
| `app/static/css/style.css` | Added matching dark-theme styles for ingestion panels, checkboxes, and sample preview box. |
| `.env.example` | Added Module 04 limit defaults. |
| `.gitignore` | Added `*.tmp` and `phishtriage_*.mbox`. |
| `README.md` | Added Module 04 summary and updated test count to 83. |
| `CHANGES.md` | Updated verification status to 83 passed and referenced Module 04 docs. |

### Unchanged Files

- `run.py`, `app/logger.py`, `requirements.txt`, `.env`
- All `app/parser/*` files (Module 02)
- `app/cases.py` and `app/storage/{database,exceptions,migrations,models,schema,__init__}.py` (Module 03)
- `app/templates/{base,index,landing}.html`
- All 42 baseline tests in `tests/test_{app,parser,storage,migrations,cases_api,case_security}.py`

---

## Verification Snapshot

- **Baseline tests (`venv/bin/python -m pytest -v`):** **42 passed** in `1.06s`
- **Final tests (`venv/bin/python -m pytest -v`):** **83 passed** in `1.65s`
- **Module 04 coverage (`stdlib trace + ast`):** **89.4%** (`app/ingestion/*.py`), **87.1%** combined with `app/ingestion_api.py`
- **JS syntax (`node --check app/static/js/app.js`):** Exit code `0`
- **Live runtime validation (`run.py`, port `5064`, fresh temp DB):** All executed checks **PASSED**
