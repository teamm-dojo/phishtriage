# Module 04 — Ingestion and Samples Implementation

## Executive Summary

Module 04 adds a secure, offline, reusable email ingestion subsystem and an allowlisted synthetic sample library to **PhishTriage**. It supports single `.eml` files, Thunderbird-compatible `.mbox`/`.mbx` mailbox batches, raw RFC 5322 text, and 21 server-side fictional fixtures across 6 categories—all reusing Module 02 (`parse_email`) and optionally persisting via Module 03 (`CaseRepository`). Zero new third-party dependencies were added.

---

## Repository Baseline

- **Local Git state:** Workspace directory is not initialized as a Git repository (`git status` exited `128`). Previous Module 03 snapshot was pushed separately to `teamm-dojo/phishtriage` under `module 3/`.
- **Runtime:** `Python 3.14.9` in `venv/` (`Flask 3.0.2`, `python-dotenv 1.0.1`, `pytest 8.0.0`).
- **Baseline tests:** **42 passed** in `1.06s` (Modules 01, 02, and 03 intact).
- **Verified Module 03 capabilities:** SQLite DB with WAL, `foreign_keys`, migrations, `CaseRepository` CRUD/workflow/findings/IOCs/notes/activity/search/archive/restore, `/api/cases/*`, and `/workbench` UI.

---

## Architecture Overview

```text
  .eml Upload / .mbox Upload / Raw Email / Synthetic Sample ID
                               │
                               ▼
              app/ingestion_api.py (Flask Blueprints)
               ├── /api/ingestion/{eml,mbox,raw}
               └── /api/samples{,/<id>,/<id>/ingest}
                               │
                               ▼
              app/ingestion/service.py (IngestionService)
               ├── validators.py     (filename, extension, size, traversal)
               ├── eml_reader.py     (single .eml byte validation)
               ├── mbox_reader.py    (stdlib mailbox.mbox + temp cleanup)
               └── sample_library.py (manifest allowlist + symlink guard)
                               │
               ┌───────────────┴───────────────┐
               ▼                               ▼
     Module 02 EmailParser          Module 03 CaseRepository
     (RFC 5322 / MIME / Hops)       (isolated tx per message)
               │                               │
               └───────────────┬───────────────┘
                               ▼
                  IngestionBatchResult JSON
```

### Key Architectural Decisions

1. **Single Parser:** Zero duplicate RFC 5322/MIME parsing; every message flows through `app.parser.parse_email()`.
2. **Thunderbird-Compatible MBOX Reader:** Uses stdlib `mailbox.mbox` over a securely created temp file (`tempfile.mkstemp`, mode `0600`) with byte-offset pre-checking (`_toc`) so oversized messages are skipped before loading into memory. `>From ` lines are unescaped per mboxo/mboxrd rules.
3. **Isolated Persistence Transactions:** Each valid message saved via `CaseRepository.create_case()` commits independently; a malformed or failing message does not roll back valid sibling messages.
4. **Raw `Content-Disposition` Filename Check:** `_get_uploaded_filename()` inspects the raw multipart header so Werkzeug cannot silently strip `../` prefixes past our path-traversal validator.
5. **Bounded Batch Responses:** Single-message ingests return full `parsed_email`; MBOX batches return lightweight per-message metadata while full parsed objects live in SQLite when saved.
6. **Allowlisted Synthetic Samples:** Only manifest entries with `synthetic: true` and verified containment inside `samples/` are accessible.

---

## Supported Formats & MBOX Assumptions

| Source Type | Extensions / Input | Notes |
| --- | --- | --- |
| `EML_FILE` | `.eml` (case-insensitive) | Raw bytes preserved; browser MIME type ignored as untrusted |
| `MBOX_FILE` | `.mbox`, `.mbx` (case-insensitive) | Thunderbird mboxo/mboxrd format with `From ` envelopes and `>From ` unescaping; LF & CRLF supported |
| `RAW_EMAIL` | JSON `raw_email`, form field, or raw body | Preserves existing `POST /parse` contract |
| `SYNTHETIC_SAMPLE` | Allowlisted manifest ID | 21 fictional fixtures (`.eml` and `.mbox`) |

Unsupported: archive formats (`.zip`, `.tar`, `.gz`, `.tgz`, `.bz2`, `.xz`, `.rar`, `.7z`) return HTTP `415`. Proprietary mailbox stores (`.pst`, `.ost`, `.msf` index files) are not supported.

---

## Synthetic Sample Library Inventory (`samples/`)

- **`benign/` (3):** `benign-plain-business`, `benign-multipart-project`, `benign-service-notification`
- **`phishing/` (4):** `phish-account-verify`, `phish-display-name-impersonation`, `phish-reply-to-mismatch`, `phish-misleading-anchor`
- **`bec/` (3):** `bec-urgent-payment`, `bec-executive-impersonation`, `bec-invoice-change`
- **`attachments/` (4):** `att-harmless-text`, `att-harmless-pdf-fixture`, `att-double-extension-inert`, `att-mime-filename-mismatch`
- **`malformed/` (4):** `mal-missing-headers`, `mal-broken-mime-boundary`, `mal-invalid-encoded-header`, `mal-empty-body`
- **`mailboxes/` (3):** `mbox-mixed-triage`, `mbox-with-malformed`, `mbox-with-duplicates`

All fixtures use fictional identities, reserved `.example`/`.invalid` domains, RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), and inert non-executable payloads.

---

## Duplicate-Handling Policy

- Computes exact SHA-256 fingerprint from original message bytes.
- Tracks `in_batch` duplicates inside every batch and queries existing cases via `CaseRepository.find_case_references_by_sha256()`.
- **Default (`skip_duplicates=false`):** Flags duplicates with warnings and `duplicate.is_duplicate = true`, while preserving separate investigations (no `UNIQUE` constraint added to `raw_sha256`).
- **Retry-safe mode (`skip_duplicates=true`):** Skips duplicate creation and increments `skipped_count`.

---

## Configuration & Resource Limits

| Environment Variable | Default | Purpose |
| --- | --- | --- |
| `PHISHTRIAGE_MAX_UPLOAD_MB` | `16` | Maximum HTTP request / upload size |
| `PHISHTRIAGE_MAX_MBOX_MESSAGES` | `100` | Maximum messages processed per MBOX batch |
| `PHISHTRIAGE_MAX_MESSAGE_MB` | `5` | Maximum individual email size |
| `PHISHTRIAGE_MAX_FILENAME_LENGTH` | `255` | Maximum uploaded filename length |
| `PHISHTRIAGE_SAMPLES_DIR` | `samples/` | Optional override for sample directory |

Invalid or negative explicit config overrides raise `ValueError` at startup. Request `max_messages` parameters are clamped to `min(requested, server_limit)` and cannot bypass server limits. When an MBOX exceeds the message limit, processing stops cleanly with `truncated: true` and a warning noting `total_discovered`.

---

## Temporary File Lifecycle

- Single `.eml` and raw email inputs are processed purely in memory.
- MBOX uploads are staged using `tempfile.mkstemp(prefix="phishtriage_", suffix=".mbox")` with `0600` permissions (POSIX), read incrementally via `mailbox.mbox`, and closed + unlinked in a `finally` block on success, validation error, parser exception, and DB exception.
- **Attachments are never extracted to disk or executed.** Temporary mailbox staging exists solely so stdlib `mailbox.mbox` can seek message offsets without buffering an entire mailbox in RAM.

---

## Files Created & Modified

### Created
- `app/ingestion/__init__.py`, `exceptions.py`, `models.py`, `validators.py`, `eml_reader.py`, `mbox_reader.py`, `sample_library.py`, `service.py`
- `app/ingestion_api.py`
- `samples/manifest.json` + 21 fixture files under `samples/{benign,phishing,bec,attachments,malformed,mailboxes}/`
- `tests/test_ingestion.py`, `test_eml_reader.py`, `test_mbox_reader.py`, `test_upload_validation.py`, `test_sample_library.py`, `test_ingestion_api.py`, `test_ingestion_security.py`
- `docs/MODULE_04_IMPLEMENTATION.md`, `MODULE_04_API_REFERENCE.md`, `MODULE_04_SECURITY_REPORT.md`, `MODULE_04_TEST_REPORT.md`

### Modified
- `app/storage/repository.py` (added read-only `find_case_references_by_sha256()`)
- `app/__init__.py` (Module 04 config validation, `IngestionLimits`/`SampleLibrary` extensions, `ingestion_bp`/`samples_bp`)
- `.env.example`, `.gitignore`
- `app/templates/workbench.html`, `app/static/js/app.js`, `app/static/css/style.css`
- `README.md`, `CHANGES.md`

---

## Known Limitations & Module 05 Readiness

- Local-only model (no user authentication yet).
- MBOX imports process synchronously within request lifecycle; background queues are intentionally omitted.
- Module 04's `IngestionService` returns typed `IngestionBatchResult` / `IngestedMessageResult` structures ready for **Module 05 (Email Authentication)** and the future **Module 14 `TriagePipeline`**.
