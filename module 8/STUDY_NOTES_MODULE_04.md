# PhishTriage Study Notes — Module 04 (Ingestion & Samples)

These notes explain the concepts, architecture, MBOX format mechanics, validation rules, security findings, and testing behind **Module 04 — Ingestion and Samples** in PhishTriage.

---

## 1. Big Picture: How Module 04 Connects Everything

Before Module 04, users had to paste raw text or upload one `.eml` file at a time through `/parse` or `/api/cases`. There was no batch mailbox import, no centralized upload validator, and no built-in safe sample library for testing or demos.

Module 04 introduces a **single reusable ingestion pipeline** that sits right in front of Module 02 (parser) and Module 03 (SQLite storage):

```text
  .eml file  /  .mbox mailbox  /  raw email text  /  synthetic sample ID
                                │
                                ▼
             app/ingestion_api.py (Blueprints)
                                │
                                ▼
         app/ingestion/service.py (IngestionService)
          ├── validators.py     (extensions, sizes, traversal, symlinks)
          ├── eml_reader.py     (single-message bytes check)
          ├── mbox_reader.py    (stdlib mailbox.mbox + temp file cleanup)
          └── sample_library.py (allowlisted manifest.json loader)
                                │
                ┌───────────────┴───────────────┐
                ▼                               ▼
      Module 02 parse_email()         Module 03 CaseRepository
      (NO duplicate parser!)          (isolated tx per message)
                │                               │
                └───────────────┬───────────────┘
                                ▼
                    IngestionBatchResult JSON
```

**Why this matters for Module 14:** When PhishTriage later builds the full `TriagePipeline`, it can simply call `IngestionService` instead of duplicating upload logic.

---

## 2. Four Supported Source Types (`app/ingestion/models.py`)

| Source Type | Input | Memory Strategy |
| --- | --- | --- |
| `EML_FILE` | `.eml` upload (case-insensitive) | Purely in-memory (`read_eml_bytes`) |
| `MBOX_FILE` | `.mbox` / `.mbx` upload (Thunderbird format) | Staged in `0600` temp file, read incrementally |
| `RAW_EMAIL` | JSON `raw_email`, form field, or raw body | Purely in-memory |
| `SYNTHETIC_SAMPLE` | Allowlisted manifest ID (no file path from client!) | Read from `samples/` after path + symlink checks |

Unsupported formats (especially archives like `.zip`, `.tar`, `.gz`, `.tgz`, `.bz2`, `.xz`, `.rar`, `.7z`) are rejected with HTTP **`415 Unsupported Media Type`** and never extracted.

---

## 3. EML Reader (`app/ingestion/eml_reader.py`)

- **Why preserve raw bytes unmodified?** So `hashlib.sha256(raw_bytes)` produces the exact original message fingerprint regardless of decoding fallbacks.
- **Why ignore browser `Content-Type`?** Browsers frequently send `application/octet-stream` or blank MIME types for `.eml` files—and attackers can spoof MIME types anyway. Validation checks the file extension (case-insensitively), size limits, and non-empty bytes instead.
- **Dual size check:** Checks both `max_upload_bytes` (`16 MB`) and `max_message_bytes` (`5 MB`).

---

## 4. Thunderbird MBOX Format & Reader (`app/ingestion/mbox_reader.py`)

### What is an MBOX file?
- A single plain-text file storing **multiple emails back-to-back** (used by Mozilla Thunderbird and Unix mail spools).
- Each email starts with an **envelope separator line**:
  `From sender@example.com Tue Jan 15 10:00:00 2024`
- Any line inside an email *body* that happens to start with `From ` gets escaped as `>From ` so readers don't mistakenly split the email in half.

### Why NOT split naively on `"\nFrom "`?
Naive splitting breaks on:
- Escaped `>From ` lines inside message bodies
- `LF` vs `CRLF` line endings
- Quoted headers or malformed blank lines
- Huge files (loading the entire mailbox into RAM at once)

### How our reader works:
1. Writes uploaded bytes/stream in **64 KB chunks** to a secure temp file via `tempfile.mkstemp(prefix="phishtriage_", suffix=".mbox")` with POSIX mode `0600` (`-rw-------`).
2. Checks `total_written <= max_upload_bytes` while streaming—aborts and deletes the temp file immediately if exceeded!
3. Verifies an envelope `From ` separator exists (`_has_envelope_from_line`) so random garbage files raise `MailboxReadError` (`400`) instead of silently returning 0 messages.
4. Opens with Python stdlib `mailbox.mbox(tmp_path, create=False)` (handles envelope splitting + `>From ` unescaping).
5. Uses `mbox._toc` byte offsets (`stop - start`) to check message size **before** reading a huge message into RAM—oversized entries are safely **skipped**.
6. Stops at `effective_limit = min(requested_max_messages, server_max_mbox_messages)` and sets `truncated = True`.
7. Closes `mbox` and deletes the temp file inside a **`finally` block** (runs on success, validation error, parser error, AND DB error).

**Key distinction:** Staging a temporary `.mbox` file for seeking offsets is **not** attachment extraction—attachments are never written to disk or executed.

---

## 5. Duplicate Handling & Isolated Transactions (`app/ingestion/service.py`)

- **SHA-256 fingerprint** is computed from each message's original bytes.
- Two duplicate checks run per message:
  1. `in_batch`: was this SHA-256 already seen earlier in this same MBOX batch?
  2. `existing_case_references`: read-only lookup via `CaseRepository.find_case_references_by_sha256()` (uses existing index `idx_cases_raw_sha256`—no DB schema change!).
- **Default policy (`skip_duplicates=false`):** Flags the duplicate with warnings and `duplicate.is_duplicate = true`, **but still saves** it if requested so legitimate separate investigations are never silently lost.
- **Retry-safe mode (`skip_duplicates=true`):** Skips duplicate creation and increments `skipped_count`.
- **Isolated transactions:** Each valid message calls `CaseRepository.create_case()` in its own SQLite transaction. If message #2 is empty/malformed or fails DB persistence, messages #1 and #3 still succeed and `persisted_count` accurately reflects only committed cases!

---

## 6. Synthetic Sample Library (`samples/` + `sample_library.py`)

**21 inert fictional samples** across **6 categories**:
- `benign` (3): plain business, multipart project update, calendar notification
- `phishing` (4): account verify lure, RFC 2047 display-name impersonation, Reply-To mismatch, misleading HTML anchor
- `bec` (3): urgent payment, executive impersonation, invoice bank-detail change
- `attachments` (4): harmless `.txt`, minimal PDF fixture, inert `.pdf.exe` double extension, `image/png` MIME for `.pdf` filename
- `malformed` (4): missing headers, broken MIME boundary, invalid RFC 2047 charset, empty body
- `mailboxes` (3): mixed triage (with escaped `>From `), mailbox with empty entry, mailbox with duplicates

**Safety guarantees:**
- Reserved RFC 2606 domains (`.example`, `.invalid`) and RFC 5737 IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
- Zero malware, zero executable code, zero real PII, zero live URLs.
- Manifest requires `synthetic: true` on every entry.
- API takes only a strict slug `sample_id` (`^[a-z0-9][a-z0-9_-]{1,63}$`)—**never** a client filesystem path!
- `resolve_safe_child_path()` runs both when loading `manifest.json` **and** when reading bytes (prevents symlink-swap TOCTOU attacks).

---

## 7. Security Highlight Discovered During Testing

When testing `POST /api/ingestion/eml` with `filename="../evil.eml"`, **Werkzeug's multipart parser silently stripped `../`** from `FileStorage.filename`, turning it into `evil.eml` before our handler even ran!

**Fix (`app/ingestion_api.py`):** Added `_get_uploaded_filename()` to inspect the raw `Content-Disposition` header (`filename="..."`) first so traversal attempts are explicitly detected and rejected with HTTP `400` instead of silently normalized. Great talking point for a viva!

---

## 8. Key Numbers & Facts to Remember

- **New package:** `app/ingestion/` (8 files) + `app/ingestion_api.py`
- **New REST endpoints:** `6` (`POST /api/ingestion/{eml,mbox,raw}`, `GET /api/samples`, `GET /api/samples/<id>`, `POST /api/samples/<id>/ingest`)
- **Synthetic samples:** `21` across `6` categories
- **Default limits:** `16 MB` upload, `100` MBOX messages, `5 MB` per message, `255` char filename
- **HTTP status codes:** `200`, `400`, `404`, `413` (oversized), `415` (unsupported extension/archive), `500`
- **Tests:** `42` baseline → **`83` total passing** (`1.65s`, +41 new)
- **Coverage (`stdlib trace + ast`):** **`89.4%`** (`app/ingestion/*.py`), **`87.1%`** combined with `app/ingestion_api.py`
- **Offline check:** `socket.create_connection` monkeypatch confirmed zero outbound network calls
