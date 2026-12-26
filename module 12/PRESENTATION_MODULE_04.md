# PhishTriage — College Presentation Deck
### Module 04: Ingestion & Synthetic Sample Library

---

## Slide 1: Title Slide

- **Project:** **PhishTriage** — Phishing Email Header & Attachment Triage Workbench
- **Stage:** **Module 04 — Ingestion and Samples**
- **Tech Stack:** Python `3.14`, Flask `3.0.2`, SQLite, Python stdlib (`mailbox`, `tempfile`, `hashlib`, `urllib.parse`), Vanilla JS, Pytest
- **New External Dependencies:** **None**

**Speaker Notes:**
Position Module 04 as the unified, secure front door to PhishTriage. Modules 02 and 03 gave us parsing and persistence; Module 04 adds batch mailbox import (Thunderbird MBOX), centralized upload validation, duplicate reporting, and a built-in synthetic sample library—still completely offline with zero new dependencies.

---

## Slide 2: Why Module 04 Was Needed

- Analysts rarely triage just one pasted email at a time:
  - Real SOC exports often arrive as **Thunderbird `.mbox` mailbox bundles**.
  - Unvalidated uploads risk **path traversal, oversized payloads, archives, and memory exhaustion**.
  - Testing and demos need **safe, repeatable, inert phishing samples**—never real malware or PII.
- **Goal:** Build one reusable, strictly validated, offline ingestion pipeline feeding Module 02 & Module 03.

**Speaker Notes:**
Highlight the real-world motivation: safe handling of untrusted email bundles and repeatable demo/test fixtures without touching real phishing emails.

---

## Slide 3: Progression (Module 03 → Module 04)

| Aspect | After Module 03 | After Module 04 |
| --- | --- | --- |
| Supported Inputs | Single `.eml` / raw text | `.eml`, `.mbox`/`.mbx` batches, raw text, synthetic samples |
| Upload Security | Basic 16 MB cap | Centralized validator (extensions, `415` archives, traversal, symlinks, raw `Content-Disposition`) |
| Duplicate Handling | Indexed `raw_sha256` only | `in_batch` + existing case detection + optional `skip_duplicates` |
| Sample Fixtures | Inline JS demo string only | 21 manifest-governed synthetic fixtures (6 categories) |
| API Endpoints | `/health`, `/parse`, `/api/cases/*` | + 6 endpoints (`/api/ingestion/*`, `/api/samples/*`) |
| Automated Tests | 42 passed | **83 passed** (+41 new) |

**Speaker Notes:**
Show how Module 04 layers cleanly on top of Modules 01–03 with zero breaking changes.

---

## Slide 4: Architecture Overview

```text
  .eml Upload / .mbox Upload / Raw Text / Sample ID
                          │
                          ▼
         app/ingestion_api.py (Flask Blueprints)
          ├── /api/ingestion/{eml,mbox,raw}
          └── /api/samples{,/<id>,/<id>/ingest}
                          │
                          ▼
         app/ingestion/service.py (IngestionService)
          ├── validators.py     (size, ext, traversal, symlink)
          ├── eml_reader.py     (raw byte validation)
          ├── mbox_reader.py    (mailbox.mbox + 0600 temp cleanup)
          └── sample_library.py (allowlisted manifest.json)
                          │
          ┌───────────────┴───────────────┐
          ▼                               ▼
   Module 02 EmailParser        Module 03 CaseRepository
   (no duplicate parser!)       (isolated tx per message)
```

**Speaker Notes:**
Emphasize reuse: zero duplicate RFC 5322 parsing and zero duplicate SQLite logic. Every valid message uses Module 02 and persists through Module 03.

---

## Slide 5: Thunderbird-Compatible MBOX Batch Processing

- Uses Python stdlib **`mailbox.mbox`** (not naive `split("\nFrom ")`).
- Handles **envelope `From ` lines**, **`>From ` unescaping**, and **LF / CRLF** endings.
- **Memory-bounded streaming:**
  - Uploads written in **64 KB chunks** to a `0600` temp file (`tempfile.mkstemp`).
  - `_toc` byte offsets checked **before** reading a message into RAM (oversized items skipped).
  - Enforces `max_mbox_messages` (`100` default) and sets `truncated: true`.
- **Guaranteed cleanup:** Handle close + `os.unlink()` inside `finally` on success, parser error, or DB error.

**Speaker Notes:**
Clarify the important distinction between staging a temporary `.mbox` file for offset seeking versus extracting attachments (which we **never** do).

---

## Slide 6: Duplicate Handling & Partial Failure Resilience

- Exact **SHA-256** fingerprint computed per message from original bytes.
- Checks both:
  - **Within the same batch** (`in_batch: true`).
  - **Against SQLite** (`CaseRepository.find_case_references_by_sha256()`).
- **Default (`skip_duplicates=false`):** Warns and flags duplicate, but still saves so separate investigations are preserved.
- **Retry-safe (`skip_duplicates=true`):** Skips duplicates cleanly (`skipped_count`).
- **Isolated transactions:** A malformed or failing email in a mailbox does **not** roll back valid sibling emails.

**Speaker Notes:**
Explain why distinguishing `parsed_count` from `persisted_count` matters for forensic integrity—never report a case as saved if its DB transaction failed.

---

## Slide 7: Synthetic Sample Library (21 Fixtures, 6 Categories)

- **`benign/` (3):** Plain business, multipart update, calendar notification.
- **`phishing/` (4):** Account verify, RFC 2047 display-name spoofing, Reply-To mismatch, misleading anchor.
- **`bec/` (3):** Urgent payment, executive impersonation, invoice change.
- **`attachments/` (4):** Inert `.txt`, minimal PDF, `.pdf.exe` double extension, `image/png` vs `.pdf` mismatch.
- **`malformed/` (4):** Missing headers, broken MIME boundary, bad encoded header, empty body.
- **`mailboxes/` (3):** Mixed triage (`>From ` escaping), mailbox with empty entry, mailbox with duplicates.

All use fictional identities, `.example`/`.invalid` domains, and RFC 5737 documentation IPs.

**Speaker Notes:**
Highlight that every sample is governed by `samples/manifest.json` (`synthetic: true`) and referenced strictly by allowlisted ID—never by client filesystem path.

---

## Slide 8: REST API Endpoints (6 New Routes)

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `POST` | `/api/ingestion/eml` | Validate, parse, optionally save single `.eml` |
| `POST` | `/api/ingestion/mbox` | Bounded batch import of `.mbox` / `.mbx` |
| `POST` | `/api/ingestion/raw` | Ingest raw RFC 5322 text |
| `GET` | `/api/samples` | List allowlisted samples (`?category=`) |
| `GET` | `/api/samples/<sample_id>` | Retrieve sample metadata |
| `POST` | `/api/samples/<sample_id>/ingest` | Import synthetic sample (`save_as_case` optional) |

Status codes: **`200`**, **`400`** (validation/malformed), **`404`** (missing sample), **`413`** (oversized), **`415`** (unsupported/archive), **`500`** (sanitized).

**Speaker Notes:**
Note that existing `GET /health`, `POST /parse`, and `/api/cases/*` routes remain 100% backward-compatible.

---

## Slide 9: Frontend Integration (`/workbench`)

- Matches existing dark slate/sky-blue theme and vanilla JS architecture.
- Added:
  - **MBOX Batch Import** panel (file picker, `max_messages`, priority, analyst label, save/skip toggles).
  - **Synthetic Sample Library** panel (category filter, sample selector, description, expected-observation badges, Import button).
  - **Batch Results Summary** (batch ID, duration, truncation badge, 7 counters, warnings, per-message table with clickable Case Ref links opening Case Detail).
- **XSS-safe rendering:** `createElement`, `textContent`, `replaceChildren()` only.

**Speaker Notes:**
Show how analysts can click any generated Case Ref right inside the batch results table to jump straight to that case's notes, status, findings, and audit trail.

---

## Slide 10: Security Controls & Real Catch

- **Path Traversal Defense:** Raw, URL-decoded, and double-decoded checks for `..`, `/`, `\`, drive letters, and null bytes.
- **Real Catch During Testing:** Werkzeug silently stripped `../` from `FileStorage.filename`. We added `_get_uploaded_filename()` to inspect the raw **`Content-Disposition`** header so traversal attempts explicitly return HTTP **`400`**.
- **Sample Isolation:** Symlink check on every path component at both manifest load and read time.
- **Limits Cannot Be Bypassed:** Client `max_messages` is clamped to server `PHISHTRIAGE_MAX_MBOX_MESSAGES`.
- **Offline & Inert:** Zero outbound network calls (verified with mocked `socket.create_connection`), zero attachment disk writes/execution, archive rejection (`415`).

**Speaker Notes:**
Mentioning the Werkzeug `filename` catch is a strong engineering highlight showing real security testing catching subtle framework behavior.

---

## Slide 11: Testing, Coverage & Runtime Validation

- **Automated Tests (`pytest`):**
  - Baseline (Modules 01–03): **42 passed** (`1.06s`)
  - Final (Modules 01–04): **83 passed** (`1.65s`) — 0 regressions
- **Coverage (stdlib `trace` + `ast`):**
  - `app/ingestion/*.py`: **89.4%** (`480 / 537`)
  - Combined with `app/ingestion_api.py`: **87.1%** (`605 / 695`)
- **JS Syntax:** `node --check app/static/js/app.js` → exit `0`
- **Live Server Validation (`run.py`, port `5064`):** All **18** checklist items executed and **PASSED** (except manual visual browser QA).

**Speaker Notes:**
Point out that every claim is backed by executed test runs and live HTTP checks against `run.py`.

---

## Slide 12: Demo Flow & Module 05 Readiness

- **Live Demo (2 minutes):**
  1. Open `/workbench` → select category **mailboxes** → **Mixed Triage Mailbox**.
  2. Check **Save imported sample as case(s)** → click **Import Sample**.
  3. Show Batch Results: `3` discovered, `3` parsed, `3` persisted, Case Ref links.
  4. Re-import the same sample → show **DUP** badges & existing case reference warnings.
  5. Click a Case Ref → inspect Module 02 findings, escaped `>From ` body line, and Module 03 Activity History.
- **Module 05 Ready:** `IngestionService` outputs typed `IngestionBatchResult` / `IngestedMessageResult` objects ready for **Email Authentication (SPF/DKIM/DMARC)** and the future **Module 14 `TriagePipeline`**.

**Speaker Notes:**
Wrap up with a concise summary: Module 04 delivers secure, bounded, offline ingestion and safe sample fixtures without duplicating prior modules or introducing unnecessary dependencies.
