# College Presentation & Viva Q&A — PhishTriage (Module 04)

Likely faculty, evaluator, and viva questions for **Module 04 — Ingestion and Samples**, with concise answers grounded in the actual implementation.

---

## 1. Architecture & Reuse

**Q1. What does Module 04 add to PhishTriage?**
> Module 04 adds a unified, offline email ingestion subsystem (`app/ingestion/`), 6 REST endpoints (`app/ingestion_api.py`), a 21-fixture synthetic sample library (`samples/`), and MBOX/sample controls inside `/workbench`. It supports `.eml` files, Thunderbird-compatible `.mbox`/`.mbx` batches, raw RFC 5322 text, and allowlisted synthetic samples.

**Q2. Did you write a second email parser for MBOX or EML ingestion?**
> No. Every single message extracted by `eml_reader.py`, `mbox_reader.py`, `sample_library.py`, or raw ingestion is passed directly to Module 02's `app.parser.parse_email()`. Persistence goes through Module 03's `CaseRepository.create_case()`.

**Q3. How is `POST /parse` affected by Module 04?**
> It is completely backward-compatible—existing `/health`, `/parse`, and `/api/cases/*` routes keep their exact contracts and continue passing all 42 baseline tests.

**Q4. Why didn't you add a background worker/queue (like Celery/Redis) for MBOX imports?**
> PhishTriage is a local-first workbench with bounded synchronous limits (`16 MB` max upload, `100` max messages, `5 MB` max message). Adding external brokers would break zero-infrastructure portability and add unnecessary attack surface.

---

## 2. EML & MBOX Mechanics

**Q5. Why do you ignore the browser-reported `Content-Type` header for `.eml` uploads?**
> Browser-provided MIME types are untrusted metadata—legitimate `.eml` files are often sent as `application/octet-stream` or empty types, and attackers can spoof them. We validate the extension case-insensitively, check size limits, and delegate parsing to Module 02.

**Q6. What is an MBOX file, and how does Thunderbird format message boundaries?**
> An MBOX file concatenates multiple emails in one file. Each message begins with an envelope `From ` separator line (e.g., `From sender@example.com Tue Jan 15 10:00:00 2024`). Lines inside a body beginning with `From ` are escaped as `>From `.

**Q7. Why not just do `raw_bytes.split(b"\nFrom ")`?**
> Naive splitting breaks on escaped `>From ` lines inside message bodies, mixed LF/CRLF endings, and huge mailboxes (it would load everything into RAM). Using Python's stdlib `mailbox.mbox` handles envelope boundaries, `>From ` unescaping, and offset-based incremental reading.

**Q8. How do you avoid loading a massive single message inside an MBOX into memory?**
> `mailbox.mbox` builds an offset table (`_toc`) mapping each message key to `(start, stop)` byte positions. Before calling `mbox.get_bytes(key)`, `open_mbox_entries()` checks `stop - start > limits.max_message_bytes` and skips oversized entries safely.

**Q9. What happens if an MBOX contains random text (not a mailbox) or exceeds `max_mbox_messages`?**
> `_has_envelope_from_line()` checks for an envelope `From ` header and raises `MailboxReadError` (HTTP `400`) on non-mailbox files. If a valid mailbox has more messages than `effective_limit = min(requested, server_limit)`, iteration stops cleanly with `truncated = True` and a warning showing `total_discovered`.

**Q10. If message #2 in an MBOX is malformed or empty, do messages #1 and #3 fail?**
> No. Each message is parsed and persisted independently in its own Module 03 transaction. Message #2 is marked `SKIPPED` (or `FAILED`) while valid messages still parse and commit. `parsed_count` and `persisted_count` are reported separately so a failed DB commit is never reported as saved.

---

## 3. Temporary Files & Offline Safety

**Q11. Why do you create a temporary file for MBOX uploads if you never write attachments to disk?**
> Python's `mailbox.mbox` requires a seekable file path to index message offsets without buffering an entire mailbox in RAM. We stage only the raw mailbox file via `tempfile.mkstemp()` (POSIX mode `0600`, unpredictable name), close `mbox`, and call `os.unlink()` inside a `finally` block on success, validation error, parser error, or DB error. Attachments are **never** extracted to disk or executed.

**Q12. How did you verify temp files are actually cleaned up?**
> Both `test_mbox_empty_malformed_and_temp_cleanup` and `test_temp_files_cleaned_up_on_success_and_error` (plus live validation) snapshot `phishtriage_*` files in `tempfile.gettempdir()` before and after valid and failing uploads and assert they match identically.

**Q13. How did you verify no outbound URLs are fetched during ingestion?**
> PhishTriage imports no HTTP client library in backend code, and `test_no_outbound_network_calls_during_ingestion` monkeypatches `socket.create_connection` to raise `AssertionError` while ingesting `phish-account-verify` (which contains a `.invalid` URL).

---

## 4. Duplicate Handling

**Q14. How are duplicate messages detected and handled?**
> Every message's exact SHA-256 fingerprint is computed from original bytes. `IngestionService` tracks `seen_in_batch` (`in_batch`) and queries Module 03 via `CaseRepository.find_case_references_by_sha256()`. By default (`skip_duplicates=false`), duplicates are warned and flagged while still preserving separate investigations; setting `skip_duplicates=true` skips duplicate creation on retries.

**Q15. Did you add a `UNIQUE` constraint on `raw_sha256` to stop duplicates?**
> No. That would conflict with Module 03's design—identical phishing emails targeted at different victims may need separate investigation cases without silently discarding evidence.

---

## 5. Synthetic Sample Library

**Q16. Why build a manifest-driven sample library instead of passing a filename from the browser?**
> Accepting arbitrary filesystem paths from clients introduces directory-traversal / arbitrary file-read vulnerabilities. Clients can pass only a strict allowlisted `sample_id` slug (`^[a-z0-9][a-z0-9_-]{1,63}$`). `SampleLibrary` resolves paths only from `samples/manifest.json` and verifies `synthetic: true` and directory containment.

**Q17. How do you defend against symlink escapes inside `samples/`?**
> `resolve_safe_child_path()` walks every path component checking `current.is_symlink()` and verifies `resolved.relative_to(base_resolved)`. It runs both during `manifest.json` loading **and** again right before reading bytes in `load_sample_bytes()` (mitigating post-load symlink swaps).

**Q18. Are any real phishing emails, malware, or live links in `samples/`?**
> No. All 21 fixtures use fictional identities, reserved RFC 2606 domains (`.example`, `.invalid`), RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), and inert ASCII bytes (even `delivery_label.pdf.exe` is just plain ASCII text).

---

## 6. Security & Bug-Discovery Highlights

**Q19. What subtle framework security issue did your tests catch during Module 04?**
> In `test_path_traversal_and_unsafe_uploads_blocked`, sending `filename="../evil.eml"` still returned `200` at first because Werkzeug's multipart parser silently stripped `../` from `FileStorage.filename`. We added `_get_uploaded_filename()` in `app/ingestion_api.py` to inspect the raw `Content-Disposition` header so traversal attempts are explicitly rejected with HTTP `400`.

**Q20. How are archive uploads like `.zip` or `.tar.gz` handled?**
> `validate_upload_filename()` checks against `ARCHIVE_EXTENSIONS` and immediately rejects them with HTTP **`415 Unsupported Media Type`**. No archives are ever opened or extracted (eliminating zip-bomb and zip-slip risks).

**Q21. Can a client bypass `PHISHTRIAGE_MAX_MBOX_MESSAGES` by sending `?max_messages=99999`?**
> No. `open_mbox_entries()` clamps the effective limit with `min(max_messages, limits.max_mbox_messages)`, and live validation verified requesting `99` against a server limit of `2` processed exactly `2` messages and returned `truncated: true`.

**Q22. How are invalid config values handled at startup?**
> `create_app()` strictly validates `PHISHTRIAGE_MAX_UPLOAD_MB`, `PHISHTRIAGE_MAX_MBOX_MESSAGES`, `PHISHTRIAGE_MAX_MESSAGE_MB`, and `PHISHTRIAGE_MAX_FILENAME_LENGTH` via `_parse_positive_int_setting()`, raising `ValueError` for zero, negative, boolean, or non-integer overrides.

**Q23. How do you prevent XSS and SQLi when importing untrusted email batches?**
> SQLite queries remain 100% parameterized through Module 03. On `/workbench`, batch tables, warnings, sample descriptions, and Case Ref buttons are rendered strictly with `createElement()`, `textContent`, and `replaceChildren()`—never `innerHTML`.

---

## 7. Testing, Coverage & Future Modules

**Q24. What were your test results and coverage for Module 04?**
> Baseline was **42 passed** (`1.06s`); final suite is **83 passed** (`1.65s`, +41 new tests, zero regressions). Coverage measured via stdlib `trace` + `ast` is **`89.4%`** across `app/ingestion/*.py` (`480/537`) and **`87.1%`** combined with `app/ingestion_api.py` (`605/695`).

**Q25. How did you validate Module 04 end-to-end against the real server?**
> We started `run.py` on port `5064` with a fresh temporary SQLite DB, `MAX_MBOX_MESSAGES=2`, and `MAX_UPLOAD_MB=1`, then tested EML upload, raw `/parse` + `/api/ingestion/raw` duplicate detection, MBOX split + truncation, case history (`total=4`), all 21 samples + inert double-extension ingest, malformed MBOX (`400`), oversized upload (`413`), path traversal (`400`), temp file cleanup, and zero attachment writes.

**Q26. How does Module 04 prepare for Module 05 and Module 14?**
> `IngestionService` produces typed `IngestionBatchResult` / `IngestedMessageResult` models decoupled from HTTP routes. Module 05 (Email Authentication) and future modules (URL, Attachment, YARA, Rules, Scoring) can plug directly into this ingestion output, culminating in Module 14's `TriagePipeline`.
