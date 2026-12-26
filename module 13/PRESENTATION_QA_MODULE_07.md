# College Presentation & Viva Q&A — PhishTriage (Module 07)

Likely faculty, evaluator, and viva questions for **Module 07 — Static In-Memory Attachment Inspection**, with concise answers grounded in the codebase.

---

## 1. Safety & Containment Guarantees

**Q1. How do you guarantee Module 07 never executes attachments or writes them to disk?**
> All inspection happens on `bytes` and `io.BytesIO` buffers in `app/attachments/`. We never invoke `subprocess`, shell binaries, or temp-file APIs. `test_never_executes_or_writes_temp_files` proves this by monkeypatching `subprocess.Popen`, `subprocess.run`, `tempfile.mkstemp`, `tempfile.NamedTemporaryFile`, and `builtins.open` (for any write mode `'w'`, `'a'`, `'x'`, `'+'`) to raise `AssertionError` while inspecting a `.docm` macro archive.

**Q2. Does SQLite store raw malicious attachment binaries when saving a case?**
> No, by design (established in Module 03). `cases.parsed_email_json` stores only metadata (`filename`, `content_type`, `size`, `sha256`, `md5`). During `CaseRepository.create_case(..., raw_email=...)` and `IngestionService`, Module 07 inspects the raw attachment bytes in memory and stores only the structured `attachment_inspector` findings in SQLite.

---

## 2. Magic Bytes & Extension Spoofing

**Q3. How do you detect a disguised executable like `invoice.pdf` that is actually an `.exe`?**
> `detect_magic_type()` checks leading file signatures (`MZ` → `pe_executable`, `\x7fELF` → `elf_executable`, `%PDF-` → `pdf`, `PK\x03\x04` → ZIP/OOXML, `D0 CF 11 E0` → `ole2_compound`, etc.). `is_magic_mismatch()` compares `detected_magic` against `MAGIC_EXPECTED_EXTENSIONS`—so an `MZ` header with `.pdf` immediately triggers `attachment_type_spoofing` (`HIGH`).

**Q4. Why doesn't a `.docx` or `.xlsx` file trigger a false positive as a `.zip` mismatch?**
> OOXML Office documents use the `PK\x03\x04` ZIP container format. `_disambiguate_zip_magic()` checks the archive's entry prefixes in memory (`word/` → `ooxml_docx`, `xl/` → `ooxml_xlsx`, `ppt/` → `ooxml_pptx`), matching them accurately against `.docx`/`.docm`, `.xlsx`/`.xlsm`, and `.pptx`/`.pptm`.

**Q5. How do you catch `delivery_label.pdf.exe` and Unicode RTLO tricks?**
> `extract_extension_info()` parses the filename extension chain (`['.pdf', '.exe']`) and flags `has_double_extension=True` whenever a benign decoy or archive extension precedes a risky extension. It also scans for Unicode bidirectional override characters (`\u202e`, `\u202d`, `\u202a`, `\u202b`, `\u202c`) used in Right-to-Left Override spoofing.

---

## 3. ZIP Bomb Guard

**Q6. How does the in-memory ZIP bomb guard stop decompression bombs before running out of RAM?**
> `inspect_zip_in_memory()` inspects the ZIP central directory (`zf.infolist()`) **before** calling `zf.open()`. It enforces `max_entries=100`, `max_uncompressed_bytes=20 MB`, `max_ratio=100.0`, and `max_depth=2`. If any threshold is exceeded, `bomb_detected=True` is set immediately and decompression is skipped.

**Q7. What else does the ZIP inspector check inside valid archives?**
> It flags password-protected/encrypted entries (`flag_bits & 0x1`), inspects inner filenames for double extensions and risky extensions (like `.pdf.js` or `.bat`), checks inner file magic bytes for hidden executables, and recursively inspects nested ZIPs up to `max_depth`.

---

## 4. Macros (`oletools`), PDF & HTML/SVG Checks

**Q8. How does `oletools` integration work offline and without writing temp files?**
> `deep_inspect.py` attempts `from oletools.olevba import VBA_Parser` and passes `VBA_Parser(filename=..., data=payload)` directly on in-memory bytes (`data=payload`, zero disk writes). If `oletools` is not installed in the environment, `inspect_macros_in_memory()` seamlessly falls back to pure-Python static scanning of OOXML (`word/vbaProject.bin`, `xl/macrosheets/`, `DDEAUTO`) and OLE2 (`_VBA_PROJECT_CUR`, `AutoOpen`, `Workbook_Open`, `WScript.Shell`, `CreateObject`, `PowerShell`) markers.

**Q9. What active-content indicators do you flag in PDF and HTML/SVG attachments?**
> For PDFs (`%PDF-`), `inspect_pdf_in_memory()` flags `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/AcroForm`, `/XFA`, `/URI`, and `/RichMedia`. For HTML/SVG attachments, `inspect_html_attachment_in_memory()` flags `<script>`, inline event handlers (`onload=`, `onerror=`), `<iframe>`, `<form>`, `<meta http-equiv="refresh">`, and `eval()`/`atob()`/`ActiveXObject`, while defanging all extracted URLs with Module 06's `defang_url()`.

---

## 5. API, UI & Testing

**Q10. How do users access Module 07 in the web interface and API?**
> Users open `Menu +` → **Attachment Inspection** (`/attachments`)—or click **Open in Attachments** inside a case on `/cases`. The frontend calls `POST /api/attachments/inspect`, `POST /api/attachments/magic-check`, and `GET /api/cases/<id>/attachments`.

**Q11. What happens when `GET /api/cases/<id>/attachments` is called for a stored case?**
> Because raw attachment bytes are not stored in SQLite, `get_case_attachments` returns metadata-level checks (`inspected_from_bytes: false`) from `parsed_email` **alongside** the deep byte-level `persisted_findings` (`source_module="attachment_inspector"`) that were recorded in SQLite when the case was created or ingested.

**Q12. How many tests and synthetic samples were added for Module 07?**
> **13 automated tests** across `tests/test_attachment_magic.py` (4), `tests/test_attachment_deep.py` (5), and `tests/test_attachment_api.py` (4), plus 4 inert synthetic fixtures (`att-zip-with-risky-script`, `att-macro-docm-lure`, `att-pdf-javascript-lure`, `att-html-phish-form`).
