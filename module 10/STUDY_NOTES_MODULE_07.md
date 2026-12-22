# PhishTriage Study Notes — Module 07 (Attachment Inspection)

These notes explain the static in-memory inspection pipeline, magic-byte disambiguation, ZIP-bomb guards, macro/PDF/HTML checks, and integration details behind **Module 07 — Attachment Inspection** in PhishTriage.

---

## 1. Big Picture: Zero-Execution In-Memory Inspection

PhishTriage **never executes attachments** and **never extracts them to disk**. Every check in `app/attachments/` operates strictly on `bytes` and `io.BytesIO`:

```text
Raw Email (.eml / MBOX) or Direct Attachment Upload / Base64
                          │
                          ▼
app/attachments/inspector.py (extract_raw_attachments_from_email / inspect_bytes)
                          │
        ┌─────────────────┼─────────────────┐
        ▼                 ▼                 ▼
   magic.py          deep_inspect.py     findings
   - Magic bytes     - ZIP bomb guard    - attachment_double_extension
   - OOXML check     - oletools/OLE2     - attachment_type_spoofing
   - Double/RTL ext  - PDF active tokens - risky_executable_attachment
   - MIME mismatch   - HTML/SVG scripts  - zip_archive_risk
   - Entropy           & defanged URLs   - office_macro_detected
                                         - pdf_active_content
                                         - html_attachment_active_content
```

---

## 2. Magic Bytes, Extensions & Spoofing (`app/attachments/magic.py`)

### Why Magic Bytes Beat File Extensions
An attacker can rename an executable (`MZ...`) to `invoice.pdf` or send `image/png` as the MIME `Content-Type` for `statement.pdf`.

- **Magic Signatures Checked:**
  - Executables: `MZ` (`pe_executable`), `\x7fELF` (`elf_executable`), Mach-O (`macho_executable`), Windows `.lnk` (`L\x00\x00\x00\x01\x14\x02\x00`)
  - Documents: `%PDF-` (`pdf`), `{\rtf` (`rtf_document`), `D0 CF 11 E0 A1 B1 1A E1` (`ole2_compound`), `PK\x03\x04` (disambiguated in memory via `word/` → `ooxml_docx`, `xl/` → `ooxml_xlsx`, `ppt/` → `ooxml_pptx`, else `zip_archive`)
  - Archives & Images: `Rar!`, `7z\xbc\xaf\x27\x1c`, `\x1f\x8b\x08`, `MSCF`, PNG, JPEG, GIF, BMP, RIFF/WEBP, SVG, HTML, XML, `#!` script shebang, plain text.
- **Double & RTL Extensions (`extract_extension_info`):**
  - Splits extension chain (e.g. `delivery_label.pdf.exe` → `[".pdf", ".exe"]`, `has_double_extension=True`).
  - Checks for Unicode bidirectional override characters (`\u202e` RTLO) used to visually flip `exe` into `pdf`.
- **Shannon Entropy (`calculate_shannon_entropy`):**
  - Measures randomness (`0.0` uniform to `8.0` random/encrypted/packed); flags `>= 7.5` on non-compressed binary blobs.

---

## 3. In-Memory ZIP Bomb Guard (`app/attachments/deep_inspect.py`)

Opening an untrusted ZIP carelessly can crash a server via a **ZIP bomb** (e.g., `42.zip` expanding from kilobytes to gigabytes).

### Guard Thresholds Checked *Before* Reading Entry Bytes:
1. **`max_entries = 100`** (`len(zf.infolist()) > 100` → `entry_count_exceeded`)
2. **`max_uncompressed_bytes = 20 MB`** (`sum(info.file_size)` → `uncompressed_size_exceeded`)
3. **`max_ratio = 100.0`** (`declared_uncompressed / compressed_bytes` → `compression_ratio_exceeded`)
4. **`max_depth = 2`** (nested ZIP recursion capped at 2 levels → `max_nesting_depth_exceeded`)

When safe, the inspector also flags:
- Encrypted entries (`info.flag_bits & 0x1`)
- Risky inner filenames (`invoice_viewer.pdf.js`, `.bat`, `.exe`, `.ps1`)
- Inner executable magic bytes (`MZ`, `ELF`, `LNK`).

---

## 4. Macro (`oletools`), PDF & HTML/SVG Inspection

### Office Macros & DDE (`inspect_macros_in_memory`)
- **Dual-layer design:**
  1. If `oletools` (`oletools.olevba.VBA_Parser`) is installed, passes `data=payload` directly in memory (never writes a temp file) to extract VBA streams and `AutoExec`/`Suspicious` keywords.
  2. Always runs built-in pure-Python static scans on OOXML (`word/vbaProject.bin`, `xl/macrosheets/`, `DDEAUTO` in XML) and OLE2 (`_VBA_PROJECT_CUR`, `AutoOpen`, `Workbook_Open`, `WScript.Shell`, `CreateObject`, `PowerShell`).

### PDF Active Content (`inspect_pdf_in_memory`)
Scans `%PDF-` bytes for high-risk PDF action/script tokens:
- `HIGH`: `/JavaScript`, `/JS`, `/Launch`
- `MEDIUM`/`INFO`: `/OpenAction`, `/AA`, `/EmbeddedFile`, `/AcroForm`, `/XFA`, `/URI`, `/RichMedia`.

### HTML & SVG Attachments (`inspect_html_attachment_in_memory`)
Scans HTML/SVG attachments for:
- `<script>` / inline event handlers (`onload=`, `onerror=`)
- `<iframe>`, `<form>`, `<meta http-equiv="refresh">`
- JS obfuscation APIs (`eval(`, `atob(`, `fromCharCode(`, `ActiveXObject(`, `document.write(`)
- Extracts embedded URLs and **defangs** every one of them via Module 06 `defang_url()`.

---

## 5. Persistence Without Storing Malware in SQLite

- SQLite `cases.parsed_email_json` stores **metadata only** (no attachment binaries).
- Therefore, deep byte-level findings are generated at **case creation** (`POST /api/cases`) and **ingestion** (`IngestionService` passing `raw_email=raw_bytes` to `CaseRepository.create_case()`), and stored in the `findings` table under `source_module="attachment_inspector"`.
- Later, `GET /api/cases/<id>/attachments` returns both metadata-level checks (`inspected_from_bytes: false`) and the persisted `attachment_inspector` findings.

---

## 6. Key Facts & Numbers

- **New package:** `app/attachments/` (5 files) + `app/attachments_api.py`
- **Endpoints & UI:** `POST /api/attachments/inspect`, `POST /api/attachments/magic-check`, `GET /api/cases/<id>/attachments`, dedicated page `GET /attachments` (`Menu +` → `Attachment Inspection`)
- **Synthetic fixtures (+4):** `att-zip-with-risky-script`, `att-macro-docm-lure`, `att-pdf-javascript-lure`, `att-html-phish-form`
- **Tests:** `+13` tests (`test_attachment_magic.py`, `test_attachment_deep.py`, `test_attachment_api.py`), total `123` (`120` passing on Windows due to 3 pre-existing Windows path/symlink baseline tests).
