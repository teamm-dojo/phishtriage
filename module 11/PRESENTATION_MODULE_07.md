# PhishTriage — College Presentation Deck
### Module 07: Static In-Memory Attachment Inspection

---

## Slide 1: Title Slide

- **Project:** **PhishTriage** — Phishing Email Header & Attachment Triage Workbench
- **Stage:** **Module 07 — Attachment Inspection**
- **Tech Stack:** Python `3.11`, Flask `3.0.2`, SQLite, Python stdlib (`io`, `zipfile`, `hashlib`, `math`, `re`), optional `oletools` (`olevba` in memory), Vanilla JS, Pytest
- **Core Rule:** **Inspect statically in memory — NEVER execute or write attachments to disk**

**Speaker Notes:**
Introduce Module 07 as the third core static analyzer in PhishTriage (following Auth in M05 and URLs in M06). Emphasize the strict containment rule: every byte is analyzed inside `io.BytesIO` buffers with `executed=False` and `written_to_disk=False`.

---

## Slide 2: Why Module 07 Was Needed

- Attackers routinely disguise malicious payloads as harmless documents:
  - **Double & RTL extensions:** `delivery_label.pdf.exe` or Unicode RTLO (`\u202e`).
  - **Magic-byte & MIME spoofing:** An `MZ` Windows executable or `image/png` MIME header claiming to be `statement.pdf`.
  - **ZIP bombs & nested archives:** Tiny compressed `.zip` files expanding to gigabytes or hiding `.js`/`.bat`/`.exe` payloads.
  - **Weaponized Office, PDF & HTML files:** VBA/XLM macros (`AutoOpen`, `WScript.Shell`, `DDEAUTO`), PDF `/JavaScript` + `/OpenAction`, and HTML credential `<form>` / `atob()` lures.
- **Goal:** Perform deep static triage purely in memory and feed findings directly into Module 03 & Module 04.

**Speaker Notes:**
Explain why filename checks alone fail—magic bytes (`%PDF-`, `MZ`, `PK\x03\x04`, `D0 CF 11 E0`) reveal what a file actually is regardless of its extension.

---

## Slide 3: Progression (Module 06 → Module 07)

| Aspect | After Module 06 | After Module 07 |
| --- | --- | --- |
| Attachment Analysis | Name, size, SHA-256, MD5 only | Full in-memory magic, entropy, ZIP guard, macro/DDE, PDF & HTML/SVG checks |
| Archive Handling | Uploaded `.zip` rejected at ingestion | Email `.zip`/`.docm`/`.xlsx` attachments inspected safely in `io.BytesIO` |
| Persistence | Parser, Auth & URL findings | + `source_module="attachment_inspector"` findings saved from raw bytes |
| REST API & UI | `/workbench`, `/ingestion`, `/auth`, `/urls`, `/cases` | + `/api/attachments/inspect`, `/api/attachments/magic-check`, `/api/cases/<id>/attachments`, `/attachments` page |
| Synthetic Corpus | 26 samples | **30 samples** (+4 inert ZIP/DOCM/PDF/HTML fixtures) |
| Automated Tests | 110 passed | **123 passed** (+13 new) |

**Speaker Notes:**
Show how Module 07 completes Phase C ("Core static analyzers: M05–M07") of the PhishTriage roadmap.

---

## Slide 4: Architecture Overview

```text
  Raw Email (.eml / MBOX / Case POST)  OR  Standalone File / Base64
                          │
                          ▼
         app/attachments/ (Strictly In-Memory)
          ├── magic.py        (Magic bytes, OOXML disambiguation, double/RTL ext, MIME, entropy)
          ├── deep_inspect.py (ZIP bomb guard, oletools + static OLE2/OOXML, PDF, HTML/SVG)
          └── inspector.py    (AttachmentInspector -> InspectedAttachment & Findings)
                          │
           ┌──────────────┴──────────────┐
           ▼                             ▼
  /api/attachments/* & /attachments   Module 03 SQLite findings
  (inspect, magic-check)              (source_module="attachment_inspector")
```

**Speaker Notes:**
Explain a key architectural choice: Module 03 does not store raw attachment binaries in SQLite, so `CaseRepository.create_case(..., raw_email=...)` and `IngestionService` run deep byte inspection at ingest/creation time and store only the structured findings.

---

## Slide 5: Magic Bytes, Spoofing & Entropy (`magic.py`)

- **Magic-Byte Identification:**
  - `MZ` (`pe_executable`), `\x7fELF` (`elf_executable`), Mach-O, `%PDF-` (`pdf`), `D0 CF 11 E0` (`ole2_compound`), `PK\x03\x04` (disambiguated in memory via `word/`, `xl/`, `ppt/` into `ooxml_docx`, `ooxml_xlsx`, `ooxml_pptx`, or `zip_archive`), images, RTF, LNK, HTML, SVG, plain text.
- **Extension & Filename Deception:**
  - `extract_extension_info()` flags double extensions (`delivery_label.pdf.exe`) and Unicode RTLO overrides (`\u202e`).
- **Mismatch Checks:**
  - `is_magic_mismatch()` catches an `MZ` binary claiming `.pdf`.
  - `is_declared_mime_mismatch()` catches `image/png` claiming `statement.pdf`.
- **Shannon Entropy (`0.0–8.0`):** Flags high-entropy (`>= 7.5`) obfuscated/packed non-compressed payloads.

**Speaker Notes:**
Point out how OOXML files (`.docx`, `.xlsx`, `.pptx`) all share the `PK\x03\x04` ZIP header—reading internal paths in memory prevents false positives on legitimate Office files.

---

## Slide 6: In-Memory ZIP Bomb Guard (`deep_inspect.py`)

- Opens ZIP bytes strictly via `zipfile.ZipFile(io.BytesIO(payload))`.
- **Checks `ZipInfo` metadata BEFORE decompressing:**
  - Max entries: **`100`** (`entry_count_exceeded`)
  - Max total uncompressed size: **`20 MB`** (`uncompressed_size_exceeded`)
  - Max compression ratio: **`100x`** (`compression_ratio_exceeded`)
  - Max archive nesting depth: **`2`** (`max_nesting_depth_exceeded`)
- Also flags **encrypted ZIP entries**, **double/risky inner filenames** (e.g., `invoice_viewer.pdf.js`), and **inner executable magic bytes**.

**Speaker Notes:**
Walk through why checking `info.file_size` and ratio before calling `zf.open()` stops a classic ZIP bomb (e.g., 2 MB of zeroes compressed to a few KB) without exhausting RAM.

---

## Slide 7: Macros (`oletools` + Static Fallback), PDF & HTML/SVG

- **Office Macros & DDE (`inspect_macros_in_memory`):**
  - When `oletools.olevba.VBA_Parser` is installed, passes `data=payload` purely in memory (`zero temp files`).
  - Always supplements with pure-Python static checks for OOXML (`word/vbaProject.bin`, `xl/macrosheets/`, `DDEAUTO`) and OLE2 (`_VBA_PROJECT_CUR`, `AutoOpen`, `Workbook_Open`, `WScript.Shell`, `CreateObject`, `PowerShell`).
- **PDF Active Content (`inspect_pdf_in_memory`):**
  - Flags `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/AcroForm`, `/XFA`, `/URI`, `/RichMedia`.
- **HTML / SVG Attachments (`inspect_html_attachment_in_memory`):**
  - Flags `<script>`, event handlers, `<iframe>`, `<form>`, `<meta refresh>`, `eval()`, `atob()`, and defangs all extracted URLs via Module 06.

**Speaker Notes:**
Highlight how combining optional `oletools` with a pure-Python fallback gives us both deep VBA extraction when `oletools` is present and 100% zero-dependency offline reliability.

---

## Slide 8: Dedicated `/attachments` UI, APIs & Verification

- **REST Endpoints (`app/attachments_api.py`):**
  - `POST /api/attachments/inspect` (`.eml`, standalone attachment upload, JSON `raw_email`/`content_base64`/`parsed_email`)
  - `POST /api/attachments/magic-check` (fast magic/extension/MIME/entropy check)
  - `GET /api/cases/<id>/attachments` (case attachment metadata + persisted findings)
- **Dedicated Page (`/attachments` via `Menu +`):**
  - Displays `Executed: False · Written to Disk: False`, 6 summary cards, findings badges, deep-inspection table, and Magic Check utility.
- **Verification:**
  - **13 Module 07 tests passing** (`test_attachment_magic.py`, `test_attachment_deep.py`, `test_attachment_api.py`).
  - `test_never_executes_or_writes_temp_files` monkeypatches `subprocess.Popen`, `subprocess.run`, `tempfile.mkstemp`, `NamedTemporaryFile`, and `builtins.open` write modes!
