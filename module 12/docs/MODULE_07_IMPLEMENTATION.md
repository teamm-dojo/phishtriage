# PhishTriage — Module 07 Implementation Guide: Attachment Inspection

## Overview

Module 07 inspects email attachments and standalone uploaded files **statically in memory**, flagging spoofed file types, double/risky extensions, ZIP bombs, Office macros/DDE, PDF active-content tokens, and malicious HTML/SVG attachments without ever executing payloads or writing attachments to disk.

---

## Safety Guarantees

1. **Zero Execution:** Never invokes `subprocess`, shell commands, Office applications, PDF viewers, or browser runtimes (`executed: false`).
2. **Zero Disk Writes:** All MIME payload decoding, ZIP decompression (`io.BytesIO`), magic-byte sniffing, and `oletools` (`VBA_Parser(..., data=payload)`) operate strictly in memory (`written_to_disk: false`).
3. **ZIP Bomb Guard:** Evaluates archive directory headers before reading entry bytes, enforcing bounds on entry count (`100`), total uncompressed bytes (`20 MB`), compression ratio (`100x`), and nesting depth (`2`).

---

## Inspection Capabilities

- **Magic Bytes & Spoofing (`app/attachments/magic.py`):** Detects PE (`MZ`), ELF, Mach-O, PDF, OLE2, ZIP/OOXML (`word/`, `xl/`, `ppt/`), RAR, 7z, GZIP, PNG/JPEG/GIF/BMP/WebP, RTF, LNK, CAB, SVG, HTML, XML, script shebangs, and plain text; flags magic-vs-extension and declared-MIME mismatches, double extensions (`.pdf.exe`), Unicode RTL overrides (`U+202E`), and high Shannon entropy.
- **Deep Static Scanners (`app/attachments/deep_inspect.py`):**
  - **ZIP Guard:** Flags excessive entries/ratio/size/depth, encrypted entries, nested archives, and risky inner filenames/executables.
  - **Macros & DDE:** Uses `oletools.olevba.VBA_Parser` in memory when installed and supplements with pure-Python static OLE2 (`_VBA_PROJECT_CUR`) & OOXML (`vbaProject.bin`, `xl/macrosheets/`, `DDEAUTO`) scanning.
  - **PDF:** Flags `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/AcroForm`, `/XFA`, `/URI`, `/RichMedia`.
  - **HTML / SVG:** Flags `<script>`, event handlers, `<iframe>`, `<form>`, `<meta http-equiv="refresh">`, `eval()`, `atob()`, and extracts embedded URLs defanged via Module 06.

---

## API Endpoints & UI Route

- `GET /attachments` — Dedicated Attachment Inspection page accessible via `Menu +` (supports `?case_id=<id>`).
- `POST /api/attachments/inspect` — Accepts multipart `attachment` or `file`, JSON `raw_email`, `parsed_email`, `content_base64`, or raw RFC 5322 body; returns `AttachmentInspectionResult` JSON.
- `POST /api/attachments/magic-check` — Accepts multipart file or JSON `content_base64` for fast magic-byte, extension, MIME, and entropy verification.
- `GET /api/cases/<case_id>/attachments` — Returns metadata-level attachment checks and persisted `attachment_inspector` findings for a stored case.
