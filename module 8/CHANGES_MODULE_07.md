# Changes Made — Module 07 (Attachment Inspection)

This file tracks all additions and modifications made on top of **Modules 01–06** to implement **Module 07 — Attachment Inspection**.

---

## Summary of Changes

1. **Added In-Memory Attachment Inspection Package (`app/attachments/`)** — detects magic bytes vs. declared extensions, double/risky extensions, RTL overrides, MIME spoofing, ZIP bombs (bounded entries/size/ratio/depth), Office macros/DDE (`oletools` in memory when installed + static OLE2/OOXML fallback), PDF active-content tokens, and HTML/SVG script/form obfuscation without executing or writing anything to disk.
2. **Added REST Endpoints (`app/attachments_api.py`, `app/cases.py`, `app/__init__.py`)** — added `POST /api/attachments/inspect`, `POST /api/attachments/magic-check`, `GET /api/cases/<case_id>/attachments`, and `GET /attachments`.
3. **Integrated Module 03 & Module 04 Pipelines** — `CaseRepository.create_case()` persists deep in-memory attachment findings under `source_module="attachment_inspector"` when `raw_email` is supplied (with metadata fallback otherwise), and `IngestionService` populates `IngestedMessageResult.attachment_inspection`.
4. **Added Dedicated Attachments UI (`app/templates/attachments.html`, `app/static/js/attachments.js`)** — accessible via the Staggered Menu drawer and deep-linked from Case Detail on `/cases`.
5. **Added Synthetic Attachment Fixtures & Tests** — added 4 synthetic fixtures in `samples/` and 13 tests across `tests/test_attachment_magic.py`, `tests/test_attachment_deep.py`, and `tests/test_attachment_api.py`.

---

## File-by-File Breakdown

### Added Files

| File | Purpose |
| --- | --- |
| `app/attachments/__init__.py` | Public exports for Module 07 models, magic-byte checks, deep inspectors, and `AttachmentInspector`. |
| `app/attachments/models.py` | Typed dataclasses (`AttachmentInspectionResult`, `InspectedAttachment`, `ZipBombGuardReport`, `MacroInspectionReport`, `PdfInspectionReport`, `HtmlAttachmentReport`, `AttachmentFindingSignal`) and risky extension lists. |
| `app/attachments/magic.py` | Magic-byte identification (including OOXML ZIP disambiguation), double/RTL extension checks, MIME mismatch checks, and Shannon entropy. |
| `app/attachments/deep_inspect.py` | In-memory ZIP bomb guard, `oletools` + static OLE2/OOXML macro/DDE scanner, PDF token scanner, and HTML/SVG scanner with defanged URLs. |
| `app/attachments/inspector.py` | `AttachmentInspector` (`inspect_bytes`, `inspect_raw_email`, `inspect_parsed_metadata`) and `extract_raw_attachments_from_email`. |
| `app/attachments_api.py` | `attachments_bp` Blueprint exposing `POST /api/attachments/inspect` and `POST /api/attachments/magic-check`. |
| `app/templates/attachments.html` | Dedicated Module 07 Attachment Inspection page. |
| `app/static/js/attachments.js` | Frontend integration for `/api/attachments/inspect`, `/api/attachments/magic-check`, and `/api/cases/<id>/attachments`. |
| `samples/attachments/att_zip_with_risky_script.eml` | Synthetic ZIP attachment containing an inert `.pdf.js` double-extension file. |
| `samples/attachments/att_macro_docm_lure.eml` | Synthetic inert `.docm` fixture with `word/vbaProject.bin` macro markers. |
| `samples/attachments/att_pdf_javascript_lure.eml` | Synthetic inert PDF fixture with `/OpenAction` and `/JavaScript` tokens. |
| `samples/attachments/att_html_phish_form.eml` | Synthetic HTML attachment with credential `<form>`, `<script>`, and `atob()` markers. |
| `tests/test_attachment_magic.py` | Unit tests for magic bytes, OOXML disambiguation, double/RTL extensions, MIME mismatch, and entropy. |
| `tests/test_attachment_deep.py` | Unit tests for ZIP bomb guards, nested archives, macros, PDF/HTML checks, and zero disk/execution guarantees. |
| `tests/test_attachment_api.py` | Integration tests for `/api/attachments/*`, `/api/cases/<id>/attachments`, SQLite findings, ingestion samples, and UI markup. |
| `docs/MODULE_07_IMPLEMENTATION.md` | Architecture, safety guardrails, deep inspection checks, and API reference for Module 07. |

### Modified Files

| File | What Changed |
| --- | --- |
| `app/__init__.py` | Registered `attachments_bp` and added `GET /attachments`. |
| `app/storage/repository.py` | Added `_extract_attachment_findings()` and `raw_email` / `record_attachment_findings` support in `CaseRepository.create_case()`. |
| `app/cases.py` | Passed `raw_email` during `create_case()` and added `GET /api/cases/<case_id>/attachments`. |
| `app/ingestion/models.py` | Added `attachment_inspection` field to `IngestedMessageResult`. |
| `app/ingestion/service.py` | Populated `attachment_inspection`, attachment warnings, and `raw_email=raw_bytes` in `IngestionService._process_single_message()`. |
| `app/static/js/common.js`, `app/templates/landing.html` | Added `Attachment Inspection (/attachments)` to the Staggered Menu drawer. |
| `app/templates/cases.html`, `app/static/js/cases.js` | Added Attachment Inspection summary badges and **Open in Attachments** link in Case Detail. |
| `samples/manifest.json` | Registered the 4 new synthetic attachment samples. |
| `README.md`, `CHANGES.md` | Documented Module 07 additions and updated test count. |
