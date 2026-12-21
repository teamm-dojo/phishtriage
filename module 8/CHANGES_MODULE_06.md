# Changes Made — Module 06 (URL Analysis)

This file tracks all additions and modifications made on top of **Modules 01–05** to implement **Module 06 — URL Analysis**.

---

## Summary of Changes

1. **Added Offline URL Analysis Package (`app/urls/`)** — extracts URLs from plain-text and HTML email parts, defangs every displayed URL/host, unwraps SafeLinks/Proofpoint/Google/Mimecast/redirect wrappers statically, and flags anchor mismatches, IP hosts, Punycode/homographs, shorteners, `@` traps, and dangerous schemes with zero network calls.
2. **Added REST Endpoints (`app/urls_api.py`, `app/cases.py`, `app/__init__.py`)** — added `POST /api/urls/analyze` and `GET /api/cases/<case_id>/urls`, and included `url_analysis` in `POST /parse` and `POST /workbench`.
3. **Integrated Module 03 & Module 04 Pipelines** — `CaseRepository.create_case()` persists Module 06 findings under `source_module="url_analyzer"`, and `IngestionService` populates `IngestedMessageResult.url_analysis`.
4. **Updated Workbench UI (`app/templates/workbench.html`, `app/static/js/app.js`)** — added the **URL Analysis (Defanged & Offline)** card, defanged URL table, deception findings badges, and Case Detail URL summary badges.
5. **Added Synthetic URL Fixtures & Tests** — added 2 synthetic samples in `samples/` and 12 tests across `tests/test_url_defanger.py`, `tests/test_url_analyzer.py`, and `tests/test_url_api.py`.

---

## File-by-File Breakdown

### Added Files

| File | Purpose |
| --- | --- |
| `app/urls/__init__.py` | Public exports for Module 06 models, defanger, unwrapper, extractor, and `UrlAnalyzer`. |
| `app/urls/models.py` | Typed dataclasses (`UrlAnalysisResult`, `AnalyzedUrl`, `UrlFindingSignal`, `ExtractedUrlCandidate`) and shortener/lure/scheme constants. |
| `app/urls/defanger.py` | `defang_url()`, `defang_host()`, `defang_text()`, and `refang_scheme()` ensuring zero clickable URLs are returned or displayed. |
| `app/urls/unwrapper.py` | `unwrap_url_chain()` statically unwrapping Microsoft SafeLinks, Proofpoint (`v1`/`v2`/`v3`), Google `/url`, Mimecast Protect, and redirect params. |
| `app/urls/extractor.py` | `extract_urls_from_text()`, `extract_urls_from_html()`, and `extract_urls_from_parts()` separating HTML anchor text from destination URLs. |
| `app/urls/analyzer.py` | `UrlAnalyzer` and `analyze_email_urls()` computing deception flags, risk levels, and `UrlFindingSignal` records. |
| `app/urls_api.py` | `urls_bp` Blueprint exposing `POST /api/urls/analyze`. |
| `samples/phishing/phish_url_shortener_redirect.eml` | Synthetic phishing email with SafeLinks-wrapped shortener, anchor mismatch, and IPv4 host link. |
| `samples/phishing/phish_url_punycode_lure.eml` | Synthetic phishing email with Punycode IDN domain, `@` userinfo trap, and HTML form action. |
| `tests/test_url_defanger.py` | Unit tests for defanging and SafeLinks/Proofpoint/Google/Mimecast unwrapping and loop bounding. |
| `tests/test_url_analyzer.py` | Unit tests for HTML/text extraction, anchor mismatch, IP/Punycode/shortener/userinfo flags, and zero-network isolation. |
| `tests/test_url_api.py` | Integration tests for `/api/urls/analyze`, `/api/cases/<id>/urls`, SQLite `url_analyzer` findings, ingestion samples, and Workbench markup. |
| `docs/MODULE_06_IMPLEMENTATION.md` | Architecture, offline safety guarantees, deception checks, and API reference for Module 06. |

### Modified Files

| File | What Changed |
| --- | --- |
| `app/__init__.py` | Registered `urls_bp` and attached `url_analysis` to `POST /parse` and `POST /workbench`. |
| `app/storage/repository.py` | Added `_extract_url_findings()` and `record_url_findings` support in `CaseRepository.create_case()`. |
| `app/cases.py` | Added `GET /api/cases/<case_id>/urls`. |
| `app/ingestion/models.py` | Added `url_analysis` field to `IngestedMessageResult`. |
| `app/ingestion/service.py` | Populated `url_analysis` and anchor-mismatch/suspicious-URL warnings in `IngestionService._process_single_message()`. |
| `app/templates/workbench.html` | Added Module 06 URL analysis card and Case Detail URL summary container. |
| `app/static/js/app.js` | Added `renderUrlAnalysis()` and Case Detail URL badge rendering via safe `textContent` DOM nodes. |
| `samples/manifest.json` | Registered the 2 new synthetic URL samples. |
| `README.md`, `CHANGES.md` | Documented Module 06 additions and updated test count. |
