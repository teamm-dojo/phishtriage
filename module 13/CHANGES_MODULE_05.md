# Changes Made — Module 05 (Email Authentication)

This file tracks all additions and modifications made on top of **Modules 01–04** to implement **Module 05 — Email Authentication (SPF, DKIM, DMARC)**.

---

## Summary of Changes

1. **Added Email Authentication Package (`app/auth/`)** — offline-first SPF, DKIM, DMARC, and domain-alignment analyzer (`EmailAuthAnalyzer`, `analyze_email_auth`) with an optional, disabled-by-default DNS TXT lookup interface.
2. **Added REST Endpoints (`app/auth_api.py`, `app/cases.py`, `app/__init__.py`)** — added `POST /api/auth/analyze` and `GET /api/cases/<case_id>/auth`, and enriched `POST /parse` and `POST /workbench` with `email_auth` output.
3. **Integrated Module 03 & Module 04 Pipelines** — `CaseRepository.create_case()` persists Module 05 findings under `source_module="email_auth"`, and `IngestionService` populates `IngestedMessageResult.email_auth`.
4. **Updated Workbench UI (`app/templates/workbench.html`, `app/static/js/app.js`)** — added the Email Authentication (SPF, DKIM & DMARC) summary card, DKIM-Signature structural table, Case Detail auth badges, and reported-vs-verified caveats.
5. **Added Synthetic Auth Fixtures & Tests** — added 3 synthetic samples in `samples/` and 15 tests across `tests/test_auth_parser.py`, `tests/test_auth_analyzer.py`, and `tests/test_auth_api.py`.

---

## File-by-File Breakdown

### Added Files

| File | Purpose |
| --- | --- |
| `app/auth/__init__.py` | Public exports for Module 05 models, header parsers, DNS resolver abstraction, and `EmailAuthAnalyzer`. |
| `app/auth/models.py` | Typed dataclasses (`AuthAnalysisResult`, `SpfEvidence`, `DkimEvidence`, `DkimSignatureInfo`, `DmarcEvidence`, `AuthFindingSignal`, `AuthMethodEntry`, `ReceivedSpfEntry`) with `.to_dict()`. |
| `app/auth/header_parser.py` | RFC 8601 `Authentication-Results`, RFC 7208 `Received-SPF`, and RFC 6376 structural `DKIM-Signature` parsers. |
| `app/auth/dns_resolver.py` | `DnsTxtResolver` protocol, offline `NullDnsResolver`, and optional stdlib `UdpDnsTxtResolver` (only used when `enable_dns=True`). |
| `app/auth/analyzer.py` | `EmailAuthAnalyzer`, `analyze_email_auth()`, organizational domain alignment checks, header conflict warnings, and security findings generation. |
| `app/auth_api.py` | `auth_bp` Blueprint exposing `POST /api/auth/analyze`. |
| `samples/benign/benign_auth_aligned_pass.eml` | Synthetic aligned SPF/DKIM/DMARC pass email. |
| `samples/phishing/phish_dmarc_alignment_mismatch.eml` | Synthetic SPF pass (`unknown.example`) vs visible From (`bank.example`) alignment mismatch email. |
| `samples/phishing/phish_spf_dkim_dmarc_fail.eml` | Synthetic full authentication failure with weak/unsigned-From `DKIM-Signature`. |
| `tests/test_auth_parser.py` | Unit tests for header parsing, DKIM structural inspection, and domain alignment. |
| `tests/test_auth_analyzer.py` | Unit tests for alignment mismatch, header conflicts, missing evidence, mock DNS mode, and offline socket isolation. |
| `tests/test_auth_api.py` | Integration tests for `/api/auth/analyze`, `/api/cases/<id>/auth`, SQLite `email_auth` findings, ingestion samples, and Workbench markup. |
| `docs/MODULE_05_IMPLEMENTATION.md` | Architecture, data flow, header trust caveats, and API reference for Module 05. |

### Modified Files

| File | What Changed |
| --- | --- |
| `app/__init__.py` | Added `PHISHTRIAGE_AUTH_ENABLE_DNS` config, registered `auth_bp`, and included `email_auth` in `/parse` and `/workbench`. |
| `app/storage/repository.py` | Added `_extract_auth_findings()` and `record_auth_findings` support in `CaseRepository.create_case()`. |
| `app/cases.py` | Added `GET /api/cases/<case_id>/auth`. |
| `app/ingestion/models.py` | Added `email_auth` field to `IngestedMessageResult`. |
| `app/ingestion/service.py` | Populated `email_auth` and auth mismatch/failure warnings in `IngestionService._process_single_message()`. |
| `app/templates/workbench.html` | Added Module 05 authentication card and Case Detail auth summary container. |
| `app/static/js/app.js` | Added `renderAuthAnalysis()` and Case Detail auth badge rendering via safe DOM APIs. |
| `samples/manifest.json` | Registered the 3 new synthetic authentication samples. |
| `.env.example`, `README.md`, `CHANGES.md` | Documented `PHISHTRIAGE_AUTH_ENABLE_DNS` and Module 05 additions. |
