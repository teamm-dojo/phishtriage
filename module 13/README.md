# PhishTriage

Flask-based phishing email triage and inspection backend with an integrated web UI.

## What Changed From the Previous Scaffolding

Previously, the repository contained only the initial Flask scaffolding:
- `run.py` — Flask app entry point
- `app/__init__.py` — `create_app()` with a single `GET /health` endpoint
- `app/logger.py` — `PhishTriageLogger` setup writing to `logs/phishtriage.log`
- `requirements.txt` — `Flask`, `python-dotenv`, `pytest`
- `tests/test_app.py` — single `test_health_endpoint` test

The following features and files have been added on top of that structure:

---

### 1. Module 02 — Core Email Parser (`app/parser/`)

Implemented a modular RFC 5322 / MIME parsing pipeline using Python's standard library (`email`, `ipaddress`, `hashlib`, `datetime`, `re`):

- **`app/parser/models.py`**
  - Structured dataclasses with `.to_dict()` JSON serialization: `ParsedEmail`, `EmailHeaders`, `EmailAddress`, `EmailBody`, `BodyPart`, `EmailAttachment`, `DeliveryPath`, `ReceivedHop`, and `EmailParseError`.
- **`app/parser/headers.py`**
  - `unfold_raw_headers()` unfolds multi-line RFC 5322 headers while preserving header order and multi-value headers (such as `Received` and `Authentication-Results`).
  - `decode_mime_header()` decodes RFC 2047 encoded-words safely with charset fallback.
  - `extract_headers()` extracts `From`, `Sender`, `Reply-To`, `Return-Path`, `To`, `Cc`, `Bcc`, `Subject`, `Date` (normalized to ISO-8601 UTC via `parse_timestamp_utc()`), `Message-ID`, `In-Reply-To`, `References`, `X-Mailer`, and `User-Agent`, and flags `sender_mismatch` when `Return-Path`, `Reply-To`, or multiple `From` addresses diverge.
- **`app/parser/mime.py`**
  - `extract_mime_content()` recursively traverses `multipart/*` structures, decodes `text/plain` and `text/html` body parts with charset fallbacks (`utf-8`, `latin-1`, `cp1252`), keeps nested `message/rfc822` `.eml` attachments isolated from the outer body, and extracts attachment/inline metadata (`filename`, `content_type`, `content_disposition`, `content_id`, `size`, `sha256`, `md5`, `is_inline`, `is_nested_message`).
- **`app/parser/received.py`**
  - `parse_received_header()` and `analyze_received_hops()` reverse `Received` headers into chronological order (originating relay `hop_index=1` to final recipient MTA), extract `from_host`, `from_ip` (IPv4/IPv6), `helo`, `by_host`, `by_ip`, `protocol`, `id_value`, `for_address`, and UTC timestamps, compute per-hop `delay_seconds` and `total_transit_seconds`, identify `origin_ip` / `origin_host`, and flag delivery anomalies (`no_received_headers`, negative delays/clock skew, high delays, missing/unparseable timestamps, private-only origin IPs).
- **`app/parser/email_parser.py` & `app/parser/__init__.py`**
  - Exposes `EmailParser` (`parse`, `parse_file`) and `parse_email()`, logging parsed email summaries to `PhishTriageLogger`, and computes additive `raw_sha256` digests from original raw bytes.

---

### 1b. Module 03 — Persistence & Case Management (`app/storage/`, `app/cases.py`)

Implemented a local-only, SQLite-backed persistence layer using Python's standard-library `sqlite3` module:

- **`app/storage/`** (`database.py`, `schema.py`, `migrations.py`, `models.py`, `repository.py`, `exceptions.py`)
  - Automatic idempotent database initialization and version-controlled migrations (`schema_migrations`).
  - WAL mode, foreign-key enforcement (`ON DELETE RESTRICT`), busy timeout, explicit transaction rollback, and database path validation.
  - Normalized tables: `cases`, `findings`, `iocs`, `case_iocs`, `analyst_notes`, and `case_activity`.
  - Parameterized search, filtering, allowlisted sorting, pagination, status workflow transitions, archival/restoration, findings/IOC persistence, and activity history.
- **`app/cases.py`**
  - REST API Blueprint under `/api/cases` (`POST /api/cases`, `GET /api/cases`, `GET/PATCH/DELETE /api/cases/<id>`, `/status`, `/archive`, `/restore`, `/notes`, `/findings`, `/iocs`, `/activity`).
- **Workbench UI (`app/templates/workbench.html`, `app/static/js/app.js`, `app/static/css/style.css`)**
  - Added "Save as Case" bar, searchable/filterable Case History table, Case Detail view with status/priority updates, archive/restore controls, analyst notes, findings/IOC lists, and activity history using safe DOM text rendering.
- **Documentation (`docs/MODULE_03_*.md`)**
  - Added `MODULE_03_IMPLEMENTATION.md`, `MODULE_03_DATABASE_SCHEMA.md`, `MODULE_03_API_REFERENCE.md`, and `MODULE_03_TEST_REPORT.md`.

> **Security Note:** Case management has no authentication yet and is intended for local-only analyst usage.

---

### 1c. Module 04 — Ingestion and Samples (`app/ingestion/`, `app/ingestion_api.py`, `samples/`)

Implemented a secure, offline ingestion subsystem reusing Module 02 (`parse_email`) and Module 03 (`CaseRepository`):

- **`app/ingestion/`** (`service.py`, `validators.py`, `eml_reader.py`, `mbox_reader.py`, `sample_library.py`, `models.py`, `exceptions.py`)
  - Supports `EML_FILE`, Thunderbird-compatible `MBOX_FILE` (`.mbox`/`.mbx`), `RAW_EMAIL`, and allowlisted `SYNTHETIC_SAMPLE`.
  - Centralized validation (extensions, archive rejection `415`, size caps `413`, raw `Content-Disposition` traversal checks, symlink escape guards, strict positive limits).
  - Secure temporary MBOX staging (`0600`) with guaranteed `finally` cleanup and zero attachment extraction.
  - Bounded batch results with SHA-256 duplicate warnings (`in_batch` + existing case lookup) and isolated per-message persistence transactions.
- **`samples/`** — 21 inert, fictional synthetic fixtures across 6 categories (`benign`, `phishing`, `bec`, `attachments`, `malformed`, `mailboxes`) backed by `samples/manifest.json`.
- **`app/ingestion_api.py`** — REST endpoints under `/api/ingestion/{eml,mbox,raw}` and `/api/samples{,/<id>,/<id>/ingest}`.
- **Workbench UI** — added MBOX Batch Import panel, Synthetic Sample Library selector/filter, and Batch Results summary table using safe DOM rendering.
- **Documentation (`docs/MODULE_04_*.md`)** — `MODULE_04_IMPLEMENTATION.md`, `MODULE_04_API_REFERENCE.md`, `MODULE_04_SECURITY_REPORT.md`, and `MODULE_04_TEST_REPORT.md`.

---

### 1d. Module 05 — Email Authentication (`app/auth/`, `app/auth_api.py`)

Implemented offline-first SPF, DKIM, DMARC, and sender-alignment analysis reusing Module 02 (`ParsedEmail`), Module 03 (`CaseRepository` findings), and Module 04 (`IngestionService`):

- **`app/auth/`** (`models.py`, `header_parser.py`, `dns_resolver.py`, `analyzer.py`, `__init__.py`)
  - Parses RFC 8601 `Authentication-Results`, RFC 7208 `Received-SPF`, and RFC 6376 `DKIM-Signature` headers.
  - Performs structural DKIM inspection (`v`, `a`, `d`, `s`, `h`, `bh`, `b`, weak `rsa-sha1`, unsigned `From`) while explicitly marking `cryptographic_verified=False` and `independent_verification=False`.
  - Evaluates DMARC domain alignment (exact and organizational domain matching) against the visible `From` domain and detects conflicting `Authentication-Results` headers.
  - Keeps `analysis_mode="offline"` and `NullDnsResolver` by default; optional `enable_dns=True` (`PHISHTRIAGE_AUTH_ENABLE_DNS=true`) queries DNS TXT records via `UdpDnsTxtResolver` or an injectable `DnsTxtResolver`.
  - Emits structured `AuthFindingSignal` objects (`spf_fail`, `spf_softfail`, `dkim_fail`, `dkim_structural_issue`, `dmarc_fail`, `sender_identity_mismatch`, `dmarc_alignment_inconsistency`, `potential_sender_spoofing`, `conflicting_auth_headers`, `missing_auth_evidence`) persisted under `source_module="email_auth"`.
- **`app/auth_api.py` & `app/cases.py`**
  - Added `POST /api/auth/analyze` and `GET /api/cases/<case_id>/auth`, plus `email_auth` enrichment on `POST /parse`, `POST /workbench`, and Module 04 `IngestedMessageResult`.
- **Workbench UI (`app/templates/workbench.html`, `app/static/js/app.js`)**
  - Added the **Email Authentication (SPF, DKIM & DMARC)** results card, DKIM-Signature structural inspection table, and Case Detail auth summary badges with explicit reported-vs-verified disclaimers.
- **Samples & Docs** — added 3 synthetic authentication fixtures (`benign-auth-aligned-pass`, `phish-dmarc-alignment-mismatch`, `phish-spf-dkim-dmarc-fail`) and `docs/MODULE_05_IMPLEMENTATION.md`.

---

### 1e. Module 06 — URL Analysis (`app/urls/`, `app/urls_api.py`)

Implemented static, offline URL extraction, defanging, redirect unwrapping, and deception analysis reusing Module 02 (`ParsedEmail`), Module 03 (`CaseRepository` findings), and Module 04 (`IngestionService`):

- **`app/urls/`** (`models.py`, `defanger.py`, `unwrapper.py`, `extractor.py`, `analyzer.py`, `__init__.py`)
  - Extracts URLs from plain-text bodies and HTML tags (`<a href>`, `<form action>`, `<img src>`, `<iframe src>`, `<script src>`, `<meta http-equiv="refresh">`, CSS `url(...)`, and visible non-anchor text) while isolating anchor display text for mismatch detection.
  - Defangs every extracted URL, host, redirect chain, and anchor URL (`hxxp://`, `hxxps://`, `[.]` in hosts, `javascript[:]`/`data[:]`) so no live clickable URLs appear in API responses, findings, or the UI.
  - Unwraps Microsoft Defender SafeLinks, Proofpoint URL Defense (`v1`/`v2`/`v3`), Google `/url`, Mimecast Protect, and generic redirect parameters recursively (bounded depth) with **zero network calls**.
  - Flags anchor text vs. `href` domain mismatch, raw IPv4/IPv6/decimal-integer IP hosts, Punycode (`xn--`) and non-ASCII homograph hosts, URL shorteners, `@` userinfo traps, dangerous URI schemes, and external lure keywords.
  - Emits structured `UrlFindingSignal` records persisted under `source_module="url_analyzer"`.
- **`app/urls_api.py` & `app/cases.py`**
  - Added `POST /api/urls/analyze` and `GET /api/cases/<case_id>/urls`, plus `url_analysis` enrichment on `POST /parse`, `POST /workbench`, and Module 04 `IngestedMessageResult`.
- **Workbench UI (`app/templates/workbench.html`, `app/static/js/app.js`)**
  - Added the **URL Analysis (Defanged & Offline)** results card, defanged URL table, deception findings badges, and Case Detail URL summary badges rendered strictly via `textContent`.
- **Samples & Docs** — added 2 synthetic URL phishing fixtures (`phish-url-shortener-redirect`, `phish-url-punycode-lure`) and `docs/MODULE_06_IMPLEMENTATION.md`.

---

### 1f. Module 07 — Attachment Inspection (`app/attachments/`, `app/attachments_api.py`)

Implemented static, strictly in-memory attachment inspection with zero execution or disk writes, reusing Module 02 (`ParsedEmail` / MIME traversal), Module 03 (`CaseRepository` findings), Module 04 (`IngestionService`), and Module 06 (`defang_url`):

- **`app/attachments/`** (`models.py`, `magic.py`, `deep_inspect.py`, `inspector.py`, `__init__.py`)
  - Inspects raw attachment bytes and MIME attachments purely in memory (`executed=False`, `written_to_disk=False`).
  - Checks magic bytes vs. declared extension, declared MIME vs. extension mismatches, double extensions (e.g., `.pdf.exe`), Unicode RTL override characters, risky extensions, and Shannon entropy.
  - Inspects ZIP archives in memory with ZIP-bomb guards (max entries, max uncompressed size, compression ratio, max nesting depth), encrypted-entry detection, and inner risky file checks.
  - Inspects Office attachments for VBA/XLM macros and DDE (`oletools.olevba.VBA_Parser` in memory via `data=payload` when installed, plus built-in static OLE2/OOXML inspection fallback), PDFs for `/JavaScript`/`/JS`/`/OpenAction`/`/Launch`/`/EmbeddedFile`, and HTML/SVG attachments for `<script>`/`<form>`/`atob()`/`eval()` with defanged embedded URLs.
  - Emits structured `AttachmentFindingSignal` records persisted under `source_module="attachment_inspector"`.
- **`app/attachments_api.py` & `app/cases.py`**
  - Added `POST /api/attachments/inspect`, `POST /api/attachments/magic-check`, and `GET /api/cases/<case_id>/attachments`, plus `attachment_inspection` enrichment on Module 04 `IngestedMessageResult`.
- **Dedicated Page (`GET /attachments`, `app/templates/attachments.html`, `app/static/js/attachments.js`)**
  - Added the dedicated Attachment Inspection page accessible via the Staggered Menu drawer and deep-linked from Case Detail on `/cases`.
- **Samples & Docs** — added 4 synthetic attachment fixtures (`att-zip-with-risky-script`, `att-macro-docm-lure`, `att-pdf-javascript-lure`, `att-html-phish-form`) and `docs/MODULE_07_IMPLEMENTATION.md`.

---

### 1g. Module 08 — YARA Detection Engine (`app/detection/`, `app/yara_api.py`, `rules/yara/`)

Implemented a genuine, native **`yara-python==4.5.4`** detection engine running strictly offline and in memory (`executed=False`, `written_to_disk=False`), reusing Module 02 (`parse_email`), Module 03 (`CaseRepository` `findings` table, no schema migration), Module 04 (`IngestionService`), and Module 07 (`extract_raw_attachments_from_email`):

- **`app/detection/`** (`exceptions.py`, `yara_models.py`, `yara_loader.py`, `yara_engine.py`, `__init__.py`)
  - Loads and compiles bundled `.yar`/`.yara` rules once at app initialization with strict directory containment, symlink rejection, `includes=False`, duplicate rule detection, metadata validation, and file/line compiler error reporting.
  - Enforces 5-second native per-scan timeouts, 15-second overall budgets, 5 MB max input size, max 20 attachments per email, and bounded printable evidence snippets.
  - Reports explicit statuses (`MATCHED`, `NO_MATCH`, `TIMEOUT`, `SKIPPED`, `ERROR`, `UNAVAILABLE`) — never `NO_MATCH` for skipped, timed-out, failed, or unavailable scans.
  - Gracefully reports `UNAVAILABLE` if `yara-python` is not installed.
- **`rules/yara/`** — 23 original, harmless defensive rules covering `headers`, `body_text`, `body_html`, `attachment`, and `raw_email` (0 false positives on all benign and harmless attachment samples).
- **`app/yara_api.py` & `app/cases.py`** — added `GET /api/yara/rules`, `POST /api/yara/scan`, and `GET /api/cases/<case_id>/yara` (rejecting arbitrary rule uploads or filesystem paths), plus persisted findings under `source_module="yara_engine"`.
- **Dedicated Page (`GET /yara`, `app/templates/yara.html`, `app/static/js/yara.js`)** — dark-theme YARA console integrated into the Staggered Menu and `/cases` Case Detail view using safe DOM rendering (`createElement`/`textContent`, zero `innerHTML`).
- **Docs** — added `docs/MODULE_08_IMPLEMENTATION.md`, `docs/MODULE_08_RULE_REFERENCE.md`, `docs/MODULE_08_SECURITY_REPORT.md`, `docs/MODULE_08_TEST_REPORT.md`, and `CHANGES_MODULE_08.md`.

---

### 1h. Module 09 — Explainable Detection Rule Engine (`app/detection/`, `rules/detection/`, `app/rules_api.py`)

Implemented a deterministic, offline, explainable YAML detection rule engine reusing Modules 02, 03, 04, 05, 06, 07, and native Module 08 YARA:

- **`app/detection/`** (extended with `rule_models.py`, `rule_validator.py`, `rule_loader.py`, `evidence_adapter.py`, `rule_engine.py`, and `Rule*` exceptions)
  - Pinned **`PyYAML==6.0.5`** with `_SafeUniqueKeyLoader` rejecting unsafe constructors, duplicate mapping keys, alias bombs, and deep nesting.
  - Containment-hardened loader enforcing approved root, symlink/traversal rejection, file size (`256 KB`), and total rule (`200`) limits.
  - Evidence normalizer preserving trust levels (`reported` vs `structural` vs `verified` vs `incomplete`), execution states (`SKIPPED`/`TIMEOUT`/`ERROR`/`UNAVAILABLE` never turned into `NO_MATCH`), and per-attachment SHA-256 correlation.
  - Explicit operator dispatch (`eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `contains`, `exists`) with Kleene 3-valued logic, deterministic finding IDs, bounded defanged evidence, overlap warnings, and 5-second evaluation budget.
- **`rules/detection/`** — **24 declarative YAML detection rules** across `headers.yaml` (4), `authentication.yaml` (5), `urls.yaml` (5), `attachments.yaml` (5), `yara.yaml` (2), and `composite.yaml` (3), with **0 false positives** on all benign samples.
- **API, Storage & UI** — added `GET /api/rules`, `POST /api/rules/evaluate`, `GET /api/cases/<case_id>/rules`, `GET /rules` (`rules.html`, `rules.js` safe DOM), idempotent `save_rule_findings()` (`source_module="rule_engine"`, no schema migration), and Case Detail integration. Preserves `risk_score=None` and `threat_class=None` for Module 11.
- **Tests & Docs** — **237 passing tests** (**89 new Module 09 tests**, **89% coverage** on new Module 09 code) plus `docs/MODULE_09_*.md`, `CHANGES_MODULE_09.md`, `STUDY_NOTES_MODULE_09.md`, `PRESENTATION_MODULE_09.md`, and `PRESENTATION_QA_MODULE_09.md`.

---

### 1i. Module 10 — IOC Extraction and Correlation Engine (`app/ioc/`, `app/ioc_api.py`, `feeds/`)

Implemented a centralized, offline **IOC Extraction, Normalization, Offline Threat Feed Matching, and Cross-Case Correlation Engine** reusing outputs from Modules 02, 05, 06, 07, 08, and 09:

- **`app/ioc/`** (`models.py`, `exceptions.py`, `validator.py`, `normalizer.py`, `extractor.py`, `schema.py`, `repository.py`, `correlator.py`, `feed_loader.py`, `service.py`, `__init__.py`)
  - Supports 8 explicit indicator types: `ipv4`, `ipv6`, `domain`, `url`, `email`, `md5`, `sha1`, `sha256`.
  - Deterministic `stable_ioc_id()` and `stable_occurrence_id()`, IPv4/IPv6 classification (RFC 1918/5737/3849), IDNA/punycode handling, subdomain preservation, query-preserving URL normalization, credential/token redaction, and safe defanging.
  - Dedicated versioned `ioc_schema_migrations` v1 schema (`finding_identities`, `ioc_registry`, `ioc_case_links`, `ioc_occurrences`, `threat_feeds`, `feed_indicators`, `feed_imports`) with non-destructive legacy migration from Module 03 and Module 09.
  - Fixes Module 09's documented concurrency race in `CaseRepository.save_rule_findings()` using `finding_identities` inside `BEGIN IMMEDIATE` with bounded lock retry.
  - Offline JSON/CSV feed importer (`strict` rollback & explicit `partial` modes) preserving multi-source provenance, expiration flags, and conflicting classifications (`matched`, `no_match`, `feed_unavailable`, `expired_match`, `conflicting_match`).
  - Cross-case correlation with contextual significance (`informational`, `weak`, `moderate`, `strong`), archived case flags, and internal/common-infrastructure exclusion defaults.
- **`feeds/samples/`** — 3 harmless synthetic offline feeds (`synthetic_threat_feed.json`, `synthetic_threat_feed.csv`, `synthetic_secondary_feed.json`).
- **API & UI** — added `app/ioc_api.py` (`/api/iocs*`), enriched `GET /api/cases/<case_id>/iocs` (preserving Module 03 `items`), added `GET /api/cases/<case_id>/correlations`, and added the `/iocs` workbench (`ioc.html`, `ioc.js` safe DOM) plus Case Detail IOC/correlation panels.
- **Tests & Docs** — **271 passing tests** (**34 new Module 10 tests**, **90% measured Module 10 coverage**), `docs/MODULE_10_*.md`, `CHANGES_MODULE_10.md`, `STUDY_NOTES_MODULE_10.md`, `PRESENTATION_MODULE_10.md`, and `PRESENTATION_QA_MODULE_10.md`.

---

### 1j. Module 11 — Risk Scoring Engine (`app/scoring/`, `app/scoring_api.py`)

Implemented a deterministic, offline, explainable **Risk Scoring & Threat Classification Engine** reusing Module 09 rule findings and Module 10 IOC feed/correlation intelligence:

- **`app/scoring/`** (`models.py`, `exceptions.py`, `schema.py`, `engine.py`, `service.py`, `__init__.py`)
  - Capped additive scoring across 7 bounded categories (`headers`: 20, `authentication`: 30, `urls`: 40, `attachments`: 40, `yara`: 20, `composite`: 35, `ioc_intelligence`: 25), clamped to `0–100`.
  - Risk bands: `Benign` (`< 20`), `Low` (`20–39.99`), `Suspicious` (`40–69.99`), `High` (`70–100`).
  - Threat classes: `benign`, `credential_phish`, `bec`, `malware`, and `suspicious` with transparent affinity scoring and reasoning.
  - Corroboration-driven confidence (`low`, `medium`, `high`) reflecting independent domain agreement, analyzer completeness, and conflicting/malformed evidence penalties.
  - Versioned `scoring_schema_migrations` v1 (`case_assessments` table) automatically synchronized with `cases.risk_score` and `cases.threat_class` on `create_case()` and `IngestionService`.
- **API & UI** — added `app/scoring_api.py` (`/api/scoring/config`, `/api/scoring/stats`, `/api/scoring/evaluate`, `/api/scoring/score-cases`), `GET/POST /api/cases/<case_id>/score`, dedicated `/scoring` workbench (`scoring.html`, `scoring.js` safe DOM), and Case Detail Risk Assessment & Re-score controls.
- **Tests & Docs** — 16 new Module 11 tests (`test_scoring_engine.py`, `test_scoring_integration.py`, `test_scoring_api.py`, `test_scoring_security.py`), `docs/MODULE_11_*.md`, `CHANGES_MODULE_11.md`, `STUDY_NOTES_MODULE_11.md`, `PRESENTATION_MODULE_11.md`, and `PRESENTATION_QA_MODULE_11.md`.

---

### 1k. Module 12 — SOC Escalation Advisor (`app/escalation/`, `app/escalation_api.py`)

Implemented an offline, deterministic **SOC Escalation & IOC Containment Advisor** mapping Module 11 risk assessments and Module 10 IOC intelligence into actionable response playbooks:

- **`app/escalation/`** (`models.py`, `exceptions.py`, `schema.py`, `advisor.py`, `service.py`, `__init__.py`)
  - SOC tiers: `TIER_1_CLOSE`, `TIER_1_MONITOR`, `TIER_2_IR`, and `TIER_3_CSIRT` with SLA targets and recommended case status/priority transitions.
  - Control-plane containment actions (`gateway`, `proxy`, `edr`, `iam`, `soc`) ordered `P1` → `P3`, guaranteeing every `High`-risk case receives at least one `P1` containment step.
  - Strictly defanged IOC containment targets (`hxxp://`, `hxxps://`, `[.]`, `[@]`) with explicit exclusion of private/documentation IPs and common public infrastructure (`excluded_iocs`), plus a safe copyable user advisory draft.
  - Versioned `escalation_schema_migrations` v1 (`case_escalations` table) automatically persisted on `create_case()` and populated on `IngestionService`.
- **API & UI** — added `app/escalation_api.py` (`/api/escalation/config`, `/api/escalation/stats`, `/api/escalation/advise`, `/api/escalation/escalate-cases`), `GET/POST /api/cases/<case_id>/escalation`, dedicated `/escalation` workbench (`escalation.html`, `escalation.js` safe DOM), Case Detail escalation panel, and `AgentRelay` / Staggered Menu entries.
- **Tests & Docs** — 10 new Module 12 tests (`test_escalation_advisor.py`, `test_escalation_integration.py`, `test_escalation_api.py`, `test_escalation_security.py`), `docs/MODULE_12_*.md`, `CHANGES_MODULE_12.md`, `STUDY_NOTES_MODULE_12.md`, `PRESENTATION_MODULE_12.md`, and `PRESENTATION_QA_MODULE_12.md`.

---

### 1l. Module 13 — Analyst Dashboard & Exportable Reports (`app/reporting/`, `app/routes/`)

Implemented the unified **Multi-Panel Analyst Workbench & Reporting Engine** combining Modules 01–12:

- **`app/reporting/`** (`models.py`, `exceptions.py`, `builder.py`, `renderers.py`, `__init__.py`)
  - Aggregates all **10 triage domains** (`parser`, `auth`, `urls`, `attachments`, `yara`, `rules`, `iocs`, `scoring`, `escalation`, `workflow`) offline with per-domain graceful degradation.
  - Renders **JSON**, escaped & defanged **Markdown** (blocking clickable `[label](url)` links and code-fence breakouts), and standalone **printable HTML** (`@media print`, CSP `default-src 'none'`, HTML-escaped fields, zero `<script>` tags or live links).
- **`app/routes/` & UI** (`app/routes/reporting.py`, `dashboard.html`, `dashboard.js`, `dashboard.css`)
  - Exposes `GET /dashboard`, `GET /api/dashboard/overview`, `GET /api/cases/<case_id>/report`, and `/api/cases/<case_id>/report/{json,markdown,html}`.
  - Split-rail `/dashboard` UI with **Case Queue**, **History**, and **Samples** tabs, **10-domain** inspector panels, inline workflow status/priority updates, analyst notes, report previews, and `.md`/`.json`/printable HTML exports (`landing.html` untouched).
- **Tests & Docs** — 8 new Module 13 tests (`test_reporting_engine.py`, `test_reporting_api.py`, `test_reporting_integration.py`, `test_reporting_security.py`), `docs/MODULE_13_*.md`, `CHANGES_MODULE_13.md`, `STUDY_NOTES_MODULE_13.md`, `PRESENTATION_MODULE_13.md`, and `PRESENTATION_QA_MODULE_13.md`.

---

### 2. Flask Routes & Web Frontend (`app/__init__.py`, `app/templates/`, `app/static/`)

- **`app/__init__.py`** (updated)
  - Kept `GET /health`.
  - Added `POST /parse` accepting `.eml` multipart file uploads (`file`), JSON (`{"raw_email": "..."}`), or raw RFC 5322 request bodies, returning structured JSON or `400` on invalid/empty input.
  - Added `GET /` and `POST /` serving the Flask web UI (16 MB upload limit via `MAX_CONTENT_LENGTH`).
- **`app/templates/index.html`** (new)
  - Web UI for uploading `.eml` files (drag-and-drop or file picker), pasting raw RFC 5322 source, or loading a built-in sample email, plus panels for summary stats, mismatch/anomaly badges, header metadata, toggleable unfolded headers, chronological delivery-path hops, tabbed MIME body (`Plain Text`, `HTML Source`, sandboxed `<iframe sandbox="">` preview), and attachments with SHA-256/MD5 digests.
- **`app/static/css/style.css` & `app/static/js/app.js`** (new)
  - Styling and client-side upload/rendering integration with `/parse` and `/health`.

---

### 3. Expanded Tests (`tests/`)

- **`tests/test_parser.py`** (new) — 7 unit tests covering header unfolding, RFC 2047 decoding, sender mismatch detection, multipart/inline/nested `.eml` MIME traversal, `latin-1` charset fallback, chronological `Received`-hop delays, IPv6/anomaly detection, `parse_file`, and `EmailParseError` handling.
- **`tests/test_app.py`** (updated) — expanded from 1 test to 7 tests covering `/health`, `POST /parse` (JSON, file upload, empty/missing payload), `GET /`, and `POST /` (file upload, raw form submission, empty form error).

---

## Project Structure

```text
.
├── .env
├── .gitignore
├── README.md
├── requirements.txt
├── run.py
├── app/
│   ├── __init__.py
│   ├── logger.py
│   ├── parser/
│   │   ├── __init__.py
│   │   ├── email_parser.py
│   │   ├── headers.py
│   │   ├── mime.py
│   │   ├── models.py
│   │   └── received.py
│   ├── static/
│   │   ├── css/
│   │   │   ├── particle-text.css
│   │   │   ├── staggered-menu.css
│   │   │   └── style.css
│   │   └── js/
│   │       ├── app.js
│   │       ├── gradient-ascii.js
│   │       ├── particle-text.js
│   │       └── staggered-menu.js
│   └── templates/
│       ├── base.html
│       ├── index.html
│       ├── landing.html
│       └── workbench.html
├── logs/
│   └── phishtriage.log
└── tests/
    ├── __init__.py
    ├── test_app.py
    └── test_parser.py
```

## Running & Verifying

### Setup (Python 3.12 Required)
```bash
python3.12 -m venv venv
./venv/bin/pip install -r requirements.txt
```
> **Note:** Use Python `3.12` (tested on `3.12.16`) so `yara-python==4.5.4` installs from the prebuilt `cp312` wheel alongside `PyYAML==6.0.5`.

### Start the Web UI & Backend
```bash
./venv/bin/python run.py
```
Open `http://localhost:5000/` in your browser (Module 09 workbench is at `/rules`; Module 10 IOC Intelligence workbench is at `/iocs`).

### Run the Test Suite
```bash
./venv/bin/pytest -v
```
All **271 tests** across Modules 01–10 (`tests/test_*.py`) are included in the suite (34 new Module 10 tests + 237 inherited Modules 01–09 tests).
