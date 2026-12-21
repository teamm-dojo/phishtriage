# PhishTriage — College Presentation Deck
### Module 08: Native YARA Detection Engine

---

## Slide 1: Title Slide

- **Project:** **PhishTriage** — Phishing Email Header & Attachment Triage Workbench
- **Stage:** **Module 08 — YARA Detection Engine**
- **Tech Stack:** Python `3.12.16`, Flask `3.0.2`, SQLite, native **`yara-python==4.5.4`**, Vanilla JS (safe DOM), Pytest + Coverage
- **Core Rule:** **Real native `libyara` scanning — offline, in-memory, timeout-bounded, zero execution**

**Speaker Notes:**
Introduce Module 08 as the pattern-matching detection layer built cleanly on top of Modules 01–07. Emphasize that we use the genuine `yara-python==4.5.4` C library (not a regex imitation), compiled once at startup and run strictly in memory against headers, plain-text body, HTML body, raw RFC 5322 bytes, and decoded attachment bytes.

---

## Slide 2: Why Module 08 Was Needed

- Modules 05–07 extract structured signals (auth, URLs, file structure/magic), but analysts also need **signature-based pattern matching** across raw and decoded content:
  - **Headers:** Reply-To redirections, failed `Authentication-Results`, suspicious bulk mailers.
  - **Plain-text body:** Credential-harvest phrasing, urgent account lockouts, wire/bank changes, BEC executive-favor lures.
  - **HTML body:** Embedded password `<form>` tags, obfuscated `<script>` (`atob`/`eval`/`fromCharCode`), hidden frames/meta refreshes.
  - **Attachments:** PE (`MZ`) & ELF headers, PowerShell/WScript automation, Office macro containers/DDE, PDF active tokens, HTML credential lures.
- **Goal:** Provide explainable, bounded, timeout-protected YARA detections ready for the **Module 09 Rule Engine**.

**Speaker Notes:**
Highlight that every rule combines multiple indicators (rather than single generic words) so ordinary business emails do not trigger false positives.

---

## Slide 3: Progression (Module 07 → Module 08)

| Aspect | After Module 07 | After Module 08 |
| --- | --- | --- |
| Pattern Detection | Heuristic checks only | Native **`yara-python==4.5.4`** engine (`app/detection/`) |
| Rule Library | None | **23 original defensive rules** across 5 scan targets |
| Persistence | Parser, Auth, URL, Attachment findings | + `source_module="yara_engine"` findings (no DB migration) |
| REST API & UI | Up to `/attachments` | + `GET /api/yara/rules`, `POST /api/yara/scan`, `GET /api/cases/<id>/yara`, `GET /yara` |
| Failure Semantics | N/A | Explicit `MATCHED`, `NO_MATCH`, `TIMEOUT`, `SKIPPED`, `ERROR`, `UNAVAILABLE` |
| Automated Tests | 123 passed | **148 passed** (+25 new, **91% coverage** on Module 08 code) |

**Speaker Notes:**
Point out the strict cumulative discipline: `module 8/` is a standalone snapshot copied from `module 7/` (commit `1a2c9adb`), leaving all earlier module folders untouched.

---

## Slide 4: Architecture Overview

```text
  EML / Raw Email / MBOX / Synthetic Sample / Standalone Attachment
                              │
             ┌────────────────┴────────────────┐
             ▼                                 ▼
   Module 02 parse_email()      Module 07 extract_raw_attachments_from_email()
   (headers, text, html)        (decoded attachment bytes — in memory only)
             └────────────────┬────────────────┘
                              ▼
             app/detection/yara_engine.py (YaraEngine)
              ├── Uses precompiled bundles from yara_loader.py (includes=False)
              ├── 5s native timeout · 15s total budget · 5 MB cap · max 20 attachments
              └── Bounded printable evidence (64 B, 10 strings, 5 offsets)
                              │
             ┌────────────────┴────────────────┐
             ▼                                 ▼
   /api/yara/* & /yara UI         Module 03 SQLite findings
   (read-only rule inventory)     (source_module="yara_engine" → Module 09 ready)
```

**Speaker Notes:**
Explain that rules are compiled once during `create_app()` and stored in `app.extensions["phishtriage_yara_engine"]`, so incoming HTTP requests reuse compiled `yara.Rules` objects with sub-2ms typical scan latency.

---

## Slide 5: Hardened Rule Loader & Library (`yara_loader.py` & `rules/yara/`)

- **Security & Validation Controls:**
  - Resolves and checks approved root with `os.path.realpath` + `os.path.commonpath`.
  - Rejects `..` path traversal, empty/null paths, symlinked directories, and symlinked `.yar`/`.yara` files (`os.walk(..., followlinks=False)`).
  - Pre-scans stripped source to block `include` directives **and** compiles with `includes=False`.
  - Detects duplicate rule identifiers per namespace and validates all required metadata (`description`, `author`, `severity`, `scan_target`, `version`, `explanation`).
  - Reports exact **filename and line number** on syntax errors (`YaraCompileError`).
- **23 Bundled Defensive Rules:**
  - `headers` (4) · `body_text` (5) · `body_html` (4) · `attachment` (8) · `raw_email` (2)
  - All harmless synthetic markers (`PHISHTRIAGE_*`) — zero real malware.

**Speaker Notes:**
Share the real-world debugging catch: YARA's regex engine rejects PCRE non-capturing groups `(?:...)` and `/m` flags — our own loader immediately surfaced the exact filename and line number (`attachments/attachment_suspicious.yar (line 145)`), proving the error reporting works!

---

## Slide 6: Native Compatibility & Explicit Status Model

- **Environment Discovery:**
  - System Python `3.14.9` failed building `yara-python==4.5.4` from source against OpenSSL `4.1.0` (`ASN1_STRING` opaque typedef in `authenticode.c`).
  - Recreating the venv on **Python `3.12.16`** installed the official prebuilt `manylinux` wheel cleanly.
- **Explicit Status Guarantees (Never Misleading `NO_MATCH`):**
  - `MATCHED` — one or more rules hit.
  - `NO_MATCH` — target was genuinely scanned and nothing matched.
  - `TIMEOUT` — native `yara.TimeoutError` (5s) or overall 15s budget exhausted.
  - `SKIPPED` — empty buffer, missing bytes (e.g., stored case attachments), oversized (>5 MB), or >20 attachments.
  - `ERROR` — controlled exception on one target while remaining targets continue scanning.
  - `UNAVAILABLE` — native `yara-python` missing; app stays up and degrades gracefully.

**Speaker Notes:**
Stress why distinguishing `SKIPPED`, `TIMEOUT`, `ERROR`, and `UNAVAILABLE` from `NO_MATCH` is critical in SOC triage: an unscanned attachment must never look "clean."

---

## Slide 7: API, UI & Security Verification

- **REST Endpoints & Dedicated UI:**
  - `GET /api/yara/rules` — read-only inventory (backend, version, rule count, metadata).
  - `POST /api/yara/scan` — scans email/attachment payloads; rejects `rule`, `rules`, `rule_source`, `rules_dir`, `rule_path`, `include` (`400`).
  - `GET /api/cases/<id>/yara` — returns scan report (`SKIPPED` for unpersisted attachment bytes) + persisted `yara_engine` findings.
  - `GET /yara` & `/cases` integration — built with `createElement`/`textContent` (**zero `innerHTML`**).
- **Tested Security Controls:**
  - Offline (`socket` blocked), zero execution (`subprocess` blocked), zero disk writes (`open` write-mode guard), symlink/traversal/include rejection, real native timeout test, bounded evidence, and sanitized errors without stack traces.

**Speaker Notes:**
Point out the difference between `yara.js`/`cases.js` (zero `innerHTML` enforced automatically by `test_frontend_js_avoids_unsafe_inner_html`) and any raw template injection risk.

---

## Slide 8: Test Results, Live Validation & Module 09 Readiness

- **Automated Testing:**
  - Baseline (M07): `123 passed`
  - Final (M08): **`148 passed in 8.10s`** (exit `0`)
  - Measured coverage on new Module 08 code: **`91%`** (`yara_models` 98%, `yara_loader` 91%, `yara_engine` 89%, `yara_api` 88%)
- **Live Runtime Validation (`run.py` on port `5088`, temp DB):**
  - All 9 routes returned HTTP `200`; benign sample → `NO_MATCH`; suspicious sample + double-ext PE fixture → `MATCHED` (6 rules, `executed=False`, `written_to_disk=False`, temp dir unchanged); case persistence → 6 findings saved, stored attachment re-scan → `SKIPPED`.
  - Visual browser QA: **NOT TESTED** in headless terminal session.
- **Module 09 Readiness:**
  - `YaraScanReport.to_finding_signals()` emits deterministic JSON payloads ready for the future Module 09 Rule Engine.
