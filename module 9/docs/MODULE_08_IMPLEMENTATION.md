# PhishTriage — Module 08 Implementation Guide: YARA Detection Engine

## Overview

Module 08 implements a genuine, native **`yara-python` (`4.5.4`)** detection engine that scans email content and decoded attachments **strictly offline and in memory**. It reuses Module 02 (`parse_email`), Module 03 (`CaseRepository` SQLite `findings` table without schema migrations), Module 04 (`IngestionService`), and Module 07 (`extract_raw_attachments_from_email`).

## Source Baseline

- **Source directory:** `module 7/`
- **Source Git commit:** `1a2c9adb580ca4ef016c4fb1ddecdfb6d97857e8` (`main`, `origin/main`)
- **Repository:** `https://github.com/teamm-dojo/phishtriage.git`
- **New cumulative directory:** `module 8/` (contains Modules 01–08; independently runnable)
- **Previous snapshots:** `module 3/` through `module 7/` left completely unmodified.

## Native YARA Dependency & Environment Compatibility

- **Pinned dependency (`requirements.txt`):** `yara-python==4.5.4`
- **Verified runtime:** Python `3.12.16` (prebuilt `yara_python-4.5.4-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl` wheel)
- **Compatibility note:** On this host, system Python `3.14.9` had no prebuilt `yara-python` wheel and compiling from source failed against system OpenSSL `4.1.0` (`ASN1_STRING` opaque struct error in `yara/libyara/modules/pe/authenticode-parser/authenticode.c`). Using Python `3.12.16` installs the official binary wheel cleanly.
- **Graceful degradation:** If `yara-python` is not importable, the engine reports `yara_available: false`, `backend: "unavailable"`, and explicit `status: "UNAVAILABLE"` (never `NO_MATCH`), while the rest of PhishTriage continues operating normally.

## Architecture

```text
module 8/
  app/
    detection/
      __init__.py        # Public package exports
      exceptions.py      # YaraDetectionError hierarchy with file/line metadata
      yara_models.py     # Typed dataclasses, limits, statuses, Module 09 signal export
      yara_loader.py     # Containment-hardened rule discovery, validation, compilation
      yara_engine.py     # Reusable timeout-bounded in-memory YaraEngine
    yara_api.py          # Flask blueprint (/api/yara/rules, /api/yara/scan)
    templates/yara.html  # Dedicated YARA Detection UI page (/yara)
    static/js/yara.js    # Safe DOM client (createElement/textContent, zero innerHTML)
  rules/yara/
    headers/header_suspicious.yar
    body/body_phishing_text.yar
    body/body_phishing_html.yar
    attachments/attachment_suspicious.yar
    attachments/raw_email_markers.yar
  tests/
    test_yara_engine.py
    test_yara_rules.py
    test_yara_security.py
    test_yara_api.py
    test_yara_integration.py
```

## Scan Targets & Status Model

- **Targets:** `headers`, `body_text`, `body_html`, `attachment`, `raw_email`
- **Explicit statuses:** `MATCHED`, `NO_MATCH`, `TIMEOUT`, `SKIPPED`, `ERROR`, `UNAVAILABLE`
  - Empty buffers, missing bytes (e.g., stored cases without persisted attachment bytes), oversized inputs, and excess attachments report `SKIPPED` — never `NO_MATCH`.
  - Per-scan timeouts and exhausted overall budgets report `TIMEOUT` — never `NO_MATCH`.
  - Missing `yara-python` reports `UNAVAILABLE` — never `NO_MATCH`.

## Configuration (`.env.example`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `PHISHTRIAGE_YARA_RULES_DIR` | `rules/yara` | Bundled local YARA rules directory (contained) |
| `PHISHTRIAGE_YARA_SCAN_TIMEOUT` | `5` | Native YARA timeout per target scan (seconds) |
| `PHISHTRIAGE_YARA_MAX_INPUT_BYTES` | `5242880` | Max input buffer size per scan (5 MB) |
| `PHISHTRIAGE_YARA_MAX_ATTACHMENTS` | `20` | Max attachments scanned per email |
| `PHISHTRIAGE_YARA_TOTAL_BUDGET_SECONDS` | `15` | Overall time budget across targets in one scan |
| `PHISHTRIAGE_YARA_MAX_EVIDENCE_BYTES` | `64` | Max printable evidence snippet bytes per hit |
| `PHISHTRIAGE_YARA_MAX_STRINGS_PER_MATCH` | `10` | Max string identifiers returned per rule match |
| `PHISHTRIAGE_YARA_MAX_OFFSETS_PER_STRING` | `5` | Max offsets returned per matched string |

## API Endpoints & UI Routes

- `GET /yara` — Dedicated YARA Detection workbench page (supports `?case_id=<id>`).
- `GET /api/yara/rules` — Read-only rule inventory (availability, backend, version, rule count, namespaces, rule metadata).
- `POST /api/yara/scan` — Accepts multipart `attachment` or `file`, JSON `raw_email`, JSON `content_base64` (with optional `filename`, `target_type`), form `raw_email`, or raw RFC 5322 body. Rejects arbitrary rule uploads or filesystem path arguments.
- `GET /api/cases/<case_id>/yara` — Scans stored case metadata via the app's compiled engine (marking unpersisted attachment bytes `SKIPPED`) and returns persisted `yara_engine` findings.

## Integration with Previous Modules & Module 09 Readiness

- **Module 02:** Reuses `parse_email()` to extract headers, plain-text body, and HTML body.
- **Module 03:** Persists rule matches into the existing `findings` table under `source_module = "yara_engine"` with zero schema migrations.
- **Module 04:** Runs during `IngestionService` for EML uploads, raw emails, MBOX batches, and synthetic samples, populating `yara_scan`.
- **Module 07:** Reuses `extract_raw_attachments_from_email()` for strictly in-memory decoded attachment bytes.
- **Module 09 Readiness:** `YaraScanReport.to_finding_signals()` and `YaraMatchResult.to_dict()` expose deterministic, JSON-ready finding payloads (rule ID, namespace, version, tags, severity, target type/filename/SHA-256, bounded string IDs/offsets/evidence, analyst explanation) ready for consumption by the future Module 09 Rule Engine. Module 09 is **not** implemented in this session.
