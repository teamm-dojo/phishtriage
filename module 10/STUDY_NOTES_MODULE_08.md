# PhishTriage Study Notes — Module 08 (YARA Detection Engine)

These notes explain how the native **`yara-python`** engine, hardened rule loader, defensive rule library, explicit status model, and Module 02/03/04/07 integrations work in **Module 08**.

---

## 1. Big Picture: Offline, In-Memory Native YARA

Module 08 integrates genuine **`yara-python==4.5.4`** (`libyara`) — not a Python regex imitation. Compiled rules are built **once** during Flask `create_app()` and reused across requests:

```text
app/__init__.py (create_app)
  └── YaraEngine(config=YaraConfig(...))
        └── yara_loader.load_and_compile_rules()
              ├── validates approved root & rejects symlinks/traversal
              ├── blocks `include` directives & parses/validates metadata
              ├── checks duplicate rule IDs per namespace
              └── yara.compile(sources=..., includes=False) per scan_target
```

At scan time:
- **Headers, Plain Text, HTML:** extracted via Module 02 (`parse_email()`).
- **Decoded Attachments:** extracted strictly in memory via Module 07 (`extract_raw_attachments_from_email()`).
- **Raw Email:** scanned directly as RFC 5322 `bytes`.
- **Safety flags:** `analysis_mode="offline"`, `executed=False`, `written_to_disk=False`.

---

## 2. Why Python 3.12.16 Instead of 3.14.9

- On this machine, system **Python 3.14.9** has no prebuilt `yara-python==4.5.4` wheel.
- Compiling from source fails because system **OpenSSL 4.1.0** makes `ASN1_STRING` an opaque type, breaking `libyara`'s `pe/authenticode-parser/authenticode.c`.
- **Python 3.12.16** installs the official binary wheel `yara_python-4.5.4-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl` cleanly with full native `TimeoutError` support.

---

## 3. Hardened Rule Loading (`app/detection/yara_loader.py`)

1. **Path containment:** `os.path.realpath()` + `os.path.commonpath()` guarantees the target rules dir stays inside the approved local `rules/yara/` root. Explicit `..` segments, empty paths, and null bytes raise `YaraPathError`.
2. **Symlink rejection:** Both the root dir, every walked subdirectory, and every rule file are checked with `is_symlink()` and walked with `followlinks=False`.
3. **No external includes:** Comments are stripped preserving line numbers, `include "..."` directives are rejected before compile, **and** `yara.compile(..., includes=False)` enforces it inside `libyara`.
4. **Metadata & duplicate checks:** Every bundled rule must define `description`, `author`, `severity`, `scan_target`, `version`, and `explanation`. Duplicate `(namespace, rule_id)` pairs or mixing multiple `scan_target` values in one file raise `YaraCompileError`.
5. **Actionable compiler errors:** `yara.SyntaxError` output is parsed into `(filename, line_number, detail)`.

### YARA Regex Gotchas Encountered
- YARA's regex syntax does **not** support PCRE non-capturing groups `(?:...)` → use `(...)`.
- YARA's regex syntax does **not** support `/m` (multiline flag) → use `/i` with `(^|\n)`.

---

## 4. Timeout, Limits & Bounded Evidence (`app/detection/yara_engine.py`)

| Control | Default | Behavior When Hit |
| --- | --- | --- |
| `scan_timeout_seconds` | `5 s` | Native `rules.match(..., timeout=5)` raises `yara.TimeoutError` → status `TIMEOUT` |
| `total_budget_seconds` | `15 s` | Shared `deadline` skips remaining targets as `TIMEOUT` |
| `max_input_bytes` | `5 MB` | Oversized target reported as `SKIPPED` |
| `max_attachments` | `20` | Excess attachments reported as `SKIPPED` |
| `max_evidence_bytes` | `64 B` | Non-printable bytes escaped `\xNN`, truncated with `...` and `truncated=True` |
| `max_strings_per_match` | `10` | Truncated with warning |
| `max_offsets_per_string` | `5` | Truncated with warning |

### Explicit Status Rule
Never return `NO_MATCH` for a scan that did not run or failed:
- `MATCHED` · `NO_MATCH` · `TIMEOUT` · `SKIPPED` · `ERROR` · `UNAVAILABLE`

---

## 5. Bundled Rule Library (`23` rules across `5` files)

- **`headers/header_suspicious.yar` (4):** `PT_HDR_ReplyTo_Suspicious_Pattern`, `PT_HDR_Auth_Failure_Indicators`, `PT_HDR_Suspicious_Mailer_Agent`, `PT_HDR_Synthetic_Spoof_Marker`
- **`body/body_phishing_text.yar` (5):** `PT_BODY_Credential_Harvest_Request`, `PT_BODY_Urgent_Account_Verification`, `PT_BODY_Suspicious_Payment_Request`, `PT_BODY_BEC_Executive_Lure`, `PT_BODY_Synthetic_Phish_Marker`
- **`body/body_phishing_html.yar` (4):** `PT_HTML_Password_Form_Suspicious`, `PT_HTML_Obfuscated_Script_Indicators`, `PT_HTML_Suspicious_Embedded_Content`, `PT_HTML_Synthetic_Lure_Marker`
- **`attachments/attachment_suspicious.yar` (8):** `PT_ATT_PE_Executable_Signature`, `PT_ATT_ELF_Executable_Signature`, `PT_ATT_Script_Suspicious_Patterns`, `PT_ATT_Document_Macro_Indicators`, `PT_ATT_PDF_Active_Content`, `PT_ATT_Embedded_Command_Strings`, `PT_ATT_HTML_Credential_Form`, `PT_ATT_Synthetic_Test_Marker`
- **`attachments/raw_email_markers.yar` (2):** `PT_RAW_Double_Extension_Attachment_Header`, `PT_RAW_Synthetic_Threat_Marker`

All rules use harmless synthetic markers (`PHISHTRIAGE_*`) and avoid overly broad single-word triggers (**0 false positives** on all benign and harmless attachment samples).

---

## 6. Integration, Persistence & Module 09 Readiness

- **SQLite (Module 03):** Zero schema migrations! Matches persist into the existing `findings` table with `source_module="yara_engine"` via `YaraScanReport.to_finding_signals()`.
- **Stored cases:** Because SQLite doesn't store raw attachment bytes, `GET /api/cases/<id>/yara` explicitly reports stored attachment targets as `SKIPPED` alongside the persisted `yara_engine` findings captured during live ingestion.
- **Ingestion (Module 04):** EML, raw, MBOX, and synthetic samples all run `yara_engine.scan_email(...)` and populate `IngestedMessageResult.yara_scan`.
- **API & UI:** `GET /api/yara/rules`, `POST /api/yara/scan`, `GET /api/cases/<id>/yara`, and `GET /yara` (safe DOM only — zero `innerHTML`).
- **Key numbers:** `148 passed` (`123` baseline + `25` new), **`91%` coverage** on Module 08 code.
