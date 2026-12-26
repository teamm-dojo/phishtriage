# College Presentation & Viva Q&A — PhishTriage (Module 08)

Likely faculty, evaluator, and viva questions for **Module 08 — Native YARA Detection Engine**, with concise answers grounded in the actual implementation and test evidence.

---

## 1. Native YARA vs. Regex Imitation

**Q1. Is this genuine YARA or a Python regex imitation?**
> It is genuine native **`yara-python==4.5.4`** (`libyara`, `YARA_VERSION: 4.5.4`). Rules are compiled with `yara.compile(..., includes=False)` and executed via `compiled.match(data=raw, timeout=effective_timeout)`. We even verify native `yara.TimeoutError` behavior against a backtracking regex in `test_native_timeout_and_overall_budget_enforcement`.

**Q2. Why did you use Python 3.12.16 instead of the system Python 3.14.9?**
> System Python `3.14.9` has no prebuilt `yara-python==4.5.4` wheel, and compiling from source fails against system OpenSSL `4.1.0` due to the opaque `ASN1_STRING` struct in `libyara`'s `authenticode.c`. Python `3.12.16` installs the official prebuilt `manylinux` wheel cleanly.

**Q3. What happens if `yara-python` is NOT installed in an environment?**
> The app continues running normally without crashing. `is_yara_available()` returns `False`, `backend` reports `"unavailable"`, and every scan/inventory call explicitly returns `status="UNAVAILABLE"` — never `NO_MATCH`.

---

## 2. Rule Security & Validation

**Q4. How do you stop attackers from loading arbitrary rules or escaping the rules directory?**
> Three layers: (1) `POST /api/yara/scan` explicitly rejects `rule`, `rules`, `rule_source`, `rules_dir`, `rule_path`, and `include` fields with HTTP `400`; (2) `yara_loader.py` validates directories with `os.path.realpath()` + `os.path.commonpath()`, blocks `..` traversal, and rejects symlinked directories and files (`followlinks=False`); (3) external `include` directives are blocked both by source pre-scan and by `yara.compile(..., includes=False)`.

**Q5. How do you prevent duplicate or broken rules from being silently ignored?**
> Every `.yar`/`.yara` file is loaded in deterministic sorted order. `compile_rule_sources()` enforces required metadata (`description`, `author`, `severity`, `scan_target`, `version`, `explanation`), rejects duplicate `(namespace, rule_id)` identifiers, rejects mixing multiple `scan_target` values in one file, and raises `YaraCompileError` containing the exact filename and line number on any syntax error.

**Q6. How do you minimize false positives in your YARA rules?**
> Most rules require **combined indicators** (e.g., credential wording *and* action/urgency terms; `<form>` *and* `type="password"`; `%PDF-` at offset 0 *and* active tokens). All 4 benign emails and both harmless attachment fixtures return `NO_MATCH` (0 false positives) in `test_benign_samples_produce_no_false_positives`.

---

## 3. Timeouts, Limits & Evidence Safety

**Q7. How is the 5-second timeout enforced across multi-attachment emails?**
> Every target scan receives a capped native timeout (`DEFAULT_SCAN_TIMEOUT_SECONDS = 5`), AND `scan_email()` shares a monotonic `deadline = time.monotonic() + 15.0`. If the overall budget runs out, remaining targets immediately return `TIMEOUT` without calling `match()`.

**Q8. Why is returning `SKIPPED` or `TIMEOUT` instead of `NO_MATCH` so important?**
> In SOC triage, `NO_MATCH` means "scanned and clean." Returning `NO_MATCH` for an empty file, oversized file (>5 MB), unpersisted stored attachment, timed-out scan, or missing YARA dependency would hide blind spots and create false confidence.

**Q9. How do you prevent a malicious match from dumping megabytes of binary data into JSON or the UI?**
> `_format_safe_evidence()` escapes non-printable bytes as `\xNN`, truncates each snippet to `64` bytes with `truncated=True`, and `_build_matches()` caps results to `10` string IDs per match and `5` offsets per string.

---

## 4. Offline Security & Zero Execution

**Q10. How did you prove Module 08 stays offline, never executes attachments, and never writes decoded bytes to disk?**
> `test_offline_zero_network_zero_subprocess_zero_disk_writes` monkeypatches `socket.create_connection`, `socket.socket.connect`, `subprocess.Popen`, `subprocess.run`, and `builtins.open` (any write mode outside `logs/`) to fail immediately during a full email + PE attachment scan, and asserts the temp directory contents are unchanged. Live runtime testing confirmed the same (`executed=False`, `written_to_disk=False`).

**Q11. How do you prevent XSS when rendering matched evidence in the browser?**
> Both `app/static/js/yara.js` and `app/static/js/cases.js` build every table row and badge strictly with `document.createElement` / `UI.makeEl` and `textContent`. `test_frontend_js_avoids_unsafe_inner_html` asserts neither file contains `.innerHTML` or `document.write(`.

---

## 5. Integration, Testing & Module 09

**Q12. Did Module 08 require a SQLite database schema migration?**
> No. YARA matches are exported via `YaraScanReport.to_finding_signals()` and persisted in the existing Module 03 `findings` table under `source_module="yara_engine"`.

**Q13. Why does `GET /api/cases/<id>/yara` show attachment targets as `SKIPPED`?**
> Because Module 03 intentionally does not persist raw attachment binaries in SQLite. Deep in-memory YARA scanning runs during live ingestion/case creation and saves the `yara_engine` findings, while later re-scans of stored metadata explicitly mark unavailable attachment bytes as `SKIPPED`.

**Q14. What are your final test count, coverage, and Module 09 readiness?**
> **`148 passed in 8.10s`** (123 Modules 01–07 regression + 25 new Module 08 tests) with **`91%` coverage** on new Module 08 code (`app/detection/` and `app/yara_api.py`). `YaraScanReport.to_finding_signals()` provides a stable, JSON-ready contract for the future Module 09 Rule Engine.
