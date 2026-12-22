# PhishTriage — Module 08 Security Report

## Summary of Security Controls & Verification

| Control | Implementation | Verification Evidence | Status |
| --- | --- | --- | --- |
| Offline execution | Zero outbound requests or DNS lookups in `app/detection/` | `test_offline_zero_network_zero_subprocess_zero_disk_writes` monkeypatches `socket.create_connection` and `socket.socket.connect` to fail | PASSED |
| In-memory attachment scanning | Reuses `extract_raw_attachments_from_email()` returning `bytes`; passes directly to `rules.match(data=raw)` | Filesystem snapshot + `builtins.open` write-mode guard confirms zero disk writes during scanning; live runtime check confirmed identical temp dir entries | PASSED |
| Zero attachment execution | Never imports or invokes `subprocess`, `os.system`, or viewers | `subprocess.Popen` and `subprocess.run` monkeypatched to fail in security test | PASSED |
| Rule directory containment | `os.path.realpath` + `os.path.commonpath` validation against approved local root; rejects `..` traversal and empty/null paths | `test_rule_path_traversal_and_escape_rejected` | PASSED |
| Symlink rejection | Rejects symlinked approved root, rule subdirectories, and rule files via `is_symlink()` and `os.walk(..., followlinks=False)` | `test_symlinked_rule_file_and_directory_rejected` | PASSED |
| External includes disabled | Pre-scans stripped source to reject `include` directives AND calls `yara.compile(..., includes=False)` | `test_external_include_directive_rejected` | PASSED |
| Per-scan 5s native timeout | Default `scan_timeout_seconds=5` passed to native `rules.match(data=..., timeout=...)` | `test_native_timeout_and_overall_budget_enforcement` triggers real `yara.TimeoutError` | PASSED |
| Overall analysis time budget | Enforces `deadline = time.monotonic() + total_budget_seconds` (15s default); short-circuits remaining targets to `TIMEOUT` | `test_native_timeout_and_overall_budget_enforcement` | PASSED |
| Input & attachment limits | `max_input_bytes=5MB`, `max_attachments=20`; excess targets report `SKIPPED` | `test_no_match_empty_oversized_and_unavailable_attachment_bytes`, `test_engine_edge_cases_and_config_validation` | PASSED |
| Bounded evidence | Escapes non-printable bytes as `\xNN`, truncates previews to 64 bytes, caps 10 string IDs/match and 5 offsets/string | `test_bounded_evidence_and_json_serialization` | PASSED |
| No arbitrary rule upload/exec | `POST /api/yara/scan` explicitly rejects `rule`, `rules`, `rule_source`, `rules_dir`, `rule_path`, `include` with HTTP 400 | `test_api_blocks_arbitrary_rules_and_hides_stack_traces` | PASSED |
| XSS prevention | `app/static/js/yara.js` and `app/static/js/cases.js` use `createElement`/`textContent` exclusively | `test_frontend_js_avoids_unsafe_inner_html` asserts no `.innerHTML` or `document.write(` | PASSED |
| Parameterized persistence | Reuses Module 03 `CaseRepository` parameterized SQLite `INSERT INTO findings` | All Module 03 SQLi tests pass alongside Module 08 persistence tests | PASSED |
| Controlled error handling | Exceptions mapped to sanitized JSON errors / `ERROR` target status without stack traces | `test_graceful_unavailable_mode_and_error_continuation`, `test_api_blocks_arbitrary_rules_and_hides_stack_traces` | PASSED |

## Known Limitations

- Stored SQLite cases (Module 03) do not persist raw decoded attachment bytes; therefore `GET /api/cases/<id>/yara` reports unpersisted attachment targets as `SKIPPED` (while showing persisted `yara_engine` findings recorded during live ingestion).
- Authentication/RBAC is not yet implemented on API endpoints (consistent with Modules 01–07 local workbench scope).
- Host system Python `3.14.9` currently fails to compile `yara-python==4.5.4` from source against OpenSSL `4.1.0`; Python `3.12.16` with the prebuilt wheel is required.
