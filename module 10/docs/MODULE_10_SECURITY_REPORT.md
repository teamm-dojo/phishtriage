# Module 10 Security Report

## Verified Security Controls

| Control | Implementation | Verification Evidence |
| --- | --- | --- |
| Offline-only operation | No HTTP clients, no DNS calls, remote URL imports rejected | `test_no_outbound_network_activity_during_ioc_workflow` blocks `socket.create_connection` & `socket.getaddrinfo` — PASSED |
| Safe URL parsing & scheme rejection | `urlsplit`, allows `http`/`https` only; rejects `javascript:`, `data:`, `vbscript:`, `file:`, `ftp:`, etc. | `test_url_normalization_query_preservation_and_redaction` — PASSED |
| Credential & sensitive token redaction | Strips `user:pass@` and masks sensitive query values (`token`, `password`, `api_key`, etc.) in display values | `test_ioc_normalizer.py` & `test_ioc_security.py` — PASSED |
| Defanged presentation | Reuses `app.urls.defanger` + `defang_email`; zero clickable URLs in UI | `test_ioc_normalizer.py`, `test_ioc_api.py`, `ioc.js` inspection — PASSED |
| SQL injection prevention | Parameterized SQL, escaped LIKE wildcards, allowlisted `sort_by`/`sort_dir` | `test_sql_injection_attempts_in_search_and_sort` — PASSED |
| Path traversal & symlink prevention | `validate_feed_path` checks base dir containment, `is_symlink()`, `lstat`, and rejects remote URLs | `test_path_traversal_symlink_and_remote_url_blocked` — PASSED |
| Bounded feed parsing | Max file size (5 MB), max record count (10,000), max JSON depth (6), allowed extensions (`.json`, `.csv`) | `test_feed_validation_errors_and_limits` — PASSED |
| Transactional feed imports | `strict` rolls back entire feed on invalid record; `partial` explicitly skips invalid rows and reports errors | `test_strict_rollback_vs_partial_import_and_duplicates` — PASSED |
| Concurrency-safe deduplication | `BEGIN IMMEDIATE` + `finding_identities` PK + `ioc_registry` UNIQUE + `ioc_case_links` PK + `ioc_occurrences` PK + busy retry | `test_concurrent_rule_findings_and_ioc_writers` (6 threads) & live runtime check (4 threads) — PASSED |
| CSV formula injection neutralization | `sanitize_csv_cell` prefixes `=`, `+`, `-`, `@`, `\t`, `\r`, `\n` with `'` | `test_csv_formula_injection_neutralized` — PASSED |
| XSS prevention (frontend) | `ioc.js` uses `createElement`, `textContent`, `replaceChildren` only; zero `innerHTML`/`outerHTML`/`eval` | `test_frontend_js_uses_safe_dom_only` — PASSED |
| No attachment execution or disk writes | Reuses in-memory Module 07/08 outputs; zero subprocess execution | Inherited Module 07/08 tests + Module 10 integration tests — PASSED |

## Residual Risk / Deployment Notice

- PhishTriage has no user authentication layer yet (local offline triage workbench model). Do not expose mutation endpoints (`/api/iocs/feeds/import`, `/api/iocs/index-cases`, `/api/iocs/extract`) directly to untrusted networks.
- Visual interactive browser QA was **NOT TESTED** in this headless terminal environment; DOM safety and JavaScript syntax were verified via static tests and `node --check`.
