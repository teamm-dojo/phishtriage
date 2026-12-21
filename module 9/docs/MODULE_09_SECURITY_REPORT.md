# PhishTriage — Module 09 Security Report

## Security Controls Matrix

| Control | Implementation | Verification |
| --- | --- | --- |
| Safe YAML parsing | `_SafeUniqueKeyLoader(yaml.SafeLoader)` in `app/detection/rule_validator.py` | `test_reject_unsafe_yaml_constructor` PASSED |
| Duplicate mapping key rejection | Custom `_construct_unique_mapping()` constructor | `test_reject_duplicate_mapping_keys` PASSED |
| YAML alias bomb / DoS guard | Pre-parse event stream caps (`max_yaml_aliases=20`, `max_yaml_events=5000`, `max_nesting_depth`) | `test_reject_excessive_yaml_aliases`, `test_reject_excessive_yaml_nesting` PASSED |
| File size & rule count limits | `max_rule_file_bytes=256 KB`, `max_rules_total=200` | `test_reject_oversized_rule_file`, `test_reject_excessive_rule_count` PASSED |
| Strict schema & evidence allowlist | `REQUIRED_RULE_KEYS`, `APPROVED_EVIDENCE_PATHS`, weight bounds `[0, 30]`, version & MITRE regex | `test_reject_invalid_*` in `tests/test_rule_loader.py` PASSED |
| Operator allowlisting (no eval/exec) | Explicit `_OPERATOR_DISPATCH` dict; AST test confirms zero calls to `eval`/`exec`/`compile`/`__import__` | `test_no_eval_exec_in_rule_engine_sources` PASSED |
| Directory containment & symlink rejection | `os.path.realpath()` + `os.path.commonpath()`, `followlinks=False`, explicit `..` & `\x00` checks | `test_reject_rule_directory_*`, `test_reject_symlinked_*` PASSED |
| Same-attachment correlation integrity | `correlate_on: attachment` binds M07 & M08 signals by SHA-256 / target identity | `test_comp_003_positive_and_negative_same_attachment` PASSED |
| No arbitrary rule uploads / path params | `rules_bp` rejects `rule`, `rule_yaml`, `rule_path`, `rules_dir`, `expression`, `eval`, etc. (`400`) | `test_evaluate_rules_rejects_forbidden_and_invalid_inputs` PASSED |
| Bounded evidence & URL defanging | `max_evidence_length=256` + `defang_text()` | `test_evidence_bounding_and_url_defanging` PASSED |
| Bounded evaluation time | Monotonic deadline `max_evaluation_seconds=5.0` | `test_evaluation_time_budget_skips_remaining_rules` PASSED |
| Offline execution (zero network) | Monkeypatched `socket.create_connection` fails if invoked | `test_rule_evaluation_makes_no_network_calls_or_subprocess_execution` PASSED |
| Zero attachment execution / disk writes | Monkeypatched `subprocess.Popen`/`run` + `tmp_path` filesystem snapshot | `test_rule_engine_does_not_write_attachments_to_disk` PASSED |
| Parameterized SQLite & dedup | Parameterized `?` queries + `finding_id` deduplication in `save_rule_findings()` | `test_sqlite_persistence_and_idempotent_duplicate_prevention` PASSED |
| XSS-safe frontend rendering | Only `createElement`, `textContent`, `replaceChildren` in `rules.js` & `cases.js` | `test_rules_frontend_uses_safe_dom_rendering` + `node --check` PASSED |

## Known Security Limitations

- Local single-analyst workbench: no user authentication/RBAC yet (inherited from Module 03).
- Authentication rules evaluate **reported** headers only (`independent_verification=False`) in offline mode; forged `Authentication-Results` headers can still mislead unless flagged by `AUTH_005` / `COMP_001`.
- SQLite does not persist raw attachment bytes; historical case re-evaluation cannot rescan attachment payloads.
- Concurrency note on idempotent persistence: `CaseRepository.save_rule_findings()` performs its deduplication `SELECT` of existing `evidence.finding_id` values before entering `with transaction(self._conn):` (`BEGIN IMMEDIATE`), and the inherited v1 `findings` schema has no database-level unique constraint on `finding_id`. Repeated sequential evaluations are idempotent, whereas simultaneous concurrent writers for the same `case_id` could race in the check-then-insert window.
- Visual browser QA was not executed in this headless CLI environment (`NOT TESTED`).
