# College Presentation & Viva Q&A — PhishTriage (Module 09)

26 technical and project-evaluation questions grounded directly in the completed Module 09 implementation and verified test results.

---

### Architecture & Design

**Q1. What is the main purpose of Module 09?**
> Module 09 provides a deterministic, offline, explainable YAML detection rule engine that consumes structured evidence from Modules 02, 05, 06, 07, and 08 and outputs auditable findings with severity, weight, supporting evidence, trust level, verification status, and analyst explanations.

**Q2. How does Module 09 differ from Module 08 (YARA)?**
> Module 08 runs native `libyara` pattern matching against raw bytes and decoded sections. Module 09 evaluates declarative YAML rules over normalized structured evidence from all five upstream analyzers, enabling logical combinations and cross-module correlation.

**Q3. Did Module 09 replace or rebuild the native YARA engine?**
> No. All Module 08 files (`yara_engine.py`, `yara_loader.py`, `yara_models.py`) remain intact and are reused directly via `YaraScanReport.to_finding_signals()` and `YaraMatchResult.to_dict()`.

**Q4. Why keep Module 09 in a separate cumulative `module 9/` directory?**
> The project mandates self-contained cumulative snapshots per module so earlier milestones (`module 8/`, commit `4a538a5ffb041f9cb77b60e73c6293884be62432`) stay reproducible and untouched.

**Q5. Why use Python 3.12.16 instead of system Python 3.14?**
> System Python 3.14 fails compiling `yara-python==4.5.4` against OpenSSL 4.1.0. Python 3.12.16 uses the prebuilt `cp312` manylinux wheel cleanly alongside `PyYAML==6.0.5`.

---

### YAML Safety & Rule Loading

**Q6. Why did you choose YAML instead of JSON for detection rules?**
> YAML is the roadmap's canonical format — it is readable for SOC analysts maintaining detection logic, supports comments and multi-line explanations cleanly, and is parsed safely via `PyYAML==6.0.5`.

**Q7. How do you prevent arbitrary code execution via YAML deserialization?**
> `rule_validator.py` subclasses `yaml.SafeLoader` as `_SafeUniqueKeyLoader`, which rejects unsafe constructors such as `!!python/object/apply`. We also enforce zero `eval()`, `exec()`, `compile()`, or `__import__()` calls via an AST security test.

**Q8. How are duplicate YAML keys handled?**
> Standard PyYAML silently overwrites duplicate mapping keys. `_construct_unique_mapping()` raises a `ConstructorError` (wrapped as `RuleLoadError`) naming the duplicate key and line number.

**Q9. How do you protect against YAML alias bombs ("billion laughs") and deep nesting?**
> Before constructing Python objects, `safe_load_yaml_text()` iterates `yaml.parse()` events and aborts if alias count exceeds `20`, total events exceed `5000`, or container nesting exceeds the depth limit.

**Q10. How do you prevent path traversal and symlink attacks in rule loading?**
> `rule_loader.py` rejects `..` segments, null bytes, and symlinks (`is_symlink()` and `os.walk(..., followlinks=False)`), and verifies `os.path.commonpath()` stays inside the approved `rules/detection/` root.

**Q11. How do you catch typos or fabricated analyzer field names in rules?**
> Every condition `field` and `evidence` reference is validated against `APPROVED_EVIDENCE_PATHS` in `rule_validator.py` — in fact, during development it caught a missing `authentication.dkim.source_header` entry immediately.

**Q12. Can users upload custom YAML rules through the API?**
> No. `POST /api/rules/evaluate` explicitly rejects `rule`, `rules`, `rule_yaml`, `rule_source`, `rule_path`, `rules_dir`, `expression`, `eval`, `code`, `script`, and `include` with HTTP `400`.

---

### Evaluation Engine & Logic

**Q13. Which evaluation operators are supported and how are they dispatched?**
> Ten operators: `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `contains`, and `exists`, dispatched through an explicit dictionary (`_OPERATOR_DISPATCH`) with type validation.

**Q14. Why use Kleene 3-valued logic (`TRUE`, `FALSE`, `UNKNOWN`)?**
> In security triage, missing evidence must never silently become `FALSE` (benign). With 3-valued logic: in `all`, a definite `FALSE` gives `NOT_MATCHED`, while `TRUE + UNKNOWN` gives `INDETERMINATE`; in `any`, a definite `TRUE` gives `MATCHED`, while `FALSE + UNKNOWN` gives `INDETERMINATE`.

**Q15. How are `SKIPPED`, `TIMEOUT`, `ERROR`, and `UNAVAILABLE` YARA statuses handled?**
> They are never converted into `NO_MATCH`. `UNAVAILABLE` skips dependent rules (`SKIPPED`), while `TIMEOUT`, `SKIPPED`, and `ERROR` map target evidence to `None` so dependent rules evaluate to `INDETERMINATE`.

**Q16. Are skipped rules counted inside `rules_evaluated`?**
> No. `rules_evaluated = rules_matched + rules_not_matched + rules_indeterminate + rules_errored`. Disabled rules and rules lacking an available upstream analyzer are reported separately in `rules_skipped`.

**Q17. How do you prevent `COMP_003` from combining unrelated attachments?**
> `COMP_003` declares `correlate_on: attachment`. `RuleEngine._evaluate_per_attachment()` evaluates its conditions separately for each `AttachmentEvidenceContext`, matching Module 07 and Module 08 results by SHA-256 (or target ID/filename fallback). Both conditions must match the **same attachment**.

**Q18. How are finding IDs kept deterministic?**
> `stable_finding_id()` hashes the rule ID, rule version, affected target, and bounded supporting evidence JSON (sorted keys) with SHA-256 (`RF-<rule_id>-<hash[:24]>`). Timestamps and processing durations are intentionally excluded.

**Q19. What prevents a single long URL or payload from bloating findings?**
> `_bound_evidence_value()` defangs strings via `defang_text()` and truncates them at `max_evidence_length=256`, setting `truncated=True`.

---

### Integration, Persistence & Scope

**Q20. How does Module 09 avoid redundant YARA scanning during ingestion?**
> `IngestionService._process_single_message()` parses and scans once, passes the live analyzer objects to `RuleEngine.evaluate_email()`, and passes all results in `precomputed_analysis` into `CaseRepository.create_case()`. `test_ingestion_reuses_single_yara_scan_when_saving_case` proves `scan_email()` is called exactly **1** time.

**Q21. Did Module 09 require a SQLite schema migration?**
> No. Rule findings are persisted in the existing `findings` table under `source_module="rule_engine"` and `finding_type="rule_match"`.

**Q22. How does SQLite prevent duplicate rule findings on repeated evaluation?**
> `CaseRepository.save_rule_findings()` loads existing `finding_id` values for that `case_id` using parameterized SQL and skips any incoming finding whose `finding_id` already exists. Live validation confirmed `inserted=0, skipped_duplicates=8` on re-run.

**Q23. How are historical SQLite cases handled when raw attachment bytes are missing?**
> `GET /api/cases/<id>/rules` reuses persisted Module 08 `yara_engine` findings with explicit `provenance="mixed_with_persisted_findings"` and adds a warning so reused findings are never misrepresented as freshly executed scans.

**Q24. Why are single auth failures and single YARA matches rated `MEDIUM` instead of `HIGH`/`CRITICAL`?**
> A single reported SPF/DKIM/DMARC failure or single YARA match is an investigative lead, not proof of phishing or malware. Higher severities require strong standalone deception (e.g., anchor mismatch, macro, double extension) or multi-module corroboration (`COMP_001`–`COMP_003`).

**Q25. Why doesn't Module 09 calculate a final `risk_score` or `threat_class`?**
> Final risk scoring belongs to **Module 11**. Module 09 preserves `risk_score=None` and `threat_class=None` and attaches `overlap_note` warnings whenever matched rules share evidence fields so Module 11 can prevent double counting.

**Q26. How do you know the frontend is safe from XSS and what validation remains pending?**
> `rules.js` and `cases.js` build all dynamic DOM nodes via `createElement`, `textContent`, and `replaceChildren` (verified by `test_rules_frontend_uses_safe_dom_rendering` and `node --check`). Because no browser automation was run in this CLI session, visual browser QA is honestly reported as `NOT TESTED`.
