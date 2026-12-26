# PhishTriage Study Notes — Module 09 (Explainable Detection Rule Engine)

---

## 1. What Is a Detection Rule Engine?

A **detection rule engine** evaluates structured security evidence against declarative rules (here, YAML files) to emit **explainable findings**. Instead of hardcoding `if/else` logic inside Python controllers, analysts maintain readable rules that define:
- **What** signal to check (`conditions` over approved evidence paths),
- **How** serious it is (`severity`, `weight`),
- **Why** it matters (`explanation`, `mitre_attack`),
- **Where** the evidence came from (`source_modules`, `evidence`).

## 2. Why Module 09 Is Necessary

Modules 02, 05, 06, 07, and 08 each produce specialized outputs (headers, SPF/DKIM/DMARC, defanged URLs, attachment structure, native YARA matches). Without Module 09:
- Cross-module patterns (like *auth failure + Reply-To mismatch* or *suspicious attachment + YARA match on the same file*) are never correlated cleanly.
- Findings lack uniform weights, trust levels, verification status, deterministic IDs, and analyst explanations.
- Future modules (Module 10 IOC correlation, Module 11 risk scoring) would have to parse five different analyzer schemas directly.

## 3. YARA (Module 08) vs. Declarative YAML Rules (Module 09)

| Aspect | Module 08 — Native YARA | Module 09 — YAML Rule Engine |
| --- | --- | --- |
| Operates on | Raw bytes & decoded text/HTML/attachments | Normalized structured evidence from M02–M08 |
| Language | YARA rule syntax (`libyara`) | Declarative YAML (`PyYAML` `SafeLoader`) |
| Best for | Binary headers, byte strings, text patterns | Header logic, auth alignment, multi-analyzer correlation |
| Replaces the other? | No — complementary | No — consumes Module 08 outputs |

## 4. How YAML Rules Work (`rules/detection/*.yaml`)

Each rule specifies 12 required fields (`id`, `name`, `description`, `category`, `source_modules`, `severity`, `weight`, `enabled`, `conditions`, `evidence`, `explanation`, `version`) plus optional `mitre_attack` and `correlate_on`.

Rules are loaded **once** during `create_app()` by `rule_loader.py` and validated by `rule_validator.py`:
- Safe loader subclass `_SafeUniqueKeyLoader` rejects Python object tags (`!!python/object/apply`) and **duplicate mapping keys**.
- Event-stream pre-check stops **alias bombs** (`max_yaml_aliases=20`), excessive events (`5000`), and deep nesting before constructing objects.
- Every field path is checked against `APPROVED_EVIDENCE_PATHS` so typos or fabricated fields fail immediately with filename + rule ID.

## 5. Evidence Normalization (`evidence_adapter.py`)

`normalize_evidence()` converts real outputs from Modules 02, 05, 06, 07, and 08 into a unified `NormalizedEvidence` bundle while preserving:
- `source_module` (2, 5, 6, 7, or 8),
- `trust_level` (`verified`, `reported`, `structural`, `derived`, `incomplete`, `unavailable`),
- `verification_status` (`verified`, `reported`, `not_verified`, `incomplete`, `unavailable`),
- `execution_status` (preserving `SKIPPED`, `TIMEOUT`, `ERROR`, `UNAVAILABLE` — never faking `NO_MATCH`),
- Per-attachment contexts (`AttachmentEvidenceContext`) keyed by SHA-256 / target ID.

**Crucial distinction:** Offline SPF/DKIM/DMARC headers are marked `reported` (`independent_verification=False`), and missing headers become `None` (unknown) rather than `"pass"` or `False`.

## 6. Rule Evaluation Operators & 3-Valued Logic (`rule_engine.py`)

Supported operators (via explicit dispatch dict — zero `eval()`/`exec()`):
- Equality & comparison: `eq`, `ne`, `gt`, `gte`, `lt`, `lte`
- Membership & substring: `in`, `not_in`, `contains`
- Presence: `exists`

Logical groups (`all`, `any`) use **Kleene 3-valued logic** over `{TRUE, FALSE, UNKNOWN}`:
- `all`: any `FALSE` → `NOT_MATCHED`; else any `UNKNOWN` → `INDETERMINATE`; else `MATCHED`.
- `any`: any `TRUE` → `MATCHED`; else any `UNKNOWN` → `INDETERMINATE`; else `NOT_MATCHED`.

This ensures missing or skipped evidence **never** silently looks benign!

## 7. Composite Detection & Same-Attachment Correlation

- `COMP_001`: Auth failure/misalignment (M05) **and** sender header mismatch (M02).
- `COMP_002`: Deceptive/obfuscated URL (M06) **and** credential-lure context (M06 or M08).
- `COMP_003`: `correlate_on: attachment` — evaluates both `attachment.is_suspicious == true` (M07) **and** `attachment.has_yara_match == true` (M08) on the **exact same attachment**. Unrelated attachments cannot be combined to fabricate a `CRITICAL` finding.

## 8. Severity, Weights & No Final Risk Scoring Yet

- Severities: `INFO` (0–5), `LOW` (6–9), `MEDIUM` (10–17), `HIGH` (18–25), `CRITICAL` (26–30).
- Weights are bounded integers in `[0, 30]`.
- Single auth failures (`AUTH_001`–`AUTH_003`) and single YARA matches (`YARA_001`–`YARA_002`) are `MEDIUM`, not proof of phishing/malware.
- **No final risk score or threat class** is calculated here; `cases.risk_score` and `cases.threat_class` remain `None` for Module 11, and overlapping evidence fields are flagged via `overlap_note`.

## 9. Explainable Findings & Deterministic IDs

Every matched rule generates a `RuleFinding` containing:
- Deterministic `finding_id = f"RF-{rule_id}-{sha256[:24]}"` (computed from rule ID, version, target, and bounded evidence — **excluding** timestamps/duration!).
- Defanged, length-bounded supporting evidence (`max_evidence_length=256`).
- Plain-English `analyst_explanation`, severity, weight, source modules, trust, verification status, and MITRE ATT&CK references.

## 10. SQLite Integration (No Schema Migration)

- Reuses the existing Module 03 `findings` table with `source_module="rule_engine"` and `finding_type="rule_match"`.
- `CaseRepository.save_rule_findings()` checks existing `finding_id` values with parameterized SQL so repeated evaluations never create duplicate rows.
- `IngestionService` passes `precomputed_analysis` into `create_case()` so YARA scans and parsing run **only once**.

## 11. Security Controls

Safe YAML loading, duplicate key rejection, alias/event/nesting limits, path traversal & symlink blocking, operator allowlist, AST-verified zero `eval`/`exec`, bounded evaluation time (5s), zero network/subprocess/disk writes, forbidden API fields rejected (`400`), parameterized SQL, and safe DOM rendering (`textContent`/`createElement`, zero `innerHTML`).

## 12. Realistic Synthetic Examples

1. **Benign (`benign_auth_aligned_pass.eml`):** 0 matched rules, 0 HIGH/CRITICAL findings.
2. **Phishing (`phish_spf_dkim_dmarc_fail.eml`):** 8 matched rules including `COMP_001` (HIGH), `AUTH_001`–`AUTH_004` (MEDIUM), `HDR_001` (MEDIUM), `HDR_002` (LOW), `YARA_001` (MEDIUM).
3. **Attachment (`att-macro-docm-lure`):** 3 matched rules including `COMP_003` (CRITICAL — same-attachment correlation), `ATT_004` (HIGH), `YARA_002` (MEDIUM).

## 13. Limitations

- Offline mode inspects **reported** auth headers (not cryptographically re-verified).
- Historical SQLite cases lack raw attachment bytes; persisted YARA findings are reused with `provenance="mixed_with_persisted_findings"`, never faked as fresh scans.
- Cross-case correlation (M10), risk scoring (M11), escalation (M12), and full dashboards (M13) are future modules.
