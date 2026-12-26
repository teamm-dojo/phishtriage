# PhishTriage — College Presentation Deck
### Module 09: Explainable Detection Rule Engine

---

## Slide 1: Title Slide

- **Project:** **PhishTriage** — Phishing Email Header & Attachment Triage Workbench
- **Stage:** **Module 09 — Explainable Detection Rule Engine**
- **Tech Stack:** Python `3.12.16`, Flask `3.0.2`, SQLite, native `yara-python==4.5.4`, **`PyYAML==6.0.5`**, Vanilla JS (safe DOM), Pytest + Coverage
- **Core Goal:** Deterministic, offline, explainable YAML detection rules correlating evidence from Modules 02–08

**Speaker Notes:**
Introduce Module 09 as the explainable decision-signal layer that unifies outputs from Email Parser, Authentication, URL Analysis, Attachment Inspection, and native YARA into structured, auditable findings — without yet computing a final risk score (reserved for Module 11).

---

## Slide 2: Problem Statement

- Modules 02, 05, 06, 07, and 08 produce rich but **separate** analyzer outputs.
- SOC analysts need:
  - **Declarative, configurable rules** instead of hardcoded logic.
  - **Cross-module correlation** (e.g., auth failure + header mismatch; suspicious attachment + YARA match on the same file).
  - **Honest uncertainty handling** (missing/skipped/timed-out evidence must not look benign).
  - **Explainability** — what fired, which module provided evidence, trust level, weight, and why it is suspicious.

**Speaker Notes:**
Stress the difference between opaque alerts and explainable SOC findings: analysts must be able to audit every single rule match and see whether authentication was merely *reported* or independently verified.

---

## Slide 3: Architecture

```text
  EML / Raw / MBOX / Synthetic Sample / Stored Case
                        │
   ┌──────────┬─────────┼──────────┬──────────┐
   ▼          ▼         ▼          ▼          ▼
  M02        M05       M06        M07        M08
 Parser     Auth      URLs    Attachments   YARA
   └──────────┴─────────┼──────────┴──────────┘
                        ▼
             evidence_adapter.py (normalize + provenance)
                        ▼
        rule_engine.py ◄── rule_loader.py / rule_validator.py ◄── rules/detection/*.yaml
                        ▼
      RuleEvaluationReport + Deterministic RuleFindings
         ┌──────────────┴──────────────┐
         ▼                             ▼
  SQLite findings                 /api/rules, /api/rules/evaluate
  (source="rule_engine",          /api/cases/<id>/rules, /rules UI
   idempotent dedup)
```

**Speaker Notes:**
Highlight that Module 09 does **not** duplicate existing analyzers or trigger redundant YARA scans. `IngestionService` passes `precomputed_analysis` directly into `CaseRepository.create_case()`.

---

## Slide 4: Implementation Workflow

1. Verified finalized Module 08 commit (`4a538a5f`) and copied snapshot into sibling `module 9/`.
2. Set up Python `3.12.16` venv; installed & pinned `PyYAML==6.0.5`; verified **148/148 baseline tests** passed.
3. Extended `app/detection/` with typed models, safe YAML validator, containment loader, evidence adapter, and 3-valued rule engine.
4. Authored **24 YAML rules** across 6 files mapped strictly to verified analyzer fields.
5. Integrated `rules_bp`, `GET /api/cases/<id>/rules`, SQLite persistence, and `/rules` UI.
6. Validated with **237 passing tests**, **89% Module 09 coverage**, security tests, and live runtime checks.

---

## Slide 5: Rule Catalog Overview (24 Rules)

| Category | File | Count | Weight Range | Highlights |
| --- | --- | ---: | --- | --- |
| Headers | `headers.yaml` | 4 | 3–12 | Reply-To mismatch, Return-Path, hop timing, missing headers |
| Authentication | `authentication.yaml` | 5 | 10–14 | Reported SPF/DKIM/DMARC fail, DKIM misalignment, conflicts |
| URLs | `urls.yaml` | 5 | 8–18 | IP URL, Punycode, anchor mismatch, shortener, lure context |
| Attachments | `attachments.yaml` | 5 | 18–22 | Double ext, magic mismatch, executable, macro/DDE, active PDF/HTML/ZIP |
| YARA | `yara.yaml` | 2 | 14–16 | Email content match, attachment match |
| Composite | `composite.yaml` | 3 | 22–28 | Auth+Header (`HIGH`), URL+Lure (`HIGH`), **Same-attachment M07+M08 (`CRITICAL`)** |

**Speaker Notes:**
All 6 benign/harmless samples produce **0 matched rules** and **0 HIGH/CRITICAL findings**.

---

## Slide 6: Example Explainable Detection

- **Sample:** `att-macro-docm-lure` (`POST /api/rules/evaluate`)
- **Matched Rules:**
  - `COMP_003` (`CRITICAL`, weight 28) — same-attachment M07 macro risk + M08 YARA match (`PT_ATT_Document_Macro_Indicators`)
  - `ATT_004` (`HIGH`, weight 20) — Office macro / DDE indicator
  - `YARA_002` (`MEDIUM`, weight 16) — Attachment YARA match
- **Overlap Awareness:** Engine adds `overlap_note` flagging shared fields so Module 11 avoids double counting.
- **Preserved Fields:** `risk_score=None`, `threat_class=None`.

---

## Slide 7: Frontend Workbench (`/rules` & `/cases`)

- Dedicated `/rules` workbench matching PhishTriage's visual theme.
- Summary cards: Total, Enabled, Evaluated, Matched, Not Matched, Skipped, Indeterminate, Errors, Duration.
- Severity & category filtering for both Findings and Rule Catalog.
- Expandable finding rows showing evidence, source module, trust, verification status, MITRE IDs, and analyst explanations.
- Strictly safe DOM rendering (`createElement`, `textContent`, `replaceChildren` — zero `innerHTML`).

---

## Slide 8: Security Validation

- **Safe YAML:** `_SafeUniqueKeyLoader(yaml.SafeLoader)` rejects `!!python/...`, duplicate keys, alias bombs, and deep nesting.
- **Containment:** `os.path.realpath()` + `commonpath()`, symlink & `..` traversal rejection, forbidden API params (`400`).
- **No dynamic code:** Explicit operator dispatch; AST test confirms zero `eval`/`exec`/`compile`/`__import__`.
- **Offline & safe:** Monkeypatched tests prove zero outbound network calls, zero subprocess execution, and zero attachment disk writes.
- **Persistence:** Parameterized SQL and idempotent `finding_id` deduplication.

---

## Slide 9: Testing & Coverage Results

- **Baseline (inherited):** 148 passed in 5.94s (Python `3.12.16`, `yara-python==4.5.4`).
- **Final (Modules 01–09):** **237 passed in 27.10s** (+89 new Module 09 tests, exit code `0`).
- **Module 09 Coverage (new code only):** **89%** (target: ≥ 85%)
  - `rule_models.py`: 95% | `evidence_adapter.py`: 91% | `rules_api.py`: 87%
  - `rule_engine.py`: 86% | `rule_validator.py`: 86% | `rule_loader.py`: 82%
- **JS Syntax:** `node --check` passed on `rules.js`, `cases.js`, `common.js`.
- **Visual Browser QA:** Marked `NOT TESTED` (no browser automation in CLI environment).

---

## Slide 10: Next Steps (Future Modules)

- **Module 10:** Cross-case IOC Correlation (will consume stable finding/IOC records).
- **Module 11:** Final Risk Scoring & Threat Classification (will consume Module 09 weights + `overlap_note` to populate `risk_score` & `threat_class`).
- **Module 12:** SOC Escalation workflows.
- **Module 13–14:** Full Dashboard/Reports & Pipeline Hardening.
