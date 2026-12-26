# PhishTriage Module 11 — Presentation Q&A

1. **Why use capped additive scoring instead of an unbounded sum?**
   Unbounded sums let one noisy category push an email to 100. Capping each of the 7 categories (`headers` 20, `authentication` 30, `urls` 40, `attachments` 40, `yara` 20, `composite` 35, `ioc_intelligence` 25) forces multi-domain corroboration before an email reaches the `High` (`>= 70`) band.

2. **How are duplicate or overlapping findings handled?**
   Duplicate rule findings sharing the same `finding_id` or `(rule_id, affected_target)` are marked `deduplicated=True` with `effective_weight=0.0`, while category caps bound total contribution per domain.

3. **How does Module 11 determine `threat_class`?**
   If `risk_band == "Benign"` (`< 20`), `threat_class` is `"benign"`. Above 20, `RiskScoringEngine` computes deterministic affinity scores for `malware`, `credential_phish`, and `bec` using matched rule IDs, active offline threat feed classifications, and bounded subject/body context markers.

4. **How does confidence differ from risk score?**
   Risk score measures threat severity; confidence (`low`, `medium`, `high`) measures how many independent signal domains corroborate (`headers`, `authentication`, `urls`, `attachments`, `yara`, `ioc_feeds`, `ioc_correlation`) and whether evidence is complete or conflicting.

5. **Why does Module 11 exclude private IPs and common domains like `gmail.com` from `ioc_intelligence`?**
   Internal/documentation IPs (`is_internal_or_special`) and common public infrastructure (`is_common_infrastructure`) occur frequently in benign mail and would cause false-positive score inflation.

6. **How does `POST /api/cases/<id>/score` support offline feed updates?**
   When an analyst imports a new offline threat feed or ingests related cases later, calling `POST /api/cases/<id>/score` (or **Re-score Case** in the UI) re-evaluates Module 10 feed matches and cross-case correlations and updates `case_assessments` and `cases.risk_score`.

7. **Why does `app/scoring/schema.py` use `scoring_schema_migrations` instead of altering Module 03's `schema_migrations`?**
   To keep Module 03's `schema_migrations` v1 and Module 10's `ioc_schema_migrations` v1 contracts intact while delivering atomic, versioned storage for `case_assessments`.

8. **What happens if `yara-python` is unavailable in the runtime environment?**
   Module 11 degrades gracefully: static analyzers and non-YARA rules still score deterministically, a warning is recorded, and confidence reflects static-only coverage.
