# PhishTriage Module 12 — Presentation Q&A

1. **How does Module 12 determine the SOC escalation tier?**
   Benign (`< 20`) maps to `TIER_1_CLOSE`; Low (`20–39.99`) maps to `TIER_1_MONITOR` (or `TIER_2_IR` if matched in an active threat feed); Suspicious (`40–69.99`) maps to `TIER_2_IR` (or `TIER_3_CSIRT` when corroborated by both an active feed match and cross-case correlation); High (`>= 70`) always escalates to `TIER_3_CSIRT`.

2. **How does Module 12 guarantee every High-risk case has a containment step?**
   In addition to IOC-derived `P1` actions across Gateway, Proxy, EDR, and IAM, `EscalationAdvisor._build_action_items()` checks `risk_band == "High"` and injects `SOC_HIGH_RISK_CONTAIN` (`P1`) if no `P1` item was already generated.

3. **Why are internal IPs and `gmail.com` excluded from containment targets?**
   Blocking RFC 1918/5737/3849 IPs or major public providers (`is_internal_or_special` / `is_common_infrastructure`) would disrupt legitimate mail and internal routing. Module 12 moves them to `excluded_iocs` with an explicit explanation.

4. **How are IOCs and user advisories kept safe from accidental clicks?**
   Every indicator and prose snippet in `containment_targets`, `action_items`, and `user_advisory` is passed through `defang_text()` / `defang_email()` (`hxxp://`, `hxxps://`, `[.]`, `[@]`) and verified by `_verify_all_defanged()`.

5. **Does Module 12 automatically mutate case status when a case is created?**
   No. `create_case()` persists the recommended status and priority inside `case_escalations` (`recommended_case_status`, `recommended_case_priority`), and analysts explicitly opt in to apply transitions via `POST /api/cases/<id>/escalation` with `apply_recommendation: true`.
