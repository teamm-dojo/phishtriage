# Module 13 — Reporting & 10-Domain Reference

## The 10 Triage Domains (`REPORT_DOMAINS`)

Every `CaseReport` JSON payload, Markdown export, printable HTML report, and `/dashboard` multi-panel view covers these 10 canonical domains:

1. **`parser` (M02 · Email Parser & Headers)**: `From` display/address, `To`, `Reply-To`, `Return-Path`, `Message-ID`, `Date`, SHA-256, `unfolded_headers` summary, `Received` hops, and defanged plain-text body snippet.
2. **`auth` (M05 · Email Authentication)**: Offline `analysis_mode`, `verification_status`, SPF/DKIM/DMARC `reported_result`, `domain_alignment`, and persisted `email_auth` findings.
3. **`urls` (M06 · URL Analysis)**: Extracted defanged URLs (`defanged_url`, `defanged_host`), `risk_level`, `risk_flags`, and persisted `url_analyzer` findings.
4. **`attachments` (M07 · Attachment Inspection)**: Filename, declared MIME type, `detected_magic_type`, size in bytes, digests, and persisted `attachment_inspector` findings.
5. **`yara` (M08 · YARA Detection)**: Engine availability (`UNAVAILABLE` handled gracefully when `yara-python` is not installed), matched rules, severity, target, and persisted `yara_engine` findings.
6. **`rules` (M09 · Detection Rules)**: YAML rule evaluation counts and triggered `RuleFinding` entries (`rule_id`, `category`, `severity`, `weight`, `description`).
7. **`iocs` (M10 · IOC Intelligence & Correlation)**: Unique extracted IOCs (defanged), threat-feed match status, cross-case correlation links, and legacy associated IOCs.
8. **`scoring` (M11 · Risk Scoring)**: 0–100 score, risk band (`Benign` / `Low` / `Suspicious` / `High`), threat class, confidence level, and contributing signals.
9. **`escalation` (M12 · SOC Escalation & Containment)**: Recommended SOC tier (`TIER_1_CLOSE` through `TIER_3_CSIRT`), prioritized `P1`–`P3` control-plane actions, defanged containment targets, and safe user advisory draft.
10. **`workflow` (M03 · Notes & Investigation Workflow)**: Current status, allowed status transitions, priority, archive state, analyst notes, and chronological audit activity log.
