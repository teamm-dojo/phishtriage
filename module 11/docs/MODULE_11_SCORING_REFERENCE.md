# Module 11 Risk Scoring Reference

## 1. Capped Additive Category Model

Each matched Module 09 rule finding (deduplicated by `finding_id` and `(rule_id, affected_target)`) and Module 10 IOC intelligence signal contributes to one of 7 bounded categories:

| Category | Source | Cap | Notes |
| --- | --- | ---: | --- |
| `headers` | Module 09 `HDR_*` rules | `20.0` | Reply-To/Return-Path mismatches, relay timing, missing headers |
| `authentication` | Module 09 `AUTH_*` rules | `30.0` | SPF/DKIM/DMARC reported failures, alignment, conflicts |
| `urls` | Module 09 `URL_*` rules | `40.0` | IP hosts, Punycode, anchor mismatches, shorteners, lure paths |
| `attachments` | Module 09 `ATT_*` rules | `40.0` | Double extensions/RTL, magic mismatch, executables, macros/DDE, active PDF/ZIP/HTML |
| `yara` | Module 09 `YARA_*` (or direct Module 08 fallback) | `20.0` | Email content and attachment YARA matches |
| `composite` | Module 09 `COMP_*` rules | `35.0` | Cross-module correlation rules (`COMP_001`–`COMP_003`) |
| `ioc_intelligence` | Module 10 feeds & cross-case correlations | `25.0` | Excludes private/documentation IPs and common public infrastructure |

No single category cap exceeds `40.0`, so corroboration across multiple categories is required to reach the `High` (`>= 70`) risk band.

Total score formula:
`risk_score = min(100.0, sum(min(raw_score[cat], cap[cat]) for cat in categories))`

### IOC Intelligence Scoring Rules
- Active non-expired `matched` feed indicator (non-internal, non-common): `+15.0` for first match, `+5.0` per additional distinct matched indicator.
- `conflicting_match` feed indicator: `+8.0` (once) and lowers confidence when uncorroborated.
- `expired_match` feed indicator: `+3.0` (once, historical context only).
- Cross-case correlation (`distinct_case_count >= 2`, non-internal, non-common): `+10.0` (`strong`), `+6.0` (`moderate`), or `+3.0` (`weak`), capped at `12.0` total correlation points within the `25.0` category cap.

## 2. Risk Bands

| Band | Score Range | Intended Triage Interpretation |
| --- | --- | --- |
| `Benign` | `0.0 – 19.99` | Normal or isolated low-severity metadata anomaly |
| `Low` | `20.0 – 39.99` | Single localized signal; review if context warrants |
| `Suspicious` | `40.0 – 69.99` | Multiple suspicious signals requiring analyst review |
| `High` | `70.0 – 100.0` | Corroborated multi-domain threat indicators |

## 3. Threat Classes

- `benign` (`Benign`): Assigned whenever `risk_band == "Benign"` (`risk_score < 20`).
- `malware` (`Malware`): Driven by attachment inspection rules (`ATT_001`–`ATT_005`), attachment YARA (`YARA_002`), `COMP_003`, and `malware`/`c2` feed matches.
- `credential_phish` (`Credential Phish`): Driven by deceptive URL rules (`URL_001`–`URL_005`), `COMP_002`, `YARA_001`, HTML credential forms, `phishing`/`credential_phishing` feed matches, and auth spoofing + credential lure cues.
- `bec` (`BEC`): Driven by `HDR_001` (Reply-To mismatch), sender/auth spoofing (`HDR_002`, `AUTH_*`, `COMP_001`), `impersonation` feed matches, and executive/wire/invoice/remittance urgency markers without malware or credential-URL focus.
- `suspicious` (`Suspicious`): Assigned when `risk_score >= 20` without strong `malware`, `credential_phish`, or `bec` affinity.

## 4. Confidence from Signal Corroboration

Confidence (`low`, `medium`, `high`) reflects independent domain corroboration and evidence completeness rather than score magnitude alone:
- **Benign emails**: `high` (`90%`) when all static analyzers including native YARA ran with 0 signals; `medium` (`70%`) when YARA is unavailable or 1 minor signal < 20 is present; `low` (`45–50%`) on malformed headers (`HDR_004`) or limited coverage.
- **Flagged emails (`>= 20`)**:
  - `high`: `>= 3` independent corroborating domains (`headers`, `authentication`, `urls`, `attachments`, `yara`, `ioc_feeds`, `ioc_correlation`).
  - `medium`: `2` corroborating domains, or `1` domain paired with a composite rule (`COMP_*`).
  - `low`: `1` uncorroborated signal domain.
  - Penalties apply for conflicting feed/auth evidence, missing/malformed headers (`HDR_004`), or unavailable YARA coverage.
