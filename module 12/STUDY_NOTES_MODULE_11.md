# PhishTriage Study Notes — Module 11: Risk Scoring Engine

## 1. Why Capped Additive Scoring?

Unbounded additive scoring has a well-known failure mode: a single noisy detector (for example, 5 header or URL rules firing on one marketing link) can inflate a score to 90+ without any corroboration from other security domains.

Module 11 solves this with **capped additive scoring per category**:
- `headers` (cap `20`)
- `authentication` (cap `30`)
- `urls` (cap `40`)
- `attachments` (cap `40`)
- `yara` (cap `20`)
- `composite` (cap `35`)
- `ioc_intelligence` (cap `25`)

Because **every single category cap is <= 40**, no single category can ever push an email into the `High` band (`>= 70`) on its own. Reputable triage requires cross-domain corroboration.

## 2. Deduplication Before Summation

Module 09 findings are deduplicated by `finding_id` and `(rule_id, affected_target)` before adding category totals. Duplicate findings remain visible in `contributions` with `deduplicated=True` and `effective_weight=0.0` so analysts can audit why a signal was not counted twice.

## 3. Risk Bands

- `Benign`: `< 20`
- `Low`: `20–39.99`
- `Suspicious`: `40–69.99`
- `High`: `70–100`

## 4. Threat Classification

When `risk_band == "Benign"`, `threat_class` is always `"benign"`. Otherwise, Module 11 evaluates deterministic class affinities across `malware`, `credential_phish`, and `bec` using:
1. Matched Module 09 rule IDs (e.g., `ATT_003`/`ATT_004`/`COMP_003` -> `malware`; `URL_003`/`URL_005`/`COMP_002` -> `credential_phish`; `HDR_001` + auth spoofing -> `bec` or `credential_phish`).
2. Active Module 10 offline threat feed classifications (`malware`/`c2`, `phishing`/`credential_phishing`, `impersonation`).
3. Bounded in-memory subject/body context markers (wire/invoice/remittance/executive urgency for BEC vs. password/login/verify/SSO cues for Credential Phish).

## 5. Confidence from Signal Corroboration

Confidence (`low`, `medium`, `high`) measures **evidence agreement and completeness**, not score height:
- **3+ independent domains** (`headers`, `authentication`, `urls`, `attachments`, `yara`, `ioc_feeds`, `ioc_correlation`) -> `high` confidence.
- **2 domains** (or 1 domain + composite rule) -> `medium` confidence.
- **1 uncorroborated domain** -> `low` confidence.
- Conflicting threat feeds, conflicting auth headers (`AUTH_005`), malformed headers (`HDR_004`), or unavailable YARA coverage explicitly reduce confidence and record `confidence_reasons`.
