# Module 12 SOC Escalation Reference

## 1. SOC Tier Decision Matrix

| SOC Tier | Label | Trigger Conditions | Recommended Case Status | SLA Target |
| --- | --- | --- | --- | --- |
| `TIER_1_CLOSE` | Tier 1 · Close / Log | `risk_band == "Benign"` (`< 20`) | `CLOSED` | Standard closure |
| `TIER_1_MONITOR` | Tier 1 · Triage & Monitor | `risk_band == "Low"` (`20–39.99`) without active feed matches | `UNDER_REVIEW` | 4 hours |
| `TIER_2_IR` | Tier 2 · Incident Response | `risk_band == "Suspicious"` (`40–69.99`), or `Low` with active feed match | `IN_PROGRESS` | 30 minutes |
| `TIER_3_CSIRT` | Tier 3 · CSIRT Escalation | `risk_band == "High"` (`>= 70`), or `Suspicious` with active feed match + cross-case correlation | `ESCALATED` | Immediate / 15 minutes |

## 2. Control Planes & IOC Mapping

- **`gateway` (Email Gateway)**: Quarantine/purge delivered messages; block external sender/Reply-To addresses (`email`) and abusive relay IPs (`ipv4`/`ipv6`).
- **`proxy` (Web Proxy / DNS)**: Block/sinkhole defanged `url` and `domain` indicators; inspect click logs.
- **`edr` (EDR / Endpoint)**: Block `sha256`/`sha1`/`md5` attachment hashes and sweep endpoints for macro/script/PDF execution.
- **`iam` (IAM / Identity)**: Revoke active SSO/OAuth tokens, force password + MFA resets, and audit mailbox forwarding rules on `credential_phish`, `bec`, or `High` cases.
- **`soc` (SOC Operations)**: Cross-case campaign sweeps, user advisory delivery, and benign alert closure.

### Excluded Infrastructure Guardrails
Indicators flagged `is_internal_or_special` (RFC 1918/5737/3849, loopback) or `is_common_infrastructure` (e.g., `gmail.com`, `outlook.com`, `cloudflare.com`) are recorded in `excluded_iocs` and never recommended for perimeter blocklists.

## 3. Priority Semantics

- **P1**: Immediate containment (quarantine/purge, block High-risk URLs/hashes, IAM token audit on High risk). Every `High` assessment guarantees at least one `P1` containment action.
- **P2**: Scoped investigation, gateway/proxy blocks on medium-risk indicators, and cross-case campaign sweeps.
- **P3**: End-user advisory delivery and benign case closure.
