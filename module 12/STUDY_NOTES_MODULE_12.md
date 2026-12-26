# PhishTriage Study Notes — Module 12: SOC Escalation Advisor

## 1. From Risk Score to Actionable Playbook

A risk score (`76/100 High`, `Credential Phish`) tells an analyst *how bad* an email is, but SOC operations also need to know **who owns it** and **what to do next**. Module 12 bridges Module 11 (`RiskAssessment`) and Module 10 (`IOCRecord` / correlations) into an operational playbook.

## 2. Four SOC Tiers

1. **Tier 1 · Close / Log (`TIER_1_CLOSE`)**: Benign (`< 20`) emails with no active threat classification. Closed cleanly without blocking.
2. **Tier 1 · Triage & Monitor (`TIER_1_MONITOR`)**: Low-risk (`20–39.99`) localized anomalies with no active threat feed hits.
3. **Tier 2 · Incident Response (`TIER_2_IR`)**: Suspicious (`40–69.99`) emails, or Low-risk emails elevated by an active offline threat feed match.
4. **Tier 3 · CSIRT Escalation (`TIER_3_CSIRT`)**: High-risk (`>= 70`) emails, or Suspicious emails corroborated by both an active feed match and cross-case campaign correlation.

## 3. Control-Plane Containment Mapping

- **Email Gateway (`gateway`)**: Quarantine/purge delivered emails; block external sender/Reply-To addresses and abusive external relay IPs.
- **Web Proxy / DNS (`proxy`)**: Block defanged phishing URLs and domains; check proxy click logs.
- **EDR (`edr`)**: Block attachment hashes (`sha256`, `sha1`, `md5`) and hunt macro/script execution on recipient endpoints.
- **IAM (`iam`)**: Revoke active SSO/OAuth sessions, reset MFA/passwords, and audit inbox forwarding rules on credential phishing and BEC cases.

## 4. Safety & Infrastructure Guardrails

- **Every indicator is defanged** (`hxxp://`, `hxxps://`, `[.]`, `[@]`) across containment tables, action items, and end-user advisory drafts so nobody can accidentally click a malicious link.
- **Internal IPs (`10.x`, `192.0.2.x`) and common public infrastructure (`gmail.com`, `outlook.com`)** are explicitly placed in `excluded_iocs` so SOC teams never block internal relays or major webmail providers.
- **Guaranteed High-Risk Containment**: Every `High` risk assessment always includes at least one `P1` immediate containment step even if zero external IOCs were extracted.
