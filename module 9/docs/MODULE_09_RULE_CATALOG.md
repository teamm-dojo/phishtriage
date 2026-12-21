# PhishTriage — Module 09 Detection Rule Catalog

Catalog version: `1.0-800ddf98` (loaded from `rules/detection/` — **24 enabled rules**, 0 disabled, across 6 files).

## Severity & Weight Definitions

| Severity | Weight Guidance | Meaning |
| --- | --- | --- |
| `INFO` | `0–5` | Informational hygiene/completeness note (e.g., missing RFC 5322 headers). |
| `LOW` | `6–9` | Weak standalone indicator common in benign traffic (e.g., shortener, relay delay). |
| `MEDIUM` | `10–17` | Meaningful suspicious indicator (single reported auth failure, single YARA match, IP/Punycode URL). Not proof of phishing or malware. |
| `HIGH` | `18–25` | Strong indicator or cross-module corroboration (anchor mismatch, double extension, macro, composite spoofing/credential lure). |
| `CRITICAL` | `26–30` | Multi-analyzer corroboration on the exact same high-risk target (`COMP_003`). |

Individual rule weights are strictly bounded to `[0, 30]`. Final risk scoring and threat classification are reserved for Module 11.

## Supported Evaluation Operators

`eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `contains`, `exists` (explicit dispatch table; no `eval`, `exec`, or unrestricted regex).

## Complete Rule Inventory (24 Rules)

### Headers (`rules/detection/headers.yaml` — 4 rules)

| ID | Name | Modules | Severity | Weight | Version | MITRE | Key Evidence Fields |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `HDR_001` | From and Reply-To domain mismatch | M02 | `MEDIUM` | 12 | `1.0` | `T1566.001` | `headers.from_domain`, `headers.reply_to_domains`, `headers.reply_to_domain_mismatch` |
| `HDR_002` | Sender identity inconsistency | M02 | `LOW` | 8 | `1.0` | `T1566.001` | `headers.from_domain`, `headers.return_path_domain`, `headers.mismatch_reasons` |
| `HDR_003` | Received-hop timing anomaly | M02 | `LOW` | 6 | `1.0` | — | `headers.hop_count`, `headers.delivery_anomalies` |
| `HDR_004` | Missing or malformed important headers | M02 | `INFO` | 3 | `1.0` | — | `headers.missing_from`, `headers.missing_message_id`, `headers.missing_date`, `headers.no_received_headers` |

### Authentication (`rules/detection/authentication.yaml` — 5 rules)

| ID | Name | Modules | Severity | Weight | Version | MITRE | Key Evidence Fields |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `AUTH_001` | Reported SPF failure | M05 | `MEDIUM` | 10 | `1.0` | `T1566` | `authentication.spf.reported_result`, `authentication.spf.authenticated_domain`, `authentication.spf.source_header`, `authentication.independent_verification` |
| `AUTH_002` | Reported DKIM failure | M05 | `MEDIUM` | 10 | `1.0` | `T1566` | `authentication.dkim.reported_result`, `authentication.dkim.signing_domains`, `authentication.dkim.source_header`, `authentication.independent_verification` |
| `AUTH_003` | Reported DMARC failure | M05 | `MEDIUM` | 12 | `1.0` | `T1566` | `authentication.dmarc.reported_result`, `authentication.dmarc.policy`, `authentication.dmarc.alignment_status`, `authentication.independent_verification` |
| `AUTH_004` | DKIM signing-domain misalignment | M05 | `MEDIUM` | 10 | `1.0` | `T1566` | `authentication.dmarc.dkim_aligned`, `authentication.dkim.signing_domains`, `authentication.dmarc.alignment_status` |
| `AUTH_005` | Conflicting or untrusted authentication evidence | M05 | `MEDIUM` | 14 | `1.0` | `T1566` | `authentication.header_trust_warnings`, `authentication.dmarc_pass_alignment_conflict`, `authentication.dmarc.reported_result`, `authentication.dmarc.alignment_status` |

### URLs (`rules/detection/urls.yaml` — 5 rules)

| ID | Name | Modules | Severity | Weight | Version | MITRE | Key Evidence Fields |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `URL_001` | IP-address-based URL | M06 | `MEDIUM` | 14 | `1.0` | `T1566.002` | `urls.ip_host_count`, `urls.defanged_samples` |
| `URL_002` | Suspicious Punycode or non-ASCII domain deception | M06 | `MEDIUM` | 14 | `1.0` | `T1566.002` | `urls.punycode_count`, `urls.defanged_samples` |
| `URL_003` | HTML anchor text and destination mismatch | M06 | `HIGH` | 18 | `1.0` | `T1566.002` | `urls.anchor_mismatch_count`, `urls.defanged_samples`, `urls.risk_flags` |
| `URL_004` | Suspicious redirect wrapper or URL shortener | M06 | `LOW` | 8 | `1.0` | `T1566.002` | `urls.shortener_count`, `urls.unwrapped_count`, `urls.defanged_samples` |
| `URL_005` | Suspicious credential-request URL context | M06 | `MEDIUM` | 14 | `1.0` | `T1566.002` | `urls.has_lure_keywords`, `urls.has_insecure_http_lure`, `urls.has_suspicious_scheme`, `urls.has_userinfo_trap`, `urls.defanged_samples` |

### Attachments (`rules/detection/attachments.yaml` — 5 rules)

| ID | Name | Modules | Severity | Weight | Version | MITRE | Key Evidence Fields |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ATT_001` | Risky double-extension or RTL-override filename | M07 | `HIGH` | 18 | `1.0` | `T1036.007` | `attachments.double_extension_count`, `attachments.has_rtl_override`, `attachments.filenames` |
| `ATT_002` | File signature and extension mismatch | M07 | `HIGH` | 18 | `1.0` | `T1036.008` | `attachments.mismatch_count`, `attachments.filenames`, `attachments.risk_flags` |
| `ATT_003` | Executable attachment indicator | M07 | `HIGH` | 22 | `1.0` | `T1566.001` | `attachments.has_executable_magic`, `attachments.has_executable_extension`, `attachments.filenames`, `attachments.risk_flags` |
| `ATT_004` | Document macro or DDE indicator | M07 | `HIGH` | 20 | `1.0` | `T1566.001`, `T1204.002` | `attachments.macro_count`, `attachments.has_dde`, `attachments.filenames`, `attachments.risk_flags` |
| `ATT_005` | Suspicious archive or active embedded file indicator | M07 | `HIGH` | 20 | `1.0` | `T1566.001` | `attachments.zip_bomb_count`, `attachments.has_zip_risky_files`, `attachments.has_pdf_active_content`, `attachments.has_html_suspicious_content`, `attachments.filenames` |

### YARA (`rules/detection/yara.yaml` — 2 rules)

| ID | Name | Modules | Severity | Weight | Version | MITRE | Key Evidence Fields |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `YARA_001` | Suspicious email-content YARA signature match | M08 | `MEDIUM` | 14 | `1.0` | `T1566` | `yara.backend`, `yara.status`, `yara.matched_rule_ids`, `yara.matched_severities` |
| `YARA_002` | Suspicious attachment YARA signature match | M08 | `MEDIUM` | 16 | `1.0` | `T1566.001` | `yara.backend`, `yara.status`, `yara.matched_rule_ids`, `yara.matched_severities` |

### Composite (`rules/detection/composite.yaml` — 3 rules)

| ID | Name | Modules | Severity | Weight | Version | Correlation | MITRE |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `COMP_001` | Authentication anomaly with sender identity inconsistency | M02, M05 | `HIGH` | 22 | `1.0` | Email | `T1566` |
| `COMP_002` | Suspicious URL combined with credential-request evidence | M06, M08 | `HIGH` | 24 | `1.0` | Email | `T1566.002` |
| `COMP_003` | Suspicious attachment corroborated by same-attachment YARA match | M07, M08 | `CRITICAL` | 28 | `1.0` | **Same attachment** (`correlate_on: attachment`) | `T1566.001`, `T1204.002` |

## Overlapping Evidence Notes (for Module 11)

Several composite and atomic rules intentionally share underlying fields (e.g., `HDR_001` + `COMP_001`, `URL_003` + `COMP_002`, `ATT_004` + `YARA_002` + `COMP_003`). `RuleEngine` marks shared evidence fields in `RuleFinding.overlap_note` and emits a report warning so Module 11 does not double count raw weights.

## False-Positive Verification

All 6 benign/harmless synthetic samples (`benign_plain_business.eml`, `benign_multipart_project.eml`, `benign_service_notification.eml`, `benign_auth_aligned_pass.eml`, `att_harmless_text.eml`, `att_harmless_pdf_fixture.eml`) produced **0 matched rules** and **0 HIGH/CRITICAL findings**.
