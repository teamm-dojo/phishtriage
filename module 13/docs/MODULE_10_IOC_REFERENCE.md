# Module 10 IOC Reference — Types, Extraction, Normalization & Significance

## 1. Supported Indicator Types

| Type | Canonicalization | Defanged Display | Notes |
| --- | --- | --- | --- |
| `ipv4` | `ipaddress.IPv4Address` string | `192[.]0[.]2[.]10` | Classified: public, private, loopback, link_local, multicast, reserved, documentation, unspecified |
| `ipv6` | Compressed `ipaddress.IPv6Address` | `2001[:]db8[::]1` | RFC 3849 `2001:db8::/32` tagged `documentation` |
| `domain` | Lowercase ASCII/punycode, trailing `.` stripped | `suspicious[.]example` | Subdomains preserved; IDN Unicode retained; common infra tagged |
| `url` | Lowercase scheme/host, default port removed, path & query preserved | `hxxps://suspicious[.]example/login?a=1` | `http`/`https` only; credentials & sensitive query values redacted in display |
| `email` | Local-part case preserved, domain lowercased | `Alice[@]suspicious[.]example` | No provider alias collapsing |
| `md5` | 32-char lowercase hex | Same hex | Weaker hash warning; distinct from SHA-1/SHA-256 |
| `sha1` | 40-char lowercase hex | Same hex | Weaker hash warning; distinct from MD5/SHA-256 |
| `sha256` | 64-char lowercase hex | Same hex | Preferred strong file correlation indicator |

## 2. Deterministic Identifiers

- **IOC ID**: `IOC-<TYPE>-<sha256(json({"type": type, "value": canonical}))[:24]>` — excludes timestamps so repeated observations across cases map to one registry entry.
- **Occurrence ID**: `OCC-<sha256(json({ioc_id, case_id, source_module, source_analyzer, evidence_location, target_id, related_finding_id}))[:24]>` — idempotent across retries while preserving independent observations from different analyzers or locations.

## 3. Extraction Sources

- **Module 02 (`parser`)**: `From`, `Sender`, `Return-Path`, `Reply-To` addresses & domains, `Received` hop IPs/hosts/HELO, `origin_ip`, and contextual attachment SHA-256/MD5. Arbitrary body hex strings are never invented as hashes.
- **Module 05 (`email_auth`)**: SPF domain/envelope-from/client IP/HELO, DKIM signing domains, DMARC header-from domain. Preserves `trust_level="reported"` / `verification_status="not_verified"` when DNS verification is disabled.
- **Module 06 (`url_analyzer`)**: Extracted URLs, original URLs, unwrapped redirect destinations, hosts, and IP URL hosts (offline only).
- **Module 07 (`attachment_inspector`)**: Attachment SHA-256, MD5, SHA-1 (if present). Marks `historical_case_metadata` when `inspected_from_bytes=False`.
- **Module 08 (`yara_engine`)**: Matched attachment SHA-256 and rule ID. Preserves `UNAVAILABLE` and `SKIPPED` warnings without inventing IOCs.
- **Module 09 (`rule_engine`)**: Finding IDs, rule IDs, trust/verification status, contextual attachment SHA-256, and overlap notes.

## 4. Correlation Significance Labels (No Final Risk Score)

- `informational`: Internal/special/documentation IPs, common public providers (e.g., `gmail.com`, `outlook.com`), or single uncorroborated observables.
- `weak`: Shared email/domain/IP (non-suspicious) across 2+ cases, or single-case suspicious observable.
- `moderate`: Shared suspicious domain/IP, shared URL (non-suspicious), shared MD5/SHA-1, single-case active feed match, or `conflicting_match`.
- `strong`: Exact attachment SHA-256 shared across 2+ cases, active feed match on SHA-256 or multi-case IOC, or suspicious URL shared across 2+ cases.

## 5. Offline Feed Match Statuses

- `matched` — Active non-expired match(es) with consistent classification across feeds.
- `no_match` — At least one feed is imported, none contain the indicator.
- `feed_unavailable` — No local feeds have been imported yet.
- `expired_match` — All matching feed entries have `expires_at < now`.
- `conflicting_match` — Active entries from multiple feeds disagree on classification (provenance preserved, never silently merged).
