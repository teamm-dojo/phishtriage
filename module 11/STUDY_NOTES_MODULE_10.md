# PhishTriage Study Notes — Module 10: IOC Extraction and Correlation Engine

## 1. What Is an IOC vs. an Observable?

An **Indicator of Compromise (IOC)** is a technical artifact associated with suspicious or malicious activity (for example, a phishing URL, C2 IP address, or malicious attachment SHA-256). An **observable** is simply an artifact *seen* in telemetry or email evidence.

Key SOC principle implemented in Module 10:
> **Every extracted indicator starts as an observable, not a confirmed malicious IOC.**

Module 10 explicitly separates classifications:
- `observed` — Seen in an email without malicious context.
- `suspicious` — Flagged by upstream analysis (e.g., URL/attachment/YARA/rule findings).
- `feed_listed` — Matched against a locally imported offline threat intelligence feed.
- `unknown` / `benign` / feed-specific labels (`phishing`, `credential_phishing`, `malware`, `spam`, `c2`, `impersonation`, `redirect`).

## 2. Supported Indicator Types

Module 10 supports 8 explicit types:
- `ipv4`, `ipv6` (validated via Python's `ipaddress`)
- `domain` (lowercase ASCII/punycode, trailing root dot stripped, subdomains preserved)
- `url` (`http`/`https` only, default ports stripped, path & query preserved)
- `email` (local-part case preserved per RFC 5321, domain lowercased)
- `md5` (32 hex), `sha1` (40 hex), `sha256` (64 hex — preferred strong file indicator)

Arbitrary hexadecimal strings found in email body text are **never** invented as file hashes.

## 3. Extraction Without Duplicating Analyzers

`IOCExtractor` consumes outputs already produced by previous modules:
- **Module 02 (`parser`)**: `From`, `Sender`, `Return-Path`, `Reply-To`, `Received` hop IPs/relays/HELO, and contextual attachment hashes.
- **Module 05 (`email_auth`)**: SPF/DKIM/DMARC domains while preserving `reported`/`not_verified` trust status.
- **Module 06 (`url_analyzer`)**: Extracted URLs, redirect chains, and hosts (strictly offline).
- **Module 07 (`attachment_inspector`)**: In-memory attachment hashes; marks `historical_case_metadata` when raw bytes were unavailable.
- **Module 08 (`yara_engine`)**: Matched attachment SHA-256 and rule IDs; preserves `UNAVAILABLE`/`SKIPPED` states.
- **Module 09 (`rule_engine`)**: Deterministic `finding_id`, trust/verification level, and evidence-overlap notes for future Module 11 scoring.

## 4. Normalization & Defanging

- **Canonical value** is used internally for exact matching and SQLite uniqueness (e.g., `2001:0db8:0000::0001` → `2001:db8::1`, `Suspicious.Example.` → `suspicious.example`, `bücher.example` ↔ `xn--bcher-kva.example`).
- **Display value** is safely **defanged** so SOC analysts cannot accidentally click malicious links (`https://suspicious.example/login` → `hxxps://suspicious[.]example/login`, `sender@evil.example` → `sender[@]evil[.]example`).
- Credentials (`user:pass@`) and sensitive query parameters (`token`, `password`, `api_key`, etc.) are masked with `[REDACTED]` in display values.

## 5. Deduplication & Deterministic Identity

- `stable_ioc_id()` hashes `(indicator_type, canonical_value)` — **no timestamps**.
- `stable_occurrence_id()` hashes `(ioc_id, case_id, source_module, source_analyzer, evidence_location, target_id, related_finding_id)` — retries do not create duplicate observations, while independent observations from different analyzers remain preserved.
- **Occurrence count** ≠ **distinct case count**: one domain seen 5 times in Case 1 still has `distinct_case_count = 1`.

## 6. SQLite Schema & Concurrency-Safe Deduplication

Module 10 uses its own versioned table (`ioc_schema_migrations` v1), leaving Module 03's `schema_migrations` untouched:
- `ioc_registry` (`UNIQUE(indicator_type, canonical_value)`)
- `ioc_case_links` (`PRIMARY KEY(case_id, ioc_id)`)
- `ioc_occurrences` (`PRIMARY KEY(occurrence_id)`)
- `threat_feeds`, `feed_indicators` (`UNIQUE(feed_id, indicator_type, canonical_value)`), `feed_imports`
- `finding_identities` (`PRIMARY KEY(case_id, source_module, external_finding_id)`) — resolves Module 09's documented concurrency race inside `BEGIN IMMEDIATE` without deleting legacy duplicate rows.

## 7. Cross-Case Correlation & False Positives

`IOCCorrelator` finds cases sharing exact canonical indicators and rates **contextual significance** (`informational`, `weak`, `moderate`, `strong`):
- Private, loopback, link-local, and RFC 5737/3849 **documentation IPs** are tagged and excluded from default threat correlation.
- **Common public infrastructure** (e.g., `gmail.com`, `outlook.com`, `cloudflare.com`) is tagged `common_infrastructure` and rated `informational` so unrelated users of the same webmail provider are not falsely correlated.
- Shared evidence suggests a *potential association*, **never** confirmed attacker attribution.

## 8. Offline Threat Intelligence Feeds

- Supports local JSON and CSV feeds only (zero outbound network calls, zero API keys).
- Enforces file size (5 MB), record count (10,000), JSON nesting depth (6), symlink/traversal guards, and explicit `strict` (atomic rollback) vs. `partial` import modes.
- Distinguishes 5 feed match states: `matched`, `no_match`, `feed_unavailable`, `expired_match`, `conflicting_match`.
- Preserves separate source attribution when two feeds disagree — never silently overwrites one claim with another.

## 9. Security Controls Summary

- Offline-only (tested by monkeypatching `socket.create_connection` and `socket.getaddrinfo`).
- Parameterized SQL + escaped `LIKE` wildcards + allowlisted sort fields.
- Safe DOM rendering (`createElement`, `textContent`, `replaceChildren` — no `innerHTML`).
- CSV formula injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n` prefixed with `'`).

## 10. Integration with Module 11

Module 10 preserves `risk_score = None` and `threat_class = None`. It supplies Module 11 with normalized significance labels, feed match status/confidence, trust/verification status, `related_finding_ids`, and `overlapping_evidence` so future risk scoring avoids double-counting evidence already captured by Module 09.
