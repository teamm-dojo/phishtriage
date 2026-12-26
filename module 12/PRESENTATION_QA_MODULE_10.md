# PhishTriage Module 10 — Presentation Q&A (28 Questions)

1. **What is the core difference between an observable and a confirmed malicious IOC?**
   An observable is any technical artifact extracted from an email (e.g., a domain, IP, URL, or hash). It is not automatically malicious. Module 10 tracks `observed`, `suspicious`, `feed_listed`, and feed-specific classifications separately so analysts avoid treating benign senders or internal IPs as threats.

2. **Which indicator types does Module 10 support?**
   Eight explicit types: `ipv4`, `ipv6`, `domain`, `url`, `email`, `md5`, `sha1`, and `sha256`.

3. **Why does Module 10 avoid scanning raw body text for arbitrary 32- or 64-character hex strings?**
   Arbitrary hex strings frequently appear as message IDs, tracking tokens, or UUID fragments. Only contextual validated hashes from parsed attachments, Module 07 inspection, Module 08 YARA matches, Module 09 evidence, or imported feeds are recorded as hash IOCs.

4. **How are deterministic IOC identifiers generated?**
   `stable_ioc_id()` computes `IOC-<TYPE>-<sha256(json({"type": type, "value": canonical}))[:24]>`. Timestamps are excluded so observations across different cases always resolve to the same registry row.

5. **How does `occurrence_count` differ from `distinct_case_count`?**
   `occurrence_count` counts unique observations across analyzers/locations/cases (rows in `ioc_occurrences`). `distinct_case_count` counts distinct cases linked to the IOC (rows in `ioc_case_links`). Seeing a domain 4 times inside Case 1 yields `occurrence_count=4` and `distinct_case_count=1`.

6. **How does IPv6 normalization work?**
   Using Python's `ipaddress.ip_address()`, expanded addresses such as `2001:0db8:0000:0000:0000:0000:0000:0001` normalize to canonical compressed form `2001:db8::1`.

7. **How are private and documentation IP addresses handled?**
   IPs are classified as `public`, `private` (including CGNAT `100.64.0.0/10`), `loopback`, `link_local`, `multicast`, `reserved`, `documentation` (RFC 5737 / RFC 3849), or `unspecified`. Non-public IPs are flagged `is_internal_or_special=True` and excluded from default cross-case threat correlation.

8. **Why doesn't Module 10 merge subdomains using last-two-label truncation?**
   Naive truncation wrongly merges unrelated tenants (e.g., on multi-tenant hosting or public suffixes). Module 10 preserves exact validated hostnames (lowercased, trailing dots stripped, punycode canonicalized).

9. **How are Internationalized Domain Names (IDNs) handled?**
   Both Unicode (`bücher.example`) and ASCII punycode (`xn--bcher-kva.example`) convert to canonical ASCII punycode so they deduplicate identically, while preserving `unicode_form` and tagging `internationalized_domain` and `punycode`.

10. **How are URLs normalized without losing meaningful distinctions?**
    Scheme and host are lowercased, default ports (`:80` for HTTP, `:443` for HTTPS) are removed, non-default ports are kept, and both paths and query parameters are preserved verbatim so distinct destinations remain distinct IOCs.

11. **Which URL schemes are rejected?**
    Only `http` and `https` are accepted. Dangerous or unsupported schemes including `javascript:`, `data:`, `vbscript:`, `file:`, `ftp:`, `ftps:`, `gopher:`, `dict:`, and `ldap:` are rejected.

12. **How are credentials and sensitive tokens protected in displayed URLs?**
    `redact_url_sensitive_parts()` masks `user:pass@` userinfo and sensitive query parameter values (`token`, `password`, `api_key`, `session`, `jwt`, etc.) with `[REDACTED]` before defanging the display value.

13. **Why does email normalization preserve local-part case?**
    RFC 5321 allows the local-part to be case-sensitive. Only the domain component is lowercased; provider-specific alias collapsing (like removing dots) is intentionally avoided.

14. **Why are MD5, SHA-1, and SHA-256 kept separate?**
    Different algorithms have different collision resistance and lengths (32/40/64 hex). MD5 and SHA-1 carry deprecation warnings; SHA-256 is preferred for strong file correlation.

15. **How does Module 10 avoid re-running native YARA scans?**
    `IngestionService` runs each analyzer and `YaraEngine.scan_email()` once per message and passes `precomputed_analysis` to `CaseRepository.create_case()`, which reuses those objects for findings, rule engine, and IOC extraction. Verified by monkeypatch assertion (`scan_calls == 1`).

16. **How did Module 10 fix the Module 09 concurrency limitation?**
    `CaseRepository.save_rule_findings()` now checks existing IDs strictly inside `BEGIN IMMEDIATE` and claims uniqueness via a new `finding_identities` table with `PRIMARY KEY (case_id, source_module, external_finding_id)` and bounded retry on SQLite lock contention.

17. **What happens to pre-existing duplicate findings in legacy Module 09 databases?**
    Legacy rows in `findings` are preserved without silent deletion during migration. `finding_identities` is backfilled with `INSERT OR IGNORE`, and duplicate counts are logged as a warning.

18. **Why does Module 10 use `ioc_schema_migrations` instead of adding v2 to Module 03's `schema_migrations`?**
    Inherited Module 03 tests (`test_migrations.py` and `test_storage.py`) assert `get_applied_versions(conn) == {1}` and test appending a synthetic v2. Using a dedicated `ioc_schema_migrations` table preserves all 237 inherited tests unmodified while keeping Module 10 migrations atomic, versioned, and idempotent.

19. **How does Module 10 preserve Module 03's `GET /api/cases/<id>/iocs` API contract?**
    `items` continues to return legacy `case_iocs` associations (satisfying existing Module 03 tests), while the JSON response is enriched with `extracted_iocs`, `total_extracted`, and `summary` from Module 10's unified registry.

20. **What significance labels does `IOCCorrelator` assign instead of risk scores?**
    Four contextual labels: `informational`, `weak`, `moderate`, and `strong`. Common public infrastructure (e.g., `gmail.com`) and private/documentation IPs are downgraded to `informational` and excluded by default from high-significance correlation.

21. **Does sharing an indicator across cases prove the same attacker or campaign?**
    No. Correlation outputs explicitly state that matches represent *shared evidence or potential associations*, never confirmed attribution.

22. **How are archived cases represented in cross-case correlations?**
    By default (`include_archived=true`), archived cases remain visible with `is_archived=True` and an `[ARCHIVED]` note in the explanation. Callers may pass `include_archived=false` to exclude them.

23. **What offline feed formats and import modes are supported?**
    Local JSON and CSV feeds only. `strict` mode rolls back the entire import transaction if any row is invalid; `partial` mode explicitly imports valid rows and reports bounded per-row errors.

24. **What are the five feed match statuses?**
    `matched`, `no_match`, `feed_unavailable`, `expired_match`, and `conflicting_match`.

25. **How does Module 10 handle conflicting feed classifications?**
    It preserves every feed's independent attribution in `feed_indicators` (keyed by `(feed_id, indicator_type, canonical_value)`) and flags `conflicting_match` rather than silently overwriting one feed with another.

26. **Which security controls protect feed imports and CSV exports?**
    Remote URLs, path traversal, symlinks, non-`.json`/`.csv` extensions, payloads > 5 MB, record counts > 10,000, and JSON nesting > 6 are rejected. CSV exports neutralize formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`) with a leading `'`.

27. **How is XSS prevented in the IOC Intelligence frontend?**
    `app/static/js/ioc.js` exclusively uses `createElement`, `textContent`, and `replaceChildren` (verified by automated test checking absence of `innerHTML`, `outerHTML`, `document.write`, `eval(`, `insertAdjacentHTML`). All URLs are rendered defanged as non-clickable text.

28. **How is Module 10 ready for Module 11 (Risk Scoring)?**
    It keeps `risk_score=None` and `threat_class=None` while exposing structured `significance`, `feed_match_status`, `confidence`, `trust_level`, `verification_status`, `related_finding_ids`, and `overlapping_evidence` to prevent double-counting.
