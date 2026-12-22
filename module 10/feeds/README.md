# PhishTriage Module 10 — Bundled Synthetic Threat Intelligence Feeds

All files under `feeds/samples/` contain **100% synthetic, harmless indicators** created solely for offline testing, education, and demonstration of Module 10:

- Reserved domains only (`.example`, `.invalid`).
- Documentation IP ranges only (RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; RFC 3849: `2001:db8::/32`).
- Zero real malware, zero live malicious infrastructure, zero external network calls.

## Included Feeds

1. `synthetic_threat_feed.json` — Primary synthetic JSON feed demonstrating phishing domains, URLs, documentation IPs, emails, MD5/SHA-1/SHA-256 hashes, and an expired indicator.
2. `synthetic_threat_feed.csv` — Synthetic CSV feed following `type,value,classification,confidence,tags,expires_at,description`.
3. `synthetic_secondary_feed.json` — Secondary synthetic JSON feed overlapping with `synthetic_threat_feed.json` to demonstrate multi-source provenance and **conflicting classifications**.

## Security Rules

- Feeds are imported strictly offline (JSON or CSV only).
- Remote URLs, path traversal, symlinks, excessive nesting depth, and oversized payloads are rejected.
- A feed match represents a claim from the identified intelligence source — not an independently verified malicious verdict.
