# PhishTriage — Module 05 Implementation Guide: Email Authentication

## Overview

Module 05 analyzes sender authenticity for incoming emails by inspecting **SPF**, **DKIM**, and **DMARC** evidence from parsed Module 02 headers, evaluating domain alignment against the visible `From` domain, and emitting structured security findings persisted via Module 03 (`source_module="email_auth"`).

---

## Architecture & Pipeline

```text
Incoming email
    ↓
Module 02 — Extract headers (From, Return-Path, Authentication-Results, Received-SPF, DKIM-Signature)
    ↓
Module 05 — EmailAuthAnalyzer (app/auth/)
    ├── header_parser.py  (RFC 8601 Authentication-Results, RFC 7208 Received-SPF, RFC 6376 DKIM-Signature)
    ├── analyzer.py       (SPF/DKIM/DMARC evaluation, organizational domain alignment, finding signals)
    └── dns_resolver.py   (NullDnsResolver by default; optional UdpDnsTxtResolver when enabled)
    ↓
Generate security findings (source_module="email_auth")
    ↓
Module 03 — Store findings in SQLite (cases / findings)
```

---

## Important Security & Triage Caveats

1. **Reported vs. Independently Verified:** Header-based results (`Authentication-Results`, `Received-SPF`) are explicitly labeled `independent_verification: false` (`verification_status: "not_verified"` in offline mode). Upstream relays or attackers can forge headers.
2. **Structural DKIM != Cryptographic Verification:** `parse_dkim_signature_header()` validates tag completeness (`v`, `a`, `d`, `s`, `h`, `bh`, `b`), algorithm strength, and whether `From` is signed. It sets `cryptographic_verified: false`.
3. **Offline by Default:** `PHISHTRIAGE_AUTH_ENABLE_DNS` defaults to `false` (`NullDnsResolver`), ensuring zero outbound network traffic during normal parsing, ingestion, and case creation.
4. **Non-Deterministic Indicator:** Authentication failures are strong warning signals, not standalone proof of phishing; conversely, passing SPF/DKIM/DMARC does not prove an email is benign (e.g., compromised or lookalike domains).

---

## API Endpoints & UI Route

- `GET /auth` — Dedicated Email Authentication page calling `POST /api/auth/analyze` and `POST /api/auth/dkim-check` (also supports `?case_id=<id>`).
- `POST /api/auth/analyze` — Accepts multipart `file`, JSON `{"raw_email": ...}` or `{"parsed_email": ...}`, form `raw_email`, or raw RFC 5322 body; returns `AuthAnalysisResult` JSON.
- `POST /api/auth/dkim-check` — Accepts JSON `{"dkim_signature": "..."}` for standalone structural DKIM-Signature tag inspection.
- `GET /api/cases/<case_id>/auth` — Evaluates and returns Module 05 authentication details alongside persisted `email_auth` findings for the case.
