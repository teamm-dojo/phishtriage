# PhishTriage — College Presentation Deck
### Module 05: Email Authentication (SPF, DKIM & DMARC)

---

## Slide 1: Title Slide

- **Project:** **PhishTriage** — Phishing Email Header & Attachment Triage Workbench
- **Stage:** **Module 05 — Email Authentication**
- **Tech Stack:** Python `3.11`, Flask `3.0.2`, SQLite, Python stdlib (`socket`, `struct`, `re`, `dataclasses`), Vanilla JS, Pytest
- **New External Dependencies:** **None**

**Speaker Notes:**
Introduce Module 05 as PhishTriage's first dedicated security analysis module. Modules 01–04 built the app, structural email parser, SQLite case store, and ingestion pipeline; Module 05 evaluates sender authenticity using SPF, DKIM, DMARC, and visible `From` domain alignment.

---

## Slide 2: Why Module 05 Was Needed

- Email headers are easy to spoof—an attacker can set `From: Example Bank <support@bank.example>` from an unrelated server.
- Before Module 05:
  - Module 02 preserved raw `Authentication-Results` strings, but did **not** interpret `spf`, `dkim`, `dmarc`, `Received-SPF`, or `DKIM-Signature` tags.
  - There was no check for **DMARC alignment** (e.g., `SPF=Pass` on `unknown.example` while visible `From` claims `bank.example`).
- **Goal:** Analyze authentication evidence deterministically, stay offline by default, and clearly separate **reported** vs. **independently verified** results.

**Speaker Notes:**
Emphasize the classic phishing bypass: an attacker registers `unknown.example`, configures valid SPF for `unknown.example`, and spoofs `From: support@bank.example`. SPF passes, yet DMARC alignment fails!

---

## Slide 3: Progression (Module 04 → Module 05)

| Aspect | After Module 04 | After Module 05 |
| --- | --- | --- |
| Auth Inspection | Raw `Authentication-Results` list only | Full SPF, DKIM, DMARC & alignment engine (`app/auth/`) |
| Header Coverage | Basic `From` / `Return-Path` mismatch | RFC 8601 `Authentication-Results`, RFC 7208 `Received-SPF`, RFC 6376 `DKIM-Signature` |
| DNS Lookup Mode | None | Offline default (`NullDnsResolver`), optional `UdpDnsTxtResolver` |
| Persistence | Parser findings only | Persists `source_module="email_auth"` findings in SQLite |
| REST API & UI | `/parse`, `/api/cases/*`, `/api/ingestion/*` | + `/api/auth/analyze`, `/api/auth/dkim-check`, `/api/cases/<id>/auth`, `/auth` page |
| Automated Tests | 83 passed | **98 passed** (+15 new) |

**Speaker Notes:**
Highlight that Module 05 plugs directly into Module 02 (`ParsedEmail`), Module 03 (`CaseRepository`), and Module 04 (`IngestionService`) with zero breaking changes.

---

## Slide 4: Architecture Overview

```text
  Incoming Email (.eml / raw / case / ingestion)
                       │
                       ▼
           Module 02 — EmailParser
        (unfolded headers & addresses)
                       │
                       ▼
      Module 05 — EmailAuthAnalyzer (app/auth/)
       ├── header_parser.py  (Auth-Results, Received-SPF, DKIM-Sig)
       ├── analyzer.py       (Alignment, trust conflicts, findings)
       └── dns_resolver.py   (NullDnsResolver default | UdpDnsTxtResolver)
                       │
        ┌──────────────┴──────────────┐
        ▼                             ▼
  REST API & /auth UI        Module 03 SQLite findings
  (/api/auth/*)              (source_module="email_auth")
```

**Speaker Notes:**
Walk through the data flow: headers extracted by Module 02 enter `EmailAuthAnalyzer`, which builds typed `SpfEvidence`, `DkimEvidence`, `DmarcEvidence`, and `AuthFindingSignal` objects.

---

## Slide 5: The Three Pillars — SPF, DKIM & DMARC

1. **SPF (Sender Policy Framework):** *"Is this sending server authorized for the envelope sender's domain?"*
   - Parsed from `Authentication-Results` (`spf=...`, `smtp.mailfrom`, `smtp.helo`) and `Received-SPF` (`client-ip`, `envelope-from`, `mechanism`).
2. **DKIM (DomainKeys Identified Mail):** *"Is the email's digital signature valid and intact?"*
   - Reads reported `dkim=...` results and structurally inspects `DKIM-Signature` tags (`v`, `a`, `d`, `s`, `h`, `bh`, `b`), flagging weak `rsa-sha1` or unsigned `From` headers.
3. **DMARC (Alignment & Conformance):** *"Does the authenticated SPF or DKIM identity align with the visible `From` domain?"*
   - Checks exact and organizational-domain alignment (e.g., `mail.bank.example` aligns with `bank.example`, whereas `unknown.example` does **not**).

**Speaker Notes:**
Reinforce the core DMARC insight: passing SPF for an attacker-controlled domain is not alignment.

---

## Slide 6: Example Detection Scenario (`bank.example` vs `unknown.example`)

| Authentication Check | Result |
| --- | --- |
| Visible `From` domain | `bank.example` |
| SPF authenticated domain | `unknown.example` |
| SPF reported result | `Pass` |
| DKIM reported result | `Fail` |
| DMARC reported result | `Fail` |
| Domain alignment | **Mismatch** |
| Independent verification | **Not verified** |
| Analysis mode | **Offline** |

**Generated Findings:** `dkim_fail`, `dmarc_fail`, `sender_identity_mismatch`, `potential_sender_spoofing`.

**Speaker Notes:**
Walk through this exact synthetic case (`phish-dmarc-alignment-mismatch`) in the codebase: even with `spf=pass`, DMARC alignment fails because `unknown.example` does not match `bank.example`.

---

## Slide 7: Header Trust & Structural Verification Guardrails

- **Headers can be forged:** Upstream relays or attackers can inject fake `Authentication-Results: spf=pass` headers.
  - PhishTriage checks across **multiple** `Authentication-Results` headers and flags `conflicting_auth_headers` + `dmarc_alignment_inconsistency`.
- **Reported != Independently Verified:**
  - Every `AuthAnalysisResult` explicitly sets `independent_verification: false` and `verification_status: "not_verified"` (or `"dns_policy_checked"` when DNS is enabled).
- **Structural DKIM != Cryptographic Verification:**
  - `parse_dkim_signature_header()` inspects tag completeness (`v`, `a`, `d`, `s`, `h`, `bh`, `b`) and explicitly sets `cryptographic_verified: false`.

**Speaker Notes:**
Faculty often ask if inspecting `DKIM-Signature` tags verifies the RSA signature. Be crystal clear: structural inspection checks tags and whether `From` is signed; cryptographic verification requires live/cached DKIM public keys and canonicalized body hashing.

---

## Slide 8: Offline-First & Pluggable `DnsTxtResolver`

- **Default (`PHISHTRIAGE_AUTH_ENABLE_DNS=false`):**
  - Uses `NullDnsResolver` — **zero outbound network packets**.
  - Verified by `test_offline_mode_never_opens_sockets` monkeypatching `socket.socket`.
- **Optional DNS-Assisted Mode (`enable_dns=True`):**
  - Uses stdlib `UdpDnsTxtResolver` (or an injectable mock `DnsTxtResolver` protocol for deterministic testing) to query:
    - SPF TXT (`domain`)
    - DKIM public key TXT (`<selector>._domainkey.<domain>`)
    - DMARC policy TXT (`_dmarc.<domain>`)

**Speaker Notes:**
Explain why the protocol-based `DnsTxtResolver` design (`NullDnsResolver` vs `UdpDnsTxtResolver` vs test mock) keeps tests fast and deterministic with zero third-party DNS libraries.

---

## Slide 9: API Endpoints, Persistence & Dedicated `/auth` UI

- **Dedicated Endpoints:**
  - `POST /api/auth/analyze` — accepts `.eml` upload, JSON `raw_email`/`parsed_email`, form, or raw RFC 5322 body.
  - `POST /api/auth/dkim-check` — standalone structural inspection of a raw `DKIM-Signature` header.
  - `GET /api/cases/<case_id>/auth` — evaluates authentication and returns persisted `email_auth` findings.
- **Dedicated Page (`/auth` via `Menu +`):**
  - Displays 6 summary cards (SPF, DKIM, DMARC, Domain Alignment, Independent Verification, Analysis Mode), metadata grid, findings badges, and DKIM-Signature table.
  - Case Detail on `/cases` displays auth badges and an **Open in Auth** deep link.

**Speaker Notes:**
Show how separating `/auth` into its own page and API keeps the workbench uncluttered while still persisting findings automatically when cases are created or ingested.

---

## Slide 10: Verification & Live Demo Flow

- **Test Coverage:** `tests/test_auth_parser.py`, `tests/test_auth_analyzer.py`, `tests/test_auth_api.py` (**15 Module 05 tests passing**).
- **Synthetic Samples Added (3):**
  - `benign-auth-aligned-pass`
  - `phish-dmarc-alignment-mismatch`
  - `phish-spf-dkim-dmarc-fail`
- **Live Demo (90 seconds):**
  1. Open `Menu +` → **Ingestion & Samples** → import `phish-dmarc-alignment-mismatch` (save as case).
  2. Open **Cases** (`/cases`) → click case → show `SPF: PASS`, `DKIM: FAIL`, `DMARC: FAIL`, `Alignment: MISMATCH`.
  3. Click **Open in Auth** (`/auth?case_id=...`) → inspect alignment details, findings, and caveats.
- **Key Takeaway:** Authentication failures are strong warning signals, not standalone proof of phishing—and passing auth never guarantees safety.
