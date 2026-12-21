# PhishTriage Study Notes — Module 05 (Email Authentication)

These notes explain the email authentication concepts, RFC header formats, domain alignment logic, trust caveats, and implementation details behind **Module 05 — Email Authentication** in PhishTriage.

---

## 1. Big Picture: Where Module 05 Fits

Modules 01–04 focused on infrastructure, RFC 5322/MIME structure, SQLite storage, and safe ingestion. **Module 05 is the first dedicated security analysis module**—answering: *"Is the claimed sender authentic, or is this email potentially spoofed?"*

```text
Incoming Email (.eml / raw / MBOX)
        │
        ▼
Module 02 (app/parser/) ──▶ ParsedEmail (From, Return-Path, Authentication-Results, Received-SPF, DKIM-Signature)
        │
        ▼
Module 05 (app/auth/)
 ├── header_parser.py   ──▶ Parse Auth-Results, Received-SPF, DKIM-Signature tags
 ├── analyzer.py        ──▶ Evaluate SPF/DKIM/DMARC, domain alignment, conflicts, findings
 └── dns_resolver.py    ──▶ NullDnsResolver (offline default) or UdpDnsTxtResolver
        │
        ├──▶ REST API & /auth UI (POST /api/auth/analyze, /dkim-check, GET /api/cases/<id>/auth)
        └──▶ Module 03 SQLite findings (source_module="email_auth")
```

---

## 2. The Three Authentication Mechanisms

### A. SPF — Sender Policy Framework (RFC 7208)
- **Question:** *Is the sending server IP authorized to send email for the SMTP envelope sender's domain?*
- **Where PhishTriage reads evidence:**
  1. `Authentication-Results` clauses with method `spf` (`smtp.mailfrom`, `smtp.helo`, `reason`).
  2. `Received-SPF` headers (`result`, `client-ip`, `envelope-from`, `helo`, `mechanism`).
- **Common results:** `pass`, `fail`, `softfail` (`~all`), `neutral`, `none`, `temperror`, `permerror`, `missing`.

### B. DKIM — DomainKeys Identified Mail (RFC 6376)
- **Question:** *Is the email's digital signature valid, and have signed headers/body remained intact?*
- **Where PhishTriage reads evidence:**
  1. `Authentication-Results` clauses with method `dkim` (`header.d`, `header.s`, `header.i`, `reason`).
  2. Raw `DKIM-Signature` headers inspected structurally by `parse_dkim_signature_header()`.
- **Structural checks performed:**
  - Required tags present: `v=1`, `a=` (algorithm), `d=` (signing domain), `s=` (selector), `h=` (signed headers), `bh=` (body hash), `b=` (signature bytes).
  - Flags weak algorithm `rsa-sha1`.
  - Flags when `from` is **missing** from `h=` (attacker could alter `From:` without breaking the signature).
  - Checks `i=` identity domain matches `d=` and `x=` expiration is after `t=` timestamp.
  - **Important:** `cryptographic_verified` is always `False`—tag checks are structural, not RSA/Ed25519 signature verification.

### C. DMARC — Domain-based Message Authentication, Reporting and Conformance (RFC 7489)
- **Question:** *Does the SPF- or DKIM-authenticated domain **align** with the visible `From` domain?*
- **Why alignment matters (classic bypass):**
  - Visible `From`: `support@bank.example`
  - SPF-authenticated domain: `alerts@unknown.example` (`SPF=Pass`)
  - DKIM: `Fail`
  - Result: **DMARC = Fail** and **`domain_alignment = "mismatch"`**, because `unknown.example` does not match `bank.example`.
- **Relaxed vs. strict alignment (`domains_align()`):**
  - Relaxed (default): compares organizational domains (`organizational_domain()`), so `mail.bank.example` aligns with `bank.example` (including multi-part TLDs like `co.uk`).
  - Strict: requires exact domain equality.

---

## 3. Header Trust & Forgery Caveats

1. **Headers can be forged:** An attacker or rogue relay can prepend a fake `Authentication-Results: spf=pass` header.
2. **Multiple headers conflict check:** `_detect_header_trust_warnings()` compares results across all `Authentication-Results` headers and emits `conflicting_auth_headers` if one header says `spf=pass` and another says `spf=fail`.
3. **Inconsistent DMARC check:** If a header claims `dmarc=pass` while neither SPF nor DKIM aligns with the visible `From` domain, Module 05 emits `dmarc_alignment_inconsistency` (`HIGH`).
4. **Explicit labels:** `AuthAnalysisResult` always surfaces `analysis_mode` (`"offline"` vs `"dns_assisted"`), `independent_verification: false`, and `verification_status` (`"not_verified"` vs `"dns_policy_checked"`).

---

## 4. Offline Default & Optional DNS (`app/auth/dns_resolver.py`)

- **Default:** `PHISHTRIAGE_AUTH_ENABLE_DNS=false` → uses `NullDnsResolver` (zero sockets opened).
- **Optional DNS mode:** `UdpDnsTxtResolver` crafts a minimal stdlib UDP DNS TXT packet (`QTYPE=16`) to inspect:
  - `<domain>` for `v=spf1`
  - `<selector>._domainkey.<domain>` for DKIM public key `p=`
  - `_dmarc.<domain>` (falling back to `_dmarc.<org_domain>`) for `v=DMARC1; p=...; sp=...`

---

## 5. Security Findings Emitted (`source_module="email_auth"`)

| Finding Type | Severity | Trigger |
| --- | --- | --- |
| `spf_fail` / `spf_softfail` | `HIGH` / `MEDIUM` | Reported SPF `fail` or `softfail` |
| `dkim_fail` | `HIGH` | Reported DKIM `fail` |
| `dkim_structural_issue` | `MEDIUM` | Missing DKIM tags, `rsa-sha1`, unsigned `From`, invalid timestamps |
| `dmarc_fail` | `HIGH` | Reported DMARC `fail` |
| `sender_identity_mismatch` | `HIGH` / `MEDIUM` | `domain_alignment == "mismatch"` |
| `dmarc_alignment_inconsistency` | `HIGH` | Header claims `dmarc=pass` with unaligned SPF/DKIM |
| `potential_sender_spoofing` | `HIGH` | 2+ auth failures, or failure + alignment mismatch |
| `conflicting_auth_headers` | `MEDIUM` | Multiple `Authentication-Results` disagree |
| `missing_auth_evidence` | `INFO` | No SPF, DKIM, or DMARC headers present |

---

## 6. Key Endpoints & Numbers

- **New package:** `app/auth/` (5 files) + `app/auth_api.py`
- **Endpoints:** `POST /api/auth/analyze`, `POST /api/auth/dkim-check`, `GET /api/cases/<case_id>/auth`, UI page `GET /auth`
- **Synthetic fixtures:** `benign-auth-aligned-pass`, `phish-dmarc-alignment-mismatch`, `phish-spf-dkim-dmarc-fail`
- **Tests:** `+15` tests (`test_auth_parser.py`, `test_auth_analyzer.py`, `test_auth_api.py`), total `98` at Module 05 completion.
