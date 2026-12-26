# College Presentation & Viva Q&A — PhishTriage (Module 05)

Likely faculty, evaluator, and viva questions for **Module 05 — Email Authentication (SPF, DKIM, DMARC)**, with concise answers grounded in the actual codebase.

---

## 1. Core Concepts (SPF, DKIM, DMARC)

**Q1. What is the difference between SPF, DKIM, and DMARC in plain terms?**
> **SPF** checks whether the sending server IP is authorized by the SMTP envelope sender's domain (`Return-Path`). **DKIM** uses a digital signature (`DKIM-Signature`) to verify the signing domain (`d=`) and integrity of signed headers/body. **DMARC** enforces **alignment**—requiring at least one passing SPF or DKIM identity to match the visible `From` domain the user sees.

**Q2. How can an email have `SPF=Pass` and still fail DMARC?**
> SPF checks the **envelope sender / `Return-Path`** domain, not the visible `From` header. If an attacker sends from `alerts@unknown.example` on a server authorized by `unknown.example`, SPF passes—but because `unknown.example` does not align with the visible `From: support@bank.example`, DMARC fails (`domain_alignment="mismatch"`).

**Q3. If SPF, DKIM, and DMARC all pass, does that mean the email is safe?**
> No. Threat actors can register lookalike domains (e.g., `northw1nd.example`) or send from compromised legitimate accounts with valid SPF, DKIM, and DMARC. Authentication proves domain authorization/alignment, not benign intent.

---

## 2. Implementation & Parsing Details

**Q4. Where does Module 05 live, and how does it reuse Module 02?**
> Module 05 lives in `app/auth/` (`models.py`, `header_parser.py`, `dns_resolver.py`, `analyzer.py`) and `app/auth_api.py`. It consumes Module 02's `ParsedEmail` (`unfolded_headers`, `sender`, `return_path`, `envelope_sender`, `authentication_results`) instead of re-parsing the raw RFC 5322 message.

**Q5. Which email headers does `app/auth/header_parser.py` parse?**
> It parses RFC 8601 `Authentication-Results` (supporting quoted strings, RFC 5322 parenthesized comments, and multiple headers), RFC 7208 `Received-SPF` (`result`, `client-ip`, `envelope-from`, `helo`, `mechanism`), and RFC 6376 `DKIM-Signature` (`v`, `a`, `d`, `s`, `c`, `h`, `bh`, `b`, `i`, `t`, `x`).

**Q6. How does DMARC organizational-domain alignment work in `app/auth/analyzer.py`?**
> `domains_align()` compares the authenticated domain (`spf.authenticated_domain` or `dkim.signing_domains`) against `visible_from_domain`. In relaxed mode (default), `organizational_domain()` normalizes subdomains (including common multi-part TLDs like `co.uk` or `com.au`) so `mail.bank.example` aligns with `bank.example`, whereas `unknown.example` produces `mismatch`.

---

## 3. Trust Model & Security Caveats

**Q7. Does PhishTriage cryptographically verify DKIM signatures?**
> No, and the code explicitly labels that limitation. `parse_dkim_signature_header()` performs **structural inspection** (checking required tags `v`, `a`, `d`, `s`, `h`, `bh`, `b`, weak `rsa-sha1`, unsigned `From` header, and timestamp/expiration sanity) and sets `cryptographic_verified=False` and `independent_verification=False`.

**Q8. Why do you distinguish "reported" results from "independently verified" results?**
> `Authentication-Results` and `Received-SPF` are plain email headers added by receiving MTAs. A sender or rogue upstream hop can inject a forged `Authentication-Results: spf=pass` header. Reporting `independent_verification: false` ensures analysts treat header claims cautiously, and `_detect_header_trust_warnings()` flags conflicting results across multiple headers.

**Q9. What findings does Module 05 generate and persist in SQLite?**
> `EmailAuthAnalyzer._generate_findings()` emits `AuthFindingSignal` objects (`spf_fail`, `spf_softfail`, `dkim_fail`, `dkim_structural_issue`, `dmarc_fail`, `sender_identity_mismatch`, `dmarc_alignment_inconsistency`, `potential_sender_spoofing`, `conflicting_auth_headers`, `missing_auth_evidence`). `CaseRepository.create_case()` persists them in the `findings` table under `source_module="email_auth"`.

---

## 4. Offline Guarantee & Optional DNS

**Q10. How is DNS handled without violating PhishTriage's offline-by-default design?**
> `PHISHTRIAGE_AUTH_ENABLE_DNS` defaults to `false`, which binds `NullDnsResolver` (`lookup_txt()` returns `[]` with zero network I/O). Only when `enable_dns=True` is explicitly passed or configured does `EmailAuthAnalyzer` use `UdpDnsTxtResolver` (built purely on Python stdlib `socket` + `struct` for TXT records) or a custom `DnsTxtResolver` implementation.

**Q11. How did you prove offline mode makes zero network calls?**
> `tests/test_auth_analyzer.py::test_offline_mode_never_opens_sockets` monkeypatches both `socket.socket` and `socket.create_connection` to raise `AssertionError` and verifies `analyze_email_auth()` completes cleanly in `"offline"` mode.

---

## 5. API, UI & Testing

**Q12. What API endpoints and UI routes expose Module 05?**
> `POST /api/auth/analyze` evaluates full email authentication (from `.eml` file, raw email, or pre-parsed JSON), `POST /api/auth/dkim-check` checks a standalone `DKIM-Signature` header, and `GET /api/cases/<id>/auth` returns case authentication details and persisted findings. In the UI, the dedicated `/auth` page (reachable via `Menu +` or **Open in Auth** on `/cases`) displays all results.

**Q13. How many tests and synthetic samples were added for Module 05?**
> We added **15 automated tests** across `tests/test_auth_parser.py` (5), `tests/test_auth_analyzer.py` (6), and `tests/test_auth_api.py` (4), plus 3 synthetic samples (`benign-auth-aligned-pass`, `phish-dmarc-alignment-mismatch`, `phish-spf-dkim-dmarc-fail`).
