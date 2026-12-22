# College Presentation & Viva Q&A — PhishTriage (Module 06)

Likely faculty, evaluator, and viva questions for **Module 06 — URL Analysis (Offline & Defanged)**, with concise answers grounded in the codebase.

---

## 1. Core Design & Offline Safety

**Q1. Why must URL analysis never make outbound network requests?**
> Fetching a URL from a phishing email alerts the attacker via unique tracking tokens, exposes the SOC/analyst's IP address, and risks triggering browser/HTTP exploits or redirects. Module 06 operates 100% statically in memory (`analysis_mode="offline"`, `network_calls_made=0`).

**Q2. How did you verify that zero network calls occur during URL analysis?**
> `app/urls/` imports no networking modules (`socket`, `urllib.request`, `http.client`). In addition, `tests/test_url_analyzer.py::test_zero_network_calls_guaranteed_during_url_analysis` monkeypatches `socket.socket`, `socket.create_connection`, and `urllib.request.urlopen` to fail immediately with `AssertionError` if called.

**Q3. What does "defanging" mean, and how do you guarantee every shown URL is defanged?**
> Defanging alters scheme and host delimiters (`http://` → `hxxp://`, `https://` → `hxxps://`, `.` → `[.]`, `javascript:` → `javascript[:]`) so chat tools, reports, and browsers never turn them into clickable hyperlinks. `defang_url()` and `defang_text()` are applied to `defanged_url`, `original_defanged_url`, `unwrapped_chain`, `anchor_texts`, and findings descriptions—and `/urls` renders them solely via `textContent` without `<a>` tags.

---

## 2. Extraction & HTML Parsing

**Q4. Which parts of an email does Module 06 extract URLs from?**
> `app/urls/extractor.py` extracts URLs from plain-text bodies (`text/plain`), HTML tags (`<a href>`, `<form action>`, `<img>`/`<iframe>`/`<script>`/`<embed>`/`<source>` `src`, `<area>`/`<link>`/`<base>` `href`, `<meta http-equiv="refresh">`, inline CSS `url(...)`), and visible non-anchor HTML text.

**Q5. How does anchor-text mismatch detection work, and what edge case did you fix?**
> `_HtmlUrlParser` captures the visible text inside `<a href="...">visible text</a>` separately from `href`. `UrlAnalyzer` extracts domain-like tokens from the anchor text and compares them against the destination host using Module 05's `domains_align()`. During testing, we fixed `handle_data()` so text inside `<a>...</a>` is **not** also fed into visible-text extraction, preventing a misleading anchor URL from being double-counted as a separate standalone destination URL.

---

## 3. Static Redirect Unwrapping

**Q6. How can you unwrap SafeLinks or Proofpoint URLs without following HTTP redirects?**
> Email link-protection wrappers embed the destination URL directly inside query parameters or encoded path segments. `app/urls/unwrapper.py` statically parses and decodes:
> - **Microsoft SafeLinks** (`?url=` / `?target=`)
> - **Proofpoint URL Defense** (`v1`, `v2` `-`/`_` substitution, `v3` `__...__` with `*-XX` hex decoding)
> - **Google Redirects** (`/url?q=`)
> - **Mimecast Protect** (`?url=` / `?domain=`)
> - **Generic redirect params** (`url`, `u`, `q`, `target`, `dest`, `redirect`, `next`, `continue`, etc.).

**Q7. How do you prevent infinite loops in nested redirect unwrapping?**
> `unwrap_url_chain()` bounds iterations to `max_depth=5` and maintains a `seen` set of visited URLs so cyclic wrappers terminate immediately.

---

## 4. Deception Flags & Scoring

**Q8. What URL deception indicators does `UrlAnalyzer` detect?**
> - `anchor_text_mismatch` (`HIGH`)
> - `ip_host_url` including standard IPv4, IPv6, and decimal/hex integer IPv4 (`2130706433`, `0x7f000001`) (`HIGH`)
> - `punycode_or_homograph_url` (`xn--` IDNA domains and non-ASCII hosts) (`HIGH`)
> - `userinfo_url_trap` (`https://trusted.example@evil.invalid`) (`HIGH`)
> - `dangerous_uri_scheme` (`javascript:`, `data:`, `vbscript:`, `file:`) (`HIGH`)
> - `url_shortener_detected` (23 shorteners like `bit.ly`, `tinyurl.com`, `t.co`) (`MEDIUM`)
> - `unwrapped_redirect_url`, `suspicious_lure_url`, non-standard ports, and excessive subdomains (`>= 5` labels).

**Q9. How does Module 06 integrate with Module 03 Cases and Module 04 Ingestion?**
> `CaseRepository.create_case()` runs `_extract_url_findings()` and stores findings in SQLite under `source_module="url_analyzer"`. `IngestionService` populates `IngestedMessageResult.url_analysis` and adds batch warnings for anchor mismatches or suspicious URLs.

---

## 5. Multi-Page UI & API Separation

**Q10. Why did you split `/workbench` into separate pages and endpoints during Module 06?**
> Combining Parser, Ingestion, Auth, URLs, and Cases on one long page cluttered the interface and coupled unrelated API responses. We decoupled `/parse` back to pure Module 02 output, added dedicated pages (`/workbench`, `/ingestion`, `/auth`, `/urls`, `/cases`) navigated via the Staggered Menu (`Menu +`), and added granular endpoints (`POST /api/urls/defang`, `POST /api/urls/unwrap`, `POST /api/auth/dkim-check`, `GET /api/cases/<id>/urls`).

**Q11. How many tests and samples were added for Module 06?**
> **12 automated tests** across `tests/test_url_defanger.py` (4), `tests/test_url_analyzer.py` (4), and `tests/test_url_api.py` (4), plus 2 synthetic phishing fixtures (`phish-url-shortener-redirect`, `phish-url-punycode-lure`).
