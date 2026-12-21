# PhishTriage — College Presentation Deck
### Module 06: Offline URL Analysis, Defanging & Multi-Page Workbench

---

## Slide 1: Title Slide

- **Project:** **PhishTriage** — Phishing Email Header & Attachment Triage Workbench
- **Stage:** **Module 06 — URL Analysis**
- **Tech Stack:** Python `3.11`, Flask `3.0.2`, SQLite, Python stdlib (`html.parser`, `urllib.parse`, `ipaddress`, `re`), Vanilla JS, Pytest
- **New External Dependencies:** **None**

**Speaker Notes:**
Introduce Module 06 as the URL inspection layer of PhishTriage. Its core rule: extract, unwrap, defang, and flag URL deception techniques completely offline—never sending a single HTTP or DNS request. Module 06 also refactored the UI into dedicated per-module pages accessed via the Staggered Menu drawer.

---

## Slide 2: Why Module 06 Was Needed

- Phishing emails hide malicious links using several tricks:
  - **Anchor text deception:** Visible text shows `https://drive.northwind.example/Q1.pdf` while `href` points to `https://login-redirect.invalid/doc`.
  - **Security-gateway wrappers & redirects:** Microsoft SafeLinks, Proofpoint URL Defense, Google `/url`, Mimecast Protect.
  - **Obfuscation:** Raw IPv4/IPv6 or decimal-integer IPs (`2130706433`), Punycode IDN homographs (`xn--...`), URL shorteners (`bit.ly`), and `@` userinfo traps.
- **Safety Hazard:** Never fetch suspicious URLs from the triage server (which leaks analyst IP, triggers tracking beacons, or detonates exploits), and never render clickable links in the UI.

**Speaker Notes:**
Emphasize why fetching a phishing URL during triage is dangerous—it notifies the attacker (`unique tracking token`) and exposes the analyst's network.

---

## Slide 3: Progression (Module 05 → Module 06)

| Aspect | After Module 05 | After Module 06 |
| --- | --- | --- |
| URL Extraction | None (raw body text only) | Text + HTML (`<a>`, `<form>`, `<img>`, `<iframe>`, `<script>`, `<meta refresh>`, CSS `url()`) |
| Link Safety | Raw URLs in parsed output | **Every shown URL defanged** (`hxxp://`, `hxxps://`, `[.]`, `javascript[:]`) |
| Wrapper Handling | Opaque SafeLinks/Proofpoint strings | Bounded static unwrapping (SafeLinks, Proofpoint v1–v3, Google, Mimecast, redirect params) |
| UI Architecture | Single crowded `/workbench` page | Clean multi-page shell via `Menu +` (`/workbench`, `/ingestion`, `/auth`, `/urls`, `/cases`) |
| API Endpoints | `/parse` bundled everything | Decoupled `/parse` + `/api/urls/analyze`, `/defang`, `/unwrap`, `/api/cases/<id>/urls` |
| Automated Tests | 98 passed | **110 passed** (+12 new) |

**Speaker Notes:**
Highlight both the URL security capabilities and the clean architectural separation into focused module pages and endpoints.

---

## Slide 4: Architecture Overview

```text
  Email (text/plain & text/html)  OR  Direct URLs / HTML
                       │
                       ▼
           app/urls/ (Offline Engine)
            ├── extractor.py   (stdlib HTMLParser + regex, isolates anchor text)
            ├── unwrapper.py   (SafeLinks, Proofpoint v1-v3, Google, Mimecast; depth <= 5)
            ├── defanger.py    (hxxps://, [.], javascript[:], defang_text)
            └── analyzer.py    (Deception scoring, risk levels, UrlFindingSignal)
                       │
         ┌─────────────┴─────────────┐
         ▼                           ▼
  /api/urls/* & /urls UI     Module 03 SQLite findings
  (analyze, defang, unwrap)  (source_module="url_analyzer")
```

**Speaker Notes:**
Point out a subtle bug we caught and fixed during testing: `_HtmlUrlParser.handle_data()` initially appended anchor display text to visible text too, creating a false second URL entry. Using `elif` kept anchor text strictly inside `anchor_texts`.

---

## Slide 5: Static Unwrapping & Defanging Pipeline

- **Unwrapping (`app/urls/unwrapper.py`, max depth 5, loop-safe `seen` set):**
  - Microsoft Defender SafeLinks (`safelinks.protection.outlook.com/?url=...`)
  - Proofpoint URL Defense (`v1`, `v2` `-`/`_` substitution, `v3` `*-XX` hex decoding)
  - Google redirects (`google.com/url?q=...`), Mimecast (`protect-*.mimecast.com`), generic `?url=`/`?target=`/`?next=`
- **Mandatory Defanging (`app/urls/defanger.py`):**
  - `http://` → `hxxp://`, `https://` → `hxxps://`, `ftp://` → `fxp://`
  - Host dots → `[.]`, IPv6 colons → `[:]`
  - Dangerous schemes: `javascript:` → `javascript[:]`, `data:` → `data[:]`
  - Anchor text URLs are also defanged via `defang_text()`.

**Speaker Notes:**
Note the strict guarantee: `network_calls_made: 0` and every URL in `AnalyzedUrl`, `UrlFindingSignal`, and the UI table is defanged.

---

## Slide 6: Deception Detection Flags

- **Anchor Text vs. `href` Mismatch (`HIGH`):** Compares domain extracted from visible `<a>` text against destination domain using Module 05's `domains_align()`.
- **IP Address Hosts (`HIGH`):** Standard IPv4, IPv6, plus obfuscated decimal/hex IPv4 (`http://2130706433` or `0x7f000001`).
- **Punycode & Homographs (`HIGH`):** `xn--` IDNA labels (decoded safely) and non-ASCII characters in hostnames.
- **Userinfo `@` Traps (`HIGH`):** `https://northwind.example@evil-collector.invalid/oauth`.
- **Dangerous URI Schemes (`HIGH`):** `javascript:`, `data:`, `vbscript:`, `file:`.
- **Shorteners & Lures (`MEDIUM`):** 23 known shortener domains (`bit.ly`, `tinyurl.com`, `t.co`, etc.), non-standard ports, excessive subdomains (`>= 5` labels), and external lure keywords (`login`, `verify`, `oauth`, `wire`).

**Speaker Notes:**
Show how Module 06 reuses `domains_align()` from Module 05 instead of duplicating organizational-domain logic.

---

## Slide 7: Multi-Page UI Refactor & Granular APIs

- **Clean Staggered Menu Navigation (`Menu +`):**
  - Keeps top header minimal (`_nav.html` has no cluttered link row).
  - Drawer switches between `/` (Home), `/workbench` (Parser), `/ingestion` (MBOX & Samples), `/auth` (Email Auth), `/urls` (URL Analysis), and `/cases` (Cases).
- **Granular Module 06 APIs (`app/urls_api.py`):**
  - `POST /api/urls/analyze` — full extraction, unwrapping, defanging, and findings.
  - `POST /api/urls/defang` — standalone URL/list/text defanging utility.
  - `POST /api/urls/unwrap` — standalone static redirect/SafeLinks unwrapper.
  - `GET /api/cases/<id>/urls` — case URL report + persisted `url_analyzer` findings.

**Speaker Notes:**
Explain why decoupling `/parse` back to pure Module 02 output and separating pages/endpoints improved usability and modularity.

---

## Slide 8: Verification & Live Demo Flow

- **Tests Added (12):** `tests/test_url_defanger.py` (4), `tests/test_url_analyzer.py` (4), `tests/test_url_api.py` (4).
  - Zero-network guarantee verified by monkeypatching `socket.socket`, `socket.create_connection`, and `urllib.request.urlopen`.
- **Synthetic Samples Added (2):**
  - `phish-url-shortener-redirect` (SafeLinks → `bit.ly`, anchor mismatch, IPv4 link)
  - `phish-url-punycode-lure` (`xn--nrthwind-90a.invalid`, `@` trap, HTML `<form>`)
- **Live Demo (90 seconds):**
  1. Open `Menu +` → **URL Analysis** (`/urls`).
  2. Test **Unwrap & Defang** with a Microsoft SafeLinks URL.
  3. Paste `phish_url_shortener_redirect.eml` → show `Network Calls: 0`, defanged URLs, `anchor_text_mismatch`, `ip_host_url`, and `url_shortener_detected`.
