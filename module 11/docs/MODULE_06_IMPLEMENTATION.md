# PhishTriage — Module 06 Implementation Guide: URL Analysis

## Overview

Module 06 extracts URLs from plain-text and HTML email bodies, unwraps common redirect/link-protection wrappers statically, defangs every output URL, detects deception indicators, and persists findings via Module 03 (`source_module="url_analyzer"`).

---

## Safety Guarantees

1. **Zero Network Calls:** Module 06 never imports `socket` or `urllib.request` and never fetches, resolves, or follows URLs over the network (`network_calls_made: 0`, `analysis_mode: "offline"`).
2. **Every Shown URL Is Defanged:** `defang_url()` and `defang_text()` convert `http://` → `hxxp://`, `https://` → `hxxps://`, dots in hosts → `[.]`, and script/data URIs (`javascript[:]` / `data[:]`).
3. **XSS-Safe UI:** All defanged URLs, anchor labels, and flags are rendered via `textContent` without `<a href>` tags.

---

## Detection Capabilities

- **HTML & Text Extraction:** `<a href>`, `<form action>`, `<img src>`, `<iframe src>`, `<script src>`, `<meta http-equiv="refresh">`, CSS `url(...)`, and plain-text URLs. Anchor display text is isolated from destination extraction so decoy anchor text does not masquerade as a destination URL.
- **Unwrapping:** Microsoft Defender SafeLinks, Proofpoint URL Defense (`v1`/`v2`/`v3`), Google `/url`, Mimecast Protect, and generic redirect query parameters (`url`, `u`, `q`, `target`, `dest`, `redirect`, `next`, `continue`, etc.) bounded to 5 hops.
- **Deception Flags:** Anchor text vs. `href` domain mismatch, raw IPv4/IPv6/decimal-integer IP hosts, Punycode (`xn--`) and non-ASCII homographs, known URL shorteners, `@` userinfo traps, `javascript:`/`data:`/`vbscript:` schemes, non-standard ports, excessive subdomains, and external lure keywords.

---

## API Endpoints & UI Route

- `GET /urls` — Dedicated URL Analysis page calling `POST /api/urls/analyze`, `POST /api/urls/defang`, and `POST /api/urls/unwrap` (also supports `?case_id=<id>`).
- `POST /api/urls/analyze` — Accepts `.eml` file upload, JSON `raw_email`, `parsed_email`, or direct `urls`/`text`/`html` payloads; returns `UrlAnalysisResult` JSON.
- `POST /api/urls/defang` — Defangs a single `url`, a list of `urls`, or inline URLs inside `text`.
- `POST /api/urls/unwrap` — Unwraps SafeLinks/Proofpoint/Google/Mimecast/redirect wrappers statically and returns the defanged chain.
- `GET /api/cases/<case_id>/urls` — Returns Module 06 defanged URL analysis and persisted `url_analyzer` findings for a stored case.
