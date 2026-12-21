# PhishTriage Study Notes — Module 06 (URL Analysis)

These notes explain the extraction, defanging, static unwrapping, deception detection, and multi-page UI architecture behind **Module 06 — URL Analysis** in PhishTriage.

---

## 1. Big Picture: Offline URL Triage

Phishing lures almost always depend on getting the victim to click a deceptive link. Module 06 inspects all URLs in an email **without making a single network request**:

```text
Email (text/plain + text/html)  or  Direct URLs / HTML
                │
                ▼
app/urls/extractor.py  ──▶ Separate <a href> + anchor text from other URLs
                │
                ▼
app/urls/unwrapper.py  ──▶ Statically unwrap SafeLinks / Proofpoint / Google / Mimecast
                │
                ▼
app/urls/defanger.py   ──▶ Convert http/https -> hxxp/hxxps, dots -> [.]
                │
                ▼
app/urls/analyzer.py   ──▶ Flag mismatches, IP hosts, Punycode, shorteners, @ traps
                │
                ├──▶ REST API (/api/urls/analyze, /defang, /unwrap) & /urls page
                └──▶ Module 03 SQLite findings (source_module="url_analyzer")
```

---

## 2. Defanging Rules (`app/urls/defanger.py`)

Why defang? So an analyst or report reader can **never accidentally click** a malicious link, and markdown/email clients won't auto-link it.

| Input | Defanged Output |
| --- | --- |
| `https://verify-login.invalid/session?id=1.2` | `hxxps://verify-login[.]invalid/session?id=1.2` |
| `http://203.0.113.45:8080/login` | `hxxp://203[.]0[.]113[.]45:8080/login` |
| `https://[2001:db8::1]/admin` | `hxxps://[2001[:]db8[:][:]1]/admin` |
| `javascript:alert(1)` | `javascript[:]alert(1)` |
| `data:text/html,<script>1</script>` | `data[:]text/html,<script>1</script>` |

- Note that query parameter dots (like `?id=1.2`) are kept readable while **host** dots and schemes are defanged.
- `defang_text()` also defangs inline URLs appearing inside anchor display text!

---

## 3. Static Redirect Unwrapping (`app/urls/unwrapper.py`)

Wrappers supported offline (bounded to `max_depth=5` with cycle detection):
1. **Microsoft SafeLinks:** `*.safelinks.protection.outlook.com` → decodes `url` or `target` query param.
2. **Proofpoint URL Defense:**
   - `v1`: `?u=` URL-encoded
   - `v2`: `?u=` substituting `-` → `%` and `_` → `/`
   - `v3`: `/v3/__<encoded>__` decoding `*-XX` hex escapes
3. **Google Redirects:** `google.com/url` → `q` or `url` param.
4. **Mimecast Protect:** `protect-*.mimecast.com` → `url` or `domain` param.
5. **Generic redirect parameters:** `url`, `u`, `q`, `target`, `dest`, `destination`, `redirect`, `redirect_url`, `redirect_uri`, `next`, `continue`, `link`, `out`, `goto`, `r`.

---

## 4. Deception Techniques Flagged (`app/urls/analyzer.py`)

1. **Anchor Text vs. `href` Mismatch:**
   - `<a href="https://login-redirect.invalid/doc">https://drive.northwind.example/shared/Q1.pdf</a>`
   - `_HtmlUrlParser` keeps anchor text inside `anchor_texts` (`elif` in `handle_data()` so it doesn't duplicate into `visible_text_chunks`), extracts domains from anchor text, and checks `domains_align(displayed_domain, href_host)`.
2. **Obfuscated IP Hosts:**
   - Standard IPv4/IPv6 (`http://203.0.113.88/auth`) and integer/hex IPv4 (`http://2130706433/submit`, `0x7f000001`).
3. **Punycode & Homographs:**
   - `xn--` IDNA domains (e.g., `xn--nrthwind-90a.invalid`) and non-ASCII Unicode host characters.
4. **Userinfo `@` Trap:**
   - `https://northwind.example@evil-collector.invalid/oauth` — browsers treat `northwind.example` as a username and connect to `evil-collector.invalid`!
5. **Dangerous Schemes & Shorteners:**
   - `javascript:`, `data:`, `vbscript:`, `file:` and 23 shortener domains (`bit.ly`, `tinyurl.com`, `t.co`, `ow.ly`, `rb.gy`, etc.).

---

## 5. Multi-Page UI & Decoupled APIs

During Module 06, we refactored the UI from one overloaded page into focused pages navigated via **`Menu +`** (Staggered Menu):
- `/` — Home landing page
- `/workbench` — Email Parser (`POST /parse` returns pure Module 02 output)
- `/ingestion` — MBOX & Samples (`POST /api/ingestion/mbox`, `GET/POST /api/samples/*`)
- `/auth` — Email Auth (`POST /api/auth/analyze`, `POST /api/auth/dkim-check`)
- `/urls` — URL Analysis (`POST /api/urls/analyze`, `POST /api/urls/defang`, `POST /api/urls/unwrap`)
- `/cases` — Case Management (`GET /api/cases/*`, `/auth`, `/urls`)

---

## 6. Key Facts & Numbers

- **New package:** `app/urls/` (6 files) + `app/urls_api.py`
- **Endpoints:** `POST /api/urls/analyze`, `POST /api/urls/defang`, `POST /api/urls/unwrap`, `GET /api/cases/<case_id>/urls`, UI page `GET /urls`
- **Synthetic fixtures:** `phish-url-shortener-redirect`, `phish-url-punycode-lure`
- **Tests:** `+12` tests (`test_url_defanger.py`, `test_url_analyzer.py`, `test_url_api.py`), total `110` at Module 06 completion.
