# PhishTriage — College Presentation Deck
### Module 02: Core Email Parsing Pipeline & Flask Web Interface

---

## Slide 1: Title Slide

- **Project**: **PhishTriage** — Automated Phishing Email Inspection Backend & Web UI
- **Stage**: **Module 02 — Core Email Parser**
- **Tech Stack**: Python, Flask, HTML/CSS/JS, Pytest, Python Standard Library (`email`, `ipaddress`, `hashlib`, `re`, `datetime`)

**Speaker Notes:**
Introduce PhishTriage as a modular phishing email triage tool. Explain that Module 01 set up the Flask skeleton and logger, and Module 02 builds the core email parsing engine plus a web interface for uploading and inspecting `.eml` files.

---

## Slide 2: Problem Statement & Motivation

- Phishing remains one of the primary initial-access vectors in cyberattacks.
- Manually inspecting raw `.eml` files is slow and error-prone:
  - Multi-line folded & RFC 2047 encoded headers obscure sender metadata.
  - Nested MIME structures hide malicious attachments or embedded emails.
  - `Received:` headers appear in reverse (newest-first) order across timezones.
- **Goal**: Build a safe, structured, automated parsing pipeline and browser UI for rapid triage.

**Speaker Notes:**
Highlight why analysts shouldn't open raw phishing emails in regular mail clients or read raw text manually—automation gives repeatable, safe extraction.

---

## Slide 3: What Changed From Module 01 (Scaffolding -> Module 02)

| Before (Scaffolding) | Now (Module 02 + Web UI) |
| --- | --- |
| `GET /health` only | `GET /`, `POST /`, `POST /parse`, `GET /health` |
| No parsing logic | Modular `app/parser/` package (5 modules) |
| No web UI | Flask templates + drag-and-drop `.eml` upload UI |
| 1 health test | 14 unit + integration tests (`pytest`) |

**Speaker Notes:**
Show the progression from a minimal Flask health check to a full working parser service and web application.

---

## Slide 4: System Architecture

```text
  Web Browser (index.html + app.js)  /  API Client (curl, scripts)
                     │
                     ▼  (GET /, POST /, POST /parse)
             Flask App (app/__init__.py)
                     │
                     ▼
          EmailParser (app/parser/email_parser.py)
           ├── headers.py  ──▶ Unfolding, RFC 2047, UTC dates, Mismatch check
           ├── mime.py     ──▶ Body parts, Attachments, SHA-256 / MD5 hashes
           └── received.py ──▶ Chronological hops, Origin IP, Anomaly flags
                     │
                     ▼
          ParsedEmail.to_dict() ──▶ JSON / Web Dashboard + phishtriage.log
```

**Speaker Notes:**
Walk through the request lifecycle: upload `.eml` or paste raw source -> `EmailParser.parse()` -> three specialized modules -> structured `ParsedEmail` JSON returned to the UI.

---

## Slide 5: Feature 1 — Header Parsing & Unfolding (`headers.py`)

- **Header Unfolding**: Collapses RFC 5322 multi-line headers (`\r?\n[ \t]+` -> single space) while preserving order and duplicate headers (`Received`, `Authentication-Results`).
- **RFC 2047 Decoding**: Safely decodes Base64 (`?B?`) and Quoted-Printable (`?Q?`) encoded-words with charset fallback.
- **Metadata & UTC Normalization**: Extracts `From`, `Sender`, `Return-Path`, `Reply-To`, `To`, `Cc`, `Bcc`, `Message-ID`, `In-Reply-To`, `References`, `X-Mailer`, and converts `Date` to UTC ISO-8601.
- **Spoofing Signal (`sender_mismatch`)**: Flags domain mismatches between `From`, `Return-Path`, and `Reply-To`, or multiple `From` addresses.

**Speaker Notes:**
Explain that `From` is what the user sees, while `Return-Path` and `Reply-To` often expose the attacker's real infrastructure.

---

## Slide 6: Feature 2 — MIME Tree Traversal (`mime.py`)

- **Recursive Tree Walk**: Traverses `multipart/mixed`, `multipart/alternative`, and `multipart/related`.
- **Body Extraction**: Separates `text/plain` and `text/html` body parts using charset fallbacks (`utf-8` -> `latin-1` -> `cp1252`).
- **Nested Email Isolation**: Stops at `message/rfc822` so an attached `.eml` is recorded as a nested attachment (`is_nested_message=True`) instead of polluting the outer email body.
- **Safe Attachment Triage**: Decodes payloads in memory only (never written to disk) and computes `size`, **SHA-256**, and **MD5** hashes.

**Speaker Notes:**
Emphasize two engineering details: isolating `message/rfc822` prevents false body merging, and in-memory hashing avoids touching potentially malicious files on disk.

---

## Slide 7: Feature 3 — Received-Hop Analysis (`received.py`)

- **Chronological Reconstruction**: Reverses raw `Received` headers (newest-first) so `hop_index = 1` is the earliest originating relay.
- **Field Extraction**: Parses `from` host/IP (IPv4 & IPv6), `HELO`, `by` host/IP, `protocol`, `id`, `for`, and UTC timestamp.
- **Origin & IP Classification**: Uses Python's `ipaddress` module to distinguish private/internal relays from public IPs and identify `origin_ip`.
- **Anomaly Detection**:
  - `no_received_headers`
  - `hop_<n>_negative_delay` (clock skew or forged/backdated header `< -1.0s`)
  - `hop_<n>_high_delay` (`> 3600s`)
  - `only_private_or_internal_origin_ip`

**Speaker Notes:**
Explain how attackers sometimes forge fake `Received` headers, which often shows up as negative transit delays or suspicious private-only hops.

---

## Slide 8: Flask Web Frontend & Security Design

- **Flask UI (`GET /`, `POST /`) & API (`POST /parse`)**:
  - Drag-and-drop `.eml` upload (16 MB limit), raw RFC 5322 paste box, and **Load Sample Email** button.
  - Displays summary cards, mismatch/anomaly badges, toggleable unfolded headers, delivery-path table, tabbed body viewer, and attachment hashes.
- **XSS-Safe Rendering**:
  - Dynamic values are inserted using `.textContent` (never `.innerHTML`).
  - HTML email preview renders inside `<iframe sandbox="">` (`srcdoc`), blocking JavaScript execution and same-origin access.

**Speaker Notes:**
Highlight security-first frontend design: since phishing emails contain untrusted HTML/scripts, sandboxing the preview prevents analysts from being attacked through the triage UI itself.

---

## Slide 9: Live Demo Plan

1. Start the Flask app:
   ```bash
   python3 run.py
   ```
2. Open **`http://localhost:5000/`** in the browser.
3. Click **Load Sample Email** -> **Parse Email** (or drag and drop a `.eml` file).
4. Walk the audience through:
   - **Sender Alignment** (`Mismatch Detected` + reason badges)
   - **Delivery Path** (Hop 1 public IP `93.184.216.34` -> Hop 2 private relay `10.0.0.8`, `135s` delay)
   - **MIME Body Tabs** (Plain Text, HTML Source, Sandboxed Preview)
   - **Unfolded Headers** table & `logs/phishtriage.log` output.

**Speaker Notes:**
Keep `http://localhost:5000/` open in a browser tab before your turn so you can run the demo in under 60 seconds.

---

## Slide 10: Verification & Automated Testing

- **Test Suite (`python3 -m pytest -v`)**: **14 passed**
  - `tests/test_parser.py` (**7 tests**): header unfolding, RFC 2047 decoding, sender mismatch, MIME/attachment/nested `.eml` isolation, `latin-1` fallback, chronological hop delays, IPv6 & anomaly detection, `parse_file`, and `EmailParseError`.
  - `tests/test_app.py` (**7 tests**): `GET /health`, `POST /parse` (JSON, file upload, empty payload), `GET /`, and `POST /` form uploads.

**Speaker Notes:**
Show that every feature is backed by automated unit and integration tests, not just manual checks.

---

## Slide 11: Limitations & Future Modules

- **Current Scope (Module 02)**:
  - Structural parsing & heuristic header/relay anomaly flags (`Authentication-Results` captured as metadata without live DNS queries).
- **Planned Next Modules**:
  - **URL & IOC Extraction**: Extract and defang URLs/domains from plain text & HTML bodies.
  - **Authentication Checks**: Live SPF, DKIM, and DMARC validation.
  - **Threat Intelligence & Risk Scoring**: Hash/IP/domain lookups and automated phishing severity scoring.

---

## Slide 12: Conclusion & Thank You

- Built **Module 02 (Email Parser)** cleanly into the PhishTriage Flask architecture.
- Delivered **Header Unfolding**, **MIME Traversal**, **Received-Hop Analysis**, a **Web Upload UI**, and **14 passing tests**.
- **Questions?**
