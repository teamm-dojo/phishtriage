# PhishTriage Study Notes — Module 02 & Web Frontend

These notes explain the concepts, design decisions, and implementation details behind **Module 02 (Email Parser)** and the **Flask Web Frontend** in this repository.

---

## 1. Big Picture: How Everything Connects

```text
Browser / API Client
   ├── GET  /        ──▶ app/__init__.py::index()        ──▶ renders app/templates/index.html
   ├── POST /parse   ──▶ app/__init__.py::parse_email_endpoint()
   └── POST /        ──▶ app/__init__.py::index()
                              │
                              ▼
                  app/parser/email_parser.py
                      EmailParser.parse(raw_email)
                       ├── 1. headers.py  -> extract_headers()        (unfolding, RFC 2047, sender/date/mismatch)
                       ├── 2. mime.py     -> extract_mime_content()   (body parts, attachments, SHA-256/MD5)
                       └── 3. received.py -> analyze_received_hops()  (chronological hops, delays, anomalies)
                              │
                              ▼
                     ParsedEmail.to_dict() ──▶ JSON response / HTML view
```

- **Entry point**: `run.py` loads `.env` and starts the Flask app created by `create_app()` in `app/__init__.py`.
- **Logging**: `app/parser/email_parser.py` and `app/__init__.py` log events via `app.logger.logger` (`PhishTriageLogger`), writing to stdout and `logs/phishtriage.log`.

---

## 2. Header Parsing & Unfolding (`app/parser/headers.py`)

### Key Concepts
1. **Header Unfolding (RFC 5322)**
   - Long email headers are wrapped ("folded") across multiple lines by inserting a newline followed by spaces or tabs (`\r\n ` or `\n\t`).
   - `unfold_raw_headers(raw_bytes)` separates the header block from the body at the first blank line (`\r?\n\r?\n`), collapses `\r?\n[ \t]+` into a single space, and groups headers into `dict[str, list[str]]` while preserving order and duplicate headers (such as multiple `Received` lines).
2. **RFC 2047 Encoded-Words**
   - Non-ASCII header text (e.g., display names or subjects) is encoded as `=?charset?encoding?payload?=`, where `encoding` is `B` (Base64) or `Q` (Quoted-Printable).
   - `decode_mime_header()` uses `email.header.decode_header()` and decodes each byte chunk using `_safe_lookup_encoding()` with `errors="replace"` so malformed charsets never crash the parser.
3. **Timestamp Normalization**
   - Emails arrive from senders in many local timezones (e.g., `+0530`, `-0400`).
   - `parse_timestamp_utc()` uses `email.utils.parsedate_to_datetime()` and converts every valid timestamp to **UTC ISO-8601** (`.astimezone(timezone.utc).isoformat()`), making comparisons across hops and senders reliable.
4. **Address Extraction & Phishing Signal (`sender_mismatch`)**
   - `email.utils.getaddresses()` parses display names and addresses from `From`, `Sender`, `Reply-To`, `Return-Path`, `To`, `Cc`, and `Bcc`.
   - `_detect_sender_anomalies()` compares the `From` domain against `Return-Path` (envelope bounce address) and `Reply-To` domains, and flags multiple `From` addresses. Domain mismatches are common indicators of spoofing or reply-hijacking.

---

## 3. MIME Tree Traversal (`app/parser/mime.py`)

### Key Concepts
1. **MIME as a Tree**
   - A simple email is a single leaf part (`text/plain`).
   - Rich emails use nested containers:
     - `multipart/mixed` (body + attachments)
     - `multipart/alternative` (`text/plain` + `text/html` versions of the same message)
     - `multipart/related` (HTML + inline images referenced by `Content-ID`)
2. **Why Custom Recursion (`_walk_mime_part`) Beats `msg.walk()`**
   - Python's built-in `Message.walk()` descends into `message/rfc822` (an attached `.eml` file) and yields the attached email's `text/plain` / `text/html` parts alongside the outer email's parts.
   - `_walk_mime_part()` explicitly stops at `content_type == "message/rfc822"` and records the serialized nested email as an `EmailAttachment` (`is_nested_message=True`), keeping the outer email body isolated.
3. **Separating Body Parts vs. Attachments**
   - Treated as a **body part** (`BodyPart`) only when:
     - `content_type` is `text/plain` or `text/html`, AND
     - `Content-Disposition` is not `attachment`, AND
     - there is no `filename`.
   - Everything else (explicit attachments, inline non-text parts like images with `Content-ID`, or parts with a `filename`) becomes an `EmailAttachment`.
4. **Charset Fallback & Hashing**
   - `_decode_text_bytes()` tries the declared charset first, then falls back through `utf-8` -> `latin-1` -> `cp1252` (with `errors="replace"`).
   - `_build_attachment()` computes `size`, `sha256`, and `md5` digests on the raw decoded payload bytes so downstream modules can match known malware hashes without executing or writing files to disk.

---

## 4. Received-Hop Analysis (`app/parser/received.py`)

### Key Concepts
1. **Why Headers Are Reversed**
   - Every mail transfer agent (MTA) **prepends** its `Received:` header to the top of the email.
   - Therefore, top-to-bottom in raw headers is **newest -> oldest**.
   - `analyze_received_hops()` reverses the list so `hop_index = 1` is the **originating relay** and `hop_index = N` is the **final receiving server**.
2. **Anatomy of a `Received` Header**
   ```text
   from mail.evil.example (helo.evil.example [93.184.216.34])
     by relay2.target.example with ESMTP id id-hop1
     for <victim@target.example>; Tue, 15 Jan 2024 10:00:00 +0000
   ```
   - `from`: presented hostname, parenthetical `HELO` string, and connecting IP (`[IPv4]` or `[IPv6:...]`).
   - `by`: receiving MTA hostname/IP.
   - `with`: transfer protocol (e.g., `SMTP`, `ESMTP`, `ESMTPS`).
   - `id` / `for`: queue ID and envelope recipient.
   - `; <timestamp>`: when that hop accepted the message.
3. **IP Classification & Origin Selection**
   - `_validate_ip()` normalizes IPv4 and IPv6 addresses using Python's `ipaddress.ip_address()`.
   - `_is_private_ip()` checks `is_private`, `is_loopback`, `is_link_local`, `is_reserved`, and `is_multicast`.
   - *Important Python nuance*: in Python's `ipaddress` library, RFC 5737 documentation blocks (like `198.51.100.0/24` and `203.0.113.0/24`) return `is_private == True`.
   - `origin_ip` picks the **first public (`is_private_source is False`) `from_ip`** in chronological order, or falls back to the first available `from_ip` (and adds `only_private_or_internal_origin_ip` to `anomalies`).
4. **Transit Delays & Anomaly Flags**
   - `delay_seconds` = time elapsed from hop `i-1` to hop `i`.
   - Flags recorded in `DeliveryPath.anomalies`:
     - `no_received_headers`: email has zero `Received` headers.
     - `hop_<n>_missing_timestamp` / `hop_<n>_unparseable_timestamp`
     - `hop_<n>_negative_delay:<val>s`: delay `< -1.0s` (clock skew or forged/backdated `Received` header).
     - `hop_<n>_high_delay:<val>s`: delay `> 3600s`.
     - `only_private_or_internal_origin_ip`: no external public IP found.

---

## 5. Data Models & Error Handling (`app/parser/models.py`, `email_parser.py`)

- All models use `@dataclass(slots=True)` for low memory overhead and clean `.to_dict()` JSON conversion.
- `BytesParser(policy=email.policy.compat32)` is used instead of strict `EmailPolicy` during parsing because real-world phishing emails frequently contain malformed headers that would raise exceptions under strict parsing policies.
- Empty or invalid-type inputs raise `EmailParseError` (a `ValueError` subclass), which Flask maps cleanly to HTTP `400`.

---

## 6. Flask Web Frontend & Security Choices (`app/__init__.py`, `templates/`, `static/`)

1. **Dual-Mode Endpoints (`app/__init__.py`)**
   - `POST /parse`: JSON API used by `fetch()` in `app/static/js/app.js` and external API clients; accepts `multipart/form-data` (`file`), JSON (`raw_email`), or raw body.
   - `GET /` and `POST /`: serves `app/templates/index.html` and supports direct HTML form submission (`raw_email` or `file`) with a `16 MB` `MAX_CONTENT_LENGTH` cap.
2. **XSS-Safe Rendering (`app/static/js/app.js` & `index.html`)**
   - Phishing emails often contain malicious `<script>` tags or event handlers inside `text/html` parts and headers.
   - All dynamic text (subjects, addresses, headers, attachments, plain text) is inserted via `.textContent` — never `innerHTML`.
   - The HTML preview tab renders inside `<iframe id="body-html-frame" sandbox="">` using `srcdoc`, blocking scripts, form submission, and same-origin access.

---

## 7. Testing Strategy (`tests/test_parser.py`, `tests/test_app.py`)

- **Unit tests (`tests/test_parser.py`)**: test each stage directly (`unfold_raw_headers`, `parse_email`, `parse_received_header`, `analyze_received_hops`, `EmailParser.parse_file`) including edge cases like `latin-1` fallback, IPv6 `::1`, negative hop delays, and nested `message/rfc822` isolation.
- **Flask integration tests (`tests/test_app.py`)**: use `app.test_client()` to verify `GET /health`, `POST /parse` (JSON, file upload, invalid/empty input), `GET /`, and `POST /` form submissions.

---

## Quick Self-Check Questions

1. Why do we reverse the `Received` headers before computing `delay_seconds`?
2. What happens in `extract_mime_content()` if an attacker attaches a `.eml` (`message/rfc822`) containing a fake `text/plain` body?
3. Why does the web UI use `<iframe sandbox="">` for HTML previews and `.textContent` for headers?
4. What is the difference between `From` and `Return-Path`, and why does a domain mismatch matter in phishing triage?
