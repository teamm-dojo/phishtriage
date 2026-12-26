# Module 13 Security & Safety Report

## 1. Security Controls Implemented

1. **Output Escaping (XSS & HTML Injection Defense)**
   - `app/reporting/renderers.py` passes every dynamic field (`Subject`, `From`, `To`, `Message-ID`, filenames, YARA/rule metadata, analyst notes, actor labels) through `html.escape(..., quote=True)` in `render_html_report()` and `render_markdown_report()`.
   - Standalone printable HTML reports include `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">` and emit zero `<script>` elements or inline JavaScript event handlers.

2. **Markdown Link & Code-Fence Breakout Prevention**
   - `_MD_LINK_RE` converts `[label](url)` patterns in untrusted subjects/notes into plain text `label (url)` so exported Markdown files contain no clickable links.
   - `_md_block_escape()` neutralizes embedded triple-backtick fences (```` ``` ```` -> `'''`) inside MIME plain-text snippets and advisory blocks.

3. **URL & IOC Defanging Everywhere**
   - `ReportBuilder` and `renderers.py` neutralize active `http://`, `https://`, and `ftp://` schemes across JSON, Markdown, and HTML outputs while avoiding double-defanging (`[[.]]`).
   - Zero active `<a href="http...">` external anchors are generated in printable HTML reports or workbench UI panels.

4. **Safe DOM Construction**
   - `app/static/js/dashboard.js` uses `document.createElement`, `textContent`, `replaceChildren`, and `URLSearchParams` exclusively (zero unsafe HTML sinks or dynamic code evaluation).

5. **Download Header Hardening**
   - All report responses emit `X-Content-Type-Options: nosniff`; attachment downloads enforce sanitized filenames `phishtriage-case-<id>-report.<ext>`.

6. **Home Page Isolation**
   - `app/templates/landing.html` (`GET /`) remains unmodified and free of workbench styling or scripts.
