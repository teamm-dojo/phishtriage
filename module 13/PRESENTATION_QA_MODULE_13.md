# PhishTriage — Module 13 Presentation Q&A

**Q1. Why do exported Markdown and printable HTML reports never include clickable links?**  
A: Phishing URLs or malicious domains inside subjects, bodies, or analyst notes could be clicked accidentally by analysts or stakeholders. Both `ReportBuilder` and `renderers.py` defang active `http://`/`https://`/`ftp://` links (`hxxp://`/`hxxps://`, `[.]`) and convert Markdown `[label](url)` syntax into non-clickable plain text.

**Q2. How does Module 13 handle XSS payloads embedded inside an ingested email's Subject, From display name, or analyst notes?**  
A: Every interpolated string in `render_html_report()` and `render_markdown_report()` passes through `html.escape(..., quote=True)`. Printable HTML also enforces `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">` with zero `<script>` tags, and `dashboard.js` builds DOM nodes with `createElement`/`textContent` only.

**Q3. What happens on `/dashboard` or in reports when `yara-python` is unavailable?**  
A: Domain 5 (`yara`) degrades gracefully to `status="UNAVAILABLE"` (`degraded=True`) while the remaining 9 domains still complete, display, and export cleanly.
