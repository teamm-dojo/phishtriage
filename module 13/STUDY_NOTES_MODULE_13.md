# PhishTriage Study Notes — Module 13 (Dashboard & Reports)

## Key Takeaways

1. **Single Unified Snapshot Drives Both UI and Exports**: `ReportBuilder.build_case_report()` generates one deterministic, defanged 10-domain `CaseReport` object that powers `/api/cases/<id>/report`, the `/dashboard` 10-panel UI, Markdown exports, and printable HTML exports.
2. **Preventing Double-Defanging**: Running `defang_url()` blindly on strings that are already defanged (`hxxps://evil[.]example`) causes `urlsplit()` bracket errors and produces `hxxps[://]evil[[.]]example`. Matching only live `http://`, `https://`, and `ftp://` schemes avoids corrupting already-defanged IOCs.
3. **Standalone Printable HTML Safety**: Printable HTML exports apply `html.escape(..., quote=True)` to every untrusted field (`From`, `Subject`, filenames, notes, actor labels), attach `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">`, emit zero `<script>` tags or external `<a href>` links, and use `@media print` CSS for browser Save-as-PDF.
4. **Concentric Segmented Workbench UI**: `/dashboard` scopes styles under `body.workbench-body` (`landing.html` untouched), uses concentric outer/inner corner radii (`max(0px, outer - inset)`), and updates case workflow status/notes via `PATCH /api/cases/<id>/status` and `POST /api/cases/<id>/notes`.
