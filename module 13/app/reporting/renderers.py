"""Escaped and defanged report renderers (JSON, Markdown, printable HTML) for Module 13."""

from __future__ import annotations

import html
import json
import re
from typing import Any

from app.reporting.models import CaseReport
from app.urls.defanger import defang_url

_LIVE_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>'\"\)\]]+")
_RAW_SCHEME_RE = re.compile(r"(?i)\b(https?|ftp)://")
_MD_LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")


def _safe_str(value: Any, default: str = "—") -> str:
    if value is None or value == "":
        return default
    return _defang_all(str(value))


def _defang_all(text: str) -> str:
    # Defang only live http/https/ftp URLs so already-defanged hxxps://...[.] stays clean
    cleaned = _LIVE_URL_RE.sub(lambda m: defang_url(m.group(0)), text)
    return _RAW_SCHEME_RE.sub(
        lambda m: "hxxps://"
        if m.group(1).lower() == "https"
        else ("hxxp://" if m.group(1).lower() == "http" else "fxp://"),
        cleaned,
    )


def _format_addrs(addrs: Any) -> str:
    if not isinstance(addrs, list) or not addrs:
        return "—"
    rendered: list[str] = []
    for item in addrs:
        if isinstance(item, dict):
            name = item.get("display_name")
            addr = item.get("address")
            if name and addr:
                rendered.append(f"{name} <{addr}>")
            elif addr or name:
                rendered.append(str(addr or name))
        elif item:
            rendered.append(str(item))
    return ", ".join(rendered) if rendered else "—"


def _md_escape(value: Any, *, max_len: int | None = None) -> str:
    """Escape HTML tags, neutralize Markdown links/pipes, and defang URLs for Markdown output."""
    text = _safe_str(value, default="—")
    if max_len is not None and len(text) > max_len:
        text = text[:max_len] + "... [truncated]"
    # Neutralize raw HTML tags and script vectors before Markdown rendering
    text = html.escape(text, quote=True)
    # Break Markdown link syntax so nothing becomes clickable
    text = _MD_LINK_RE.sub(r"\1 (\2)", text)
    # Flatten line breaks & pipes inside table cells safely
    text = text.replace("|", "\\|").replace("\r\n", " ").replace("\n", " ")
    return text


def _md_block_escape(value: Any) -> str:
    """Multi-line safe Markdown text block with HTML escaped and URLs defanged."""
    text = _safe_str(value, default="")
    text = html.escape(text, quote=True)
    text = _MD_LINK_RE.sub(r"\1 (\2)", text)
    text = text.replace("```", "'''")
    return text


def _h(value: Any, default: str = "—") -> str:
    """HTML-escape and defang any dynamic value for printable HTML output."""
    return html.escape(_safe_str(value, default=default), quote=True)


def render_json_report(report: CaseReport, *, indent: int = 2) -> str:
    """Render a CaseReport as strictly valid, defanged JSON."""
    payload = report.to_dict()
    return json.dumps(payload, indent=indent, ensure_ascii=False, allow_nan=False)


def render_markdown_report(report: CaseReport) -> str:
    """Render a 10-domain CaseReport as escaped, defanged Markdown."""
    c = report.case
    d = report.domains

    lines: list[str] = [
        f"# PhishTriage Case Investigation Report — {_md_escape(c.get('case_reference'))}",
        "",
        f"- **Generated (UTC)**: `{_md_escape(report.generated_at)}`",
        f"- **Report Version**: `{_md_escape(report.report_version)}`",
        f"- **Title / Subject**: {_md_escape(c.get('subject') or c.get('title'))}",
        f"- **Sender**: `{_md_escape(c.get('sender'))}`",
        f"- **Recipient**: `{_md_escape(c.get('recipient'))}`",
        f"- **Status / Priority**: `{_md_escape(c.get('status'))}` / `{_md_escape(c.get('priority'))}`",
        f"- **Risk Score**: `{_md_escape(c.get('risk_score'))}` ({_md_escape(c.get('risk_band'))}) — `{_md_escape(c.get('threat_class'))}`",
        f"- **SOC Tier**: `{_md_escape(c.get('soc_tier_label') or c.get('soc_tier'))}`",
        f"- **Raw SHA-256**: `{_md_escape(c.get('raw_sha256'))}`",
        "",
        "> **Security Notice:** " + " ".join(_md_escape(n) for n in report.security_notices),
        "",
    ]

    # 1. Parser
    p = d.get("parser") or {}
    body_sum = p.get("body_summary") or {}
    hops = p.get("received_hops") or []
    lines.extend(
        [
            "## 1. Email Parser & Headers (M02)",
            "",
            f"- **From**: `{_md_escape(_format_addrs(p.get('from_addresses')))}`",
            f"- **Message-ID**: `{_md_escape(p.get('message_id'))}`",
            f"- **Date**: `{_md_escape(p.get('date'))}`",
            f"- **Return-Path**: `{_md_escape(p.get('return_path'))}`",
            f"- **Headers Parsed**: `{len(p.get('headers') or [])}` (total `{p.get('headers_count', 0)}`)",
            f"- **Received Hops**: `{len(hops)}` | **MIME Plain Chars**: `{body_sum.get('plain_text_chars', 0)}` | **HTML Chars**: `{body_sum.get('html_chars', 0)}`",
            "",
        ]
    )
    if hops:
        lines.extend(
            [
                "| Hop | From Host | From IP | By Host | Protocol | Timestamp (UTC) |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for idx, hop in enumerate(hops, start=1):
            lines.append(
                f"| {idx} | `{_md_escape(hop.get('from_host'))}` | `{_md_escape(hop.get('from_ip'))}` | "
                f"`{_md_escape(hop.get('by_host'))}` | `{_md_escape(hop.get('protocol'))}` | `{_md_escape(hop.get('timestamp'))}` |"
            )
        lines.append("")

    if body_sum.get("plain_text_snippet"):
        lines.extend(
            [
                "**Plain-Text Snippet (Defanged & Escaped):**",
                "",
                "```text",
                _md_block_escape(body_sum.get("plain_text_snippet")),
                "```",
                "",
            ]
        )

    # 2. Auth
    a = d.get("auth") or {}
    auth_obj = a.get("authentication") or {}
    lines.extend(
        [
            "## 2. Email Authentication (M05)",
            "",
            f"- **Analysis Mode / Verification**: `{_md_escape(auth_obj.get('analysis_mode') or a.get('status'))}` (`{_md_escape(auth_obj.get('verification_status'))}`)",
            f"- **SPF**: `{_md_escape(((auth_obj.get('spf') or {}).get('reported_result')))}`",
            f"- **DKIM**: `{_md_escape(((auth_obj.get('dkim') or {}).get('reported_result')))}`",
            f"- **DMARC**: `{_md_escape(((auth_obj.get('dmarc') or {}).get('reported_result')))}`",
            f"- **Alignment**: `{_md_escape(auth_obj.get('domain_alignment'))}`",
            "",
        ]
    )

    # 3. URLs
    u = d.get("urls") or {}
    url_obj = u.get("url_analysis") or {}
    url_items = url_obj.get("urls") or []
    lines.extend(
        [
            "## 3. URL Analysis (M06)",
            "",
            f"- **Extracted URLs**: `{len(url_items)}` (all strictly defanged)",
            "",
        ]
    )
    if url_items:
        lines.extend(
            [
                "| Defanged URL | Defanged Host | Risk | Flags |",
                "| --- | --- | --- | --- |",
            ]
        )
        for item in url_items:
            flags = ", ".join(str(x) for x in (item.get("risk_flags") or [])) or "none"
            lines.append(
                f"| `{_md_escape(item.get('defanged_url'))}` | "
                f"`{_md_escape(item.get('defanged_host'))}` | `{_md_escape(item.get('risk_level'))}` | {_md_escape(flags)} |"
            )
        lines.append("")

    # 4. Attachments
    att = d.get("attachments") or {}
    att_obj = att.get("attachment_inspection") or {}
    att_items = att_obj.get("attachments") or p.get("attachments_summary") or []
    lines.extend(
        [
            "## 4. Attachment Inspection (M07)",
            "",
            f"- **Inspected Attachments**: `{len(att_items)}` (static metadata only)",
            "",
        ]
    )
    if att_items:
        lines.extend(
            [
                "| Filename | Declared MIME | Detected Magic Type | Size (B) | SHA-256 |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for item in att_items:
            lines.append(
                f"| `{_md_escape(item.get('filename'))}` | "
                f"`{_md_escape(item.get('declared_content_type') or item.get('content_type'))}` | "
                f"`{_md_escape(item.get('detected_magic_type') or 'unknown')}` | "
                f"`{_md_escape(item.get('size') if item.get('size') is not None else item.get('size_bytes'))}` | `{_md_escape(item.get('sha256'))}` |"
            )
        lines.append("")

    # 5. YARA
    y = d.get("yara") or {}
    y_scan = y.get("yara_scan") or {}
    y_matches = y_scan.get("matches") or []
    lines.extend(
        [
            "## 5. YARA Detection (M08)",
            "",
            f"- **Engine Status**: `{_md_escape(y.get('status'))}` (available: `{bool(y_scan.get('yara_available', False))}`)",
            f"- **Matches Found**: `{len(y_matches)}`",
            "",
        ]
    )
    if y_matches:
        lines.extend(
            [
                "| Rule | Namespace | Severity | Target |",
                "| --- | --- | --- | --- |",
            ]
        )
        for m in y_matches:
            lines.append(
                f"| `{_md_escape(m.get('rule_id') or m.get('rule'))}` | `{_md_escape(m.get('rule_namespace') or m.get('namespace'))}` | "
                f"`{_md_escape(m.get('severity'))}` | `{_md_escape(m.get('target_type') or m.get('target'))}` |"
            )
        lines.append("")

    # 6. Rules
    r = d.get("rules") or {}
    r_eval = r.get("rule_evaluation") or {}
    r_matches = r_eval.get("findings") or []
    lines.extend(
        [
            "## 6. Detection Rules (M09)",
            "",
            f"- **Matched Rules**: `{len(r_matches)}` / `{r_eval.get('rules_evaluated', 0)}` evaluated",
            "",
        ]
    )
    if r_matches:
        lines.extend(
            [
                "| Rule ID | Category | Severity | Weight | Reason |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for m in r_matches:
            lines.append(
                f"| `{_md_escape(m.get('rule_id'))}` | `{_md_escape(m.get('category'))}` | "
                f"`{_md_escape(m.get('severity'))}` | `{_md_escape(m.get('weight'))}` | {_md_escape(m.get('description') or m.get('rule_name'))} |"
            )
        lines.append("")

    # 7. IOCs
    ioc_d = d.get("iocs") or {}
    ioc_sum = ioc_d.get("summary") or {}
    ioc_items = ioc_d.get("extracted_iocs") or []
    corr = ioc_d.get("correlations") or {}
    corr_items = corr.get("matches") or corr.get("correlations") or []
    lines.extend(
        [
            "## 7. IOC Intelligence & Correlation (M10)",
            "",
            f"- **Unique IOCs**: `{ioc_sum.get('total_unique', 0)}` | **Feed Matched**: `{ioc_sum.get('feed_matched', 0)}` | "
            f"**Shared Across Cases**: `{ioc_sum.get('shared_across_cases', 0)}` | **Cross-Case Links**: `{len(corr_items)}`",
            "",
        ]
    )
    if ioc_items:
        lines.extend(
            [
                "| Type | Defanged Value | Feed Status | Distinct Cases |",
                "| --- | --- | --- | --- |",
            ]
        )
        for item in ioc_items:
            lines.append(
                f"| `{_md_escape(item.get('indicator_type'))}` | "
                f"`{_md_escape(item.get('defanged_value') or item.get('normalized_value'))}` | "
                f"`{_md_escape(item.get('feed_match_status'))}` | `{_md_escape(item.get('distinct_case_count'))}` |"
            )
        lines.append("")

    # 8. Risk Scoring
    sc = d.get("scoring") or {}
    sc_obj = sc.get("assessment") or {}
    sc_contribs = sc_obj.get("contributions") or []
    lines.extend(
        [
            "## 8. Risk Scoring (M11)",
            "",
            f"- **Risk Score**: `{_md_escape(sc.get('risk_score'))}` / 100 (`{_md_escape(sc.get('risk_band'))}`)",
            f"- **Threat Class**: `{_md_escape(sc.get('threat_class_label') or sc.get('threat_class'))}` | "
            f"**Confidence**: `{_md_escape(sc.get('confidence_level'))}`",
            "",
        ]
    )
    if sc_contribs:
        lines.extend(
            [
                "| Signal | Module | Severity | Effective Weight | Target |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for sig in sc_contribs[:12]:
            lines.append(
                f"| {_md_escape(sig.get('title'))} | `{_md_escape(sig.get('source_module'))}` | "
                f"`{_md_escape(sig.get('severity'))}` | `{_md_escape(sig.get('effective_weight'))}` | "
                f"`{_md_escape(sig.get('affected_target'))}` |"
            )
        lines.append("")

    # 9. SOC Escalation
    es = d.get("escalation") or {}
    plan = es.get("plan") or {}
    actions = plan.get("action_items") or []
    advisory = plan.get("user_advisory") or {}
    lines.extend(
        [
            "## 9. SOC Escalation & Containment (M12)",
            "",
            f"- **SOC Tier**: `{_md_escape(es.get('tier_label') or es.get('soc_tier'))}`",
            f"- **Action Items**: `{len(actions)}` | **Containment Targets**: `{len(plan.get('containment_targets') or [])}`",
            "",
        ]
    )
    if actions:
        lines.extend(
            [
                "| Priority | Control Plane | Action | Instruction |",
                "| --- | --- | --- | --- |",
            ]
        )
        for act in actions:
            lines.append(
                f"| `{_md_escape(act.get('priority'))}` | `{_md_escape(act.get('control_plane'))}` | "
                f"{_md_escape(act.get('title'))} | {_md_escape(act.get('instruction'))} |"
            )
        lines.append("")

    if advisory:
        lines.extend(
            [
                f"**Safe User Advisory Draft ({_md_escape(advisory.get('audience'))}):**",
                "",
                "```text",
                _md_block_escape(advisory.get("body") or advisory.get("summary")),
                "```",
                "",
            ]
        )

    # 10. Notes & Investigation Workflow
    wf = d.get("workflow") or {}
    notes = wf.get("notes") or []
    activity = wf.get("activity") or []
    lines.extend(
        [
            "## 10. Notes & Investigation Workflow (M03)",
            "",
            f"- **Status**: `{_md_escape(wf.get('case_status'))}` | **Priority**: `{_md_escape(wf.get('case_priority'))}` | "
            f"**Notes**: `{wf.get('notes_count', 0)}` | **Activity Events**: `{wf.get('activity_count', 0)}`",
            "",
        ]
    )
    if notes:
        lines.extend(["### Analyst Notes", ""])
        for note in notes:
            lines.append(
                f"- **{_md_escape(note.get('author'))}** (`{_md_escape(note.get('created_at'))}`): "
                f"{_md_escape(note.get('note'))}"
            )
        lines.append("")

    if activity:
        lines.extend(
            [
                "### Audit Activity Log",
                "",
                "| Timestamp (UTC) | Action | Previous | New | Actor |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for evt in activity:
            lines.append(
                f"| `{_md_escape(evt.get('created_at'))}` | `{_md_escape(evt.get('action'))}` | "
                f"`{_md_escape(evt.get('previous_value'))}` | `{_md_escape(evt.get('new_value'))}` | `{_md_escape(evt.get('actor'))}` |"
            )
        lines.append("")

    return "\n".join(lines)


def _render_html_table(headers: list[str], rows: list[list[Any]]) -> str:
    th_html = "".join(f"<th>{_h(col)}</th>" for col in headers)
    if not rows:
        return (
            f"<table><thead><tr>{th_html}</tr></thead>"
            f"<tbody><tr><td colspan='{len(headers)}' class='muted'>None recorded.</td></tr></tbody></table>"
        )
    tr_html = []
    for row in rows:
        tds = "".join(f"<td>{_h(cell)}</td>" for cell in row)
        tr_html.append(f"<tr>{tds}</tr>")
    return f"<table><thead><tr>{th_html}</tr></thead><tbody>{''.join(tr_html)}</tbody></table>"


def render_html_report(report: CaseReport) -> str:
    """Render an escaped, printable, zero-script standalone HTML report."""
    c = report.case
    d = report.domains
    p = d.get("parser") or {}
    body_sum = p.get("body_summary") or {}
    a = d.get("auth") or {}
    auth_obj = a.get("authentication") or {}
    u = d.get("urls") or {}
    url_items = (u.get("url_analysis") or {}).get("urls") or []
    att = d.get("attachments") or {}
    att_items = (att.get("attachment_inspection") or {}).get("attachments") or p.get("attachments_summary") or []
    y = d.get("yara") or {}
    y_scan = y.get("yara_scan") or {}
    y_matches = y_scan.get("matches") or []
    r = d.get("rules") or {}
    r_eval = r.get("rule_evaluation") or {}
    r_matches = r_eval.get("findings") or []
    ioc_d = d.get("iocs") or {}
    ioc_items = ioc_d.get("extracted_iocs") or []
    ioc_sum = ioc_d.get("summary") or {}
    sc = d.get("scoring") or {}
    sc_contribs = (sc.get("assessment") or {}).get("contributions") or []
    es = d.get("escalation") or {}
    plan = es.get("plan") or {}
    actions = plan.get("action_items") or []
    targets = plan.get("containment_targets") or []
    advisory = plan.get("user_advisory") or {}
    wf = d.get("workflow") or {}
    notes = wf.get("notes") or []
    activity = wf.get("activity") or []

    hops_table = _render_html_table(
        ["#", "From Host", "From IP", "By Host", "Protocol", "Timestamp (UTC)"],
        [
            [
                idx,
                hop.get("from_host"),
                hop.get("from_ip"),
                hop.get("by_host"),
                hop.get("protocol"),
                hop.get("timestamp"),
            ]
            for idx, hop in enumerate(p.get("received_hops") or [], start=1)
        ],
    )
    urls_table = _render_html_table(
        ["Defanged URL", "Defanged Host", "Risk Level", "Flags"],
        [
            [
                item.get("defanged_url"),
                item.get("defanged_host"),
                item.get("risk_level"),
                ", ".join(str(f) for f in (item.get("risk_flags") or [])) or "none",
            ]
            for item in url_items
        ],
    )
    att_table = _render_html_table(
        ["Filename", "Declared MIME", "Detected Magic Type", "Size (B)", "SHA-256"],
        [
            [
                item.get("filename"),
                item.get("declared_content_type") or item.get("content_type"),
                item.get("detected_magic_type") or "unknown",
                item.get("size") if item.get("size") is not None else item.get("size_bytes"),
                item.get("sha256"),
            ]
            for item in att_items
        ],
    )
    yara_table = _render_html_table(
        ["Rule", "Namespace", "Severity", "Target"],
        [
            [
                m.get("rule_id") or m.get("rule"),
                m.get("rule_namespace") or m.get("namespace"),
                m.get("severity"),
                m.get("target_type") or m.get("target"),
            ]
            for m in y_matches
        ],
    )
    rules_table = _render_html_table(
        ["Rule ID", "Category", "Severity", "Weight", "Description"],
        [
            [
                m.get("rule_id"),
                m.get("category"),
                m.get("severity"),
                m.get("weight"),
                m.get("description") or m.get("rule_name"),
            ]
            for m in r_matches
        ],
    )
    iocs_table = _render_html_table(
        ["Type", "Defanged IOC", "Feed Status", "Distinct Cases"],
        [
            [
                item.get("indicator_type"),
                item.get("defanged_value") or item.get("normalized_value"),
                item.get("feed_match_status"),
                item.get("distinct_case_count"),
            ]
            for item in ioc_items
        ],
    )
    scoring_table = _render_html_table(
        ["Signal", "Module", "Severity", "Weight", "Target"],
        [
            [
                sig.get("title"),
                sig.get("source_module"),
                sig.get("severity"),
                sig.get("effective_weight"),
                sig.get("affected_target"),
            ]
            for sig in sc_contribs[:15]
        ],
    )
    escalation_table = _render_html_table(
        ["Priority", "Plane", "Action", "Instruction"],
        [
            [
                act.get("priority"),
                act.get("control_plane"),
                act.get("title"),
                act.get("instruction"),
            ]
            for act in actions
        ],
    )
    targets_table = _render_html_table(
        ["Priority", "IOC Type", "Defanged Target", "Recommended Control"],
        [
            [
                t.get("priority"),
                t.get("indicator_type"),
                t.get("defanged_value"),
                t.get("recommended_action"),
            ]
            for t in targets
        ],
    )
    notes_table = _render_html_table(
        ["Timestamp (UTC)", "Author", "Analyst Note"],
        [[n.get("created_at"), n.get("author"), n.get("note")] for n in notes],
    )
    activity_table = _render_html_table(
        ["Timestamp (UTC)", "Action", "Previous", "New", "Actor"],
        [
            [
                evt.get("created_at"),
                evt.get("action"),
                evt.get("previous_value"),
                evt.get("new_value"),
                evt.get("actor"),
            ]
            for evt in activity
        ],
    )

    notices_html = "".join(f"<li>{_h(n)}</li>" for n in report.security_notices)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
  <title>PhishTriage Report — {_h(c.get('case_reference'))}</title>
  <style>
    :root {{
      color-scheme: light;
      --ink: #0f172a;
      --muted: #475569;
      --border: #cbd5e1;
      --surface: #f8fafc;
      --accent: #0284c7;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px 24px 48px;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      color: var(--ink);
      background: #ffffff;
      line-height: 1.5;
    }}
    .report-shell {{ max-width: 1020px; margin: 0 auto; }}
    .print-tip {{
      background: #eff6ff;
      border: 1px solid #bfdbfe;
      color: #1e3a8a;
      border-radius: 8px;
      padding: 10px 14px;
      font-size: 0.9rem;
      margin-bottom: 18px;
    }}
    header {{
      border-bottom: 2px solid var(--ink);
      padding-bottom: 14px;
      margin-bottom: 20px;
    }}
    h1 {{ margin: 0 0 6px; font-size: 1.65rem; }}
    h2 {{
      margin: 26px 0 10px;
      font-size: 1.12rem;
      color: #0f172a;
      border-bottom: 1px solid var(--border);
      padding-bottom: 4px;
      page-break-after: avoid;
    }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 10px;
      margin: 14px 0;
    }}
    .meta-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
    }}
    .meta-label {{ font-size: 0.75rem; text-transform: uppercase; color: var(--muted); }}
    .meta-val {{ font-weight: 600; word-break: break-word; }}
    .notice-box {{
      background: var(--surface);
      border-left: 4px solid var(--accent);
      padding: 10px 14px;
      margin: 14px 0;
      font-size: 0.88rem;
    }}
    .notice-box ul {{ margin: 4px 0 0 18px; padding: 0; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin: 10px 0 16px;
      font-size: 0.86rem;
      page-break-inside: auto;
    }}
    th, td {{
      border: 1px solid var(--border);
      padding: 7px 9px;
      text-align: left;
      vertical-align: top;
      word-break: break-word;
    }}
    th {{ background: var(--surface); font-weight: 600; }}
    pre {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px 12px;
      white-space: pre-wrap;
      word-break: break-word;
      font-size: 0.82rem;
    }}
    .muted {{ color: var(--muted); }}
    @media print {{
      body {{ padding: 0; }}
      .print-tip {{ display: none; }}
      section {{ page-break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <main class="report-shell">
    <div class="print-tip">Printable Case Report — Use browser Print (Ctrl+P / Cmd+P) to save as PDF.</div>
    <header>
      <h1>PhishTriage Case Report — {_h(c.get('case_reference'))}</h1>
      <div class="muted">Generated (UTC): {_h(report.generated_at)} &middot; Report v{_h(report.report_version)} &middot; Offline Static Snapshot</div>
    </header>

    <div class="meta-grid">
      <div class="meta-card"><div class="meta-label">Subject</div><div class="meta-val">{_h(c.get('subject') or c.get('title'))}</div></div>
      <div class="meta-card"><div class="meta-label">Sender</div><div class="meta-val">{_h(c.get('sender'))}</div></div>
      <div class="meta-card"><div class="meta-label">Status / Priority</div><div class="meta-val">{_h(c.get('status'))} / {_h(c.get('priority'))}</div></div>
      <div class="meta-card"><div class="meta-label">Risk Score</div><div class="meta-val">{_h(c.get('risk_score'))}/100 ({_h(c.get('risk_band'))})</div></div>
      <div class="meta-card"><div class="meta-label">Threat Class</div><div class="meta-val">{_h(c.get('threat_class'))}</div></div>
      <div class="meta-card"><div class="meta-label">SOC Tier</div><div class="meta-val">{_h(c.get('soc_tier_label') or c.get('soc_tier'))}</div></div>
    </div>

    <div class="notice-box">
      <strong>Safety Guarantees</strong>
      <ul>{notices_html}</ul>
    </div>

    <section>
      <h2>1. Email Parser &amp; Headers (M02)</h2>
      <p>From: <code>{_h(_format_addrs(p.get('from_addresses')))}</code> &middot; Message-ID: <code>{_h(p.get('message_id'))}</code> &middot; Date: <code>{_h(p.get('date'))}</code> &middot; Return-Path: <code>{_h(p.get('return_path'))}</code> &middot; SHA-256: <code>{_h(p.get('raw_sha256'))}</code></p>
      {hops_table}
      <pre>{_h(body_sum.get('plain_text_snippet'), default='(No plain-text body)')}</pre>
    </section>

    <section>
      <h2>2. Email Authentication (M05)</h2>
      <p>Mode: <strong>{_h(auth_obj.get('analysis_mode') or a.get('status'))}</strong> (<code>{_h(auth_obj.get('verification_status'))}</code>) &middot;
         SPF: <code>{_h((auth_obj.get('spf') or {}).get('reported_result'))}</code> &middot;
         DKIM: <code>{_h((auth_obj.get('dkim') or {}).get('reported_result'))}</code> &middot;
         DMARC: <code>{_h((auth_obj.get('dmarc') or {}).get('reported_result'))}</code> &middot;
         Alignment: <code>{_h(auth_obj.get('domain_alignment'))}</code></p>
    </section>

    <section>
      <h2>3. URL Analysis (M06)</h2>
      {urls_table}
    </section>

    <section>
      <h2>4. Attachment Inspection (M07)</h2>
      {att_table}
    </section>

    <section>
      <h2>5. YARA Detection (M08)</h2>
      <p>Status: <code>{_h(y.get('status'))}</code> &middot; Matches: <code>{_h(len(y_matches))}</code></p>
      {yara_table}
    </section>

    <section>
      <h2>6. Detection Rules (M09)</h2>
      <p>Matched: <code>{_h(len(r_matches))}</code> / <code>{_h(r_eval.get('rules_evaluated', 0))}</code> evaluated</p>
      {rules_table}
    </section>

    <section>
      <h2>7. IOC Intelligence &amp; Correlation (M10)</h2>
      <p>Unique IOCs: <code>{_h(ioc_sum.get('total_unique', 0))}</code> &middot; Feed Matched: <code>{_h(ioc_sum.get('feed_matched', 0))}</code> &middot; Shared Across Cases: <code>{_h(ioc_sum.get('shared_across_cases', 0))}</code></p>
      {iocs_table}
    </section>

    <section>
      <h2>8. Risk Scoring (M11)</h2>
      <p>Score: <strong>{_h(sc.get('risk_score'))}/100</strong> &middot; Band: <code>{_h(sc.get('risk_band'))}</code> &middot; Confidence: <code>{_h(sc.get('confidence_level'))}</code></p>
      {scoring_table}
    </section>

    <section>
      <h2>9. SOC Escalation &amp; Containment (M12)</h2>
      <p>Recommended Tier: <strong>{_h(es.get('tier_label') or es.get('soc_tier'))}</strong></p>
      {escalation_table}
      {targets_table}
      <pre>{_h(advisory.get('body') or advisory.get('summary'), default='(No user advisory draft)')}</pre>
    </section>

    <section>
      <h2>10. Notes &amp; Investigation Workflow (M03)</h2>
      <p>Status: <code>{_h(wf.get('case_status'))}</code> &middot; Priority: <code>{_h(wf.get('case_priority'))}</code> &middot; Archived: <code>{_h(wf.get('is_archived'))}</code></p>
      {notes_table}
      {activity_table}
    </section>
  </main>
</body>
</html>
"""
