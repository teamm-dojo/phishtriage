# PhishTriage — Module 09 API Reference

All Module 09 endpoints operate strictly offline and reuse existing safe ingestion, parsing, analysis, and native YARA interfaces.

## Endpoints

### `GET /api/rules`
Returns the read-only inventory of validated YAML detection rules loaded at application startup.

**Response `200 OK` (excerpt):**
```json
{
  "catalog_version": "1.0-800ddf98",
  "total_rules": 24,
  "enabled_rules": 24,
  "disabled_rules": 0,
  "categories": {
    "attachments": 5,
    "authentication": 5,
    "composite": 3,
    "headers": 4,
    "urls": 5,
    "yara": 2
  },
  "supported_operators": ["eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "contains", "exists"],
  "rules": [...]
}
```

### `POST /api/rules/evaluate`
Evaluates bundled YAML detection rules against an email, MBOX mailbox, or allowlisted synthetic sample.

**Accepted inputs:**
- Multipart `file` upload (`.eml` or `.mbox`/`.mbx`) with optional `save_as_case`, `priority`, `title`, `actor`.
- JSON `{"raw_email": "...", "save_as_case": false}`.
- JSON `{"sample_id": "att-macro-docm-lure", "save_as_case": false}`.
- Form field `raw_email=...`.
- Raw RFC 5322 request body (`Content-Type: message/rfc822`).

**Rejected inputs (`400 Bad Request`):**
- Forbidden fields/parameters: `rule`, `rules`, `rule_yaml`, `rule_source`, `rule_path`, `rules_dir`, `expression`, `eval`, `code`, `script`, `include`.
- Empty/missing email payload, invalid JSON, malformed email.
- Unknown `sample_id` returns `404 Not Found`.
- Oversized uploads return `413 Payload Too Large`.

**Response `200 OK` (single email, excerpt):**
```json
{
  "catalog_version": "1.0-800ddf98",
  "total_rules": 24,
  "enabled_rules": 24,
  "disabled_rules": 0,
  "rules_evaluated": 24,
  "rules_matched": 8,
  "rules_not_matched": 16,
  "rules_skipped": 0,
  "rules_indeterminate": 0,
  "rules_errored": 0,
  "severity_breakdown": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 6, "LOW": 1, "INFO": 0},
  "findings": [...],
  "evaluations": [...],
  "warnings": [...],
  "processing_duration_ms": 1.2,
  "analyzer_availability": {...},
  "evaluation_mode": "offline",
  "provenance": "live_evaluation",
  "persisted": true,
  "case_id": 1,
  "case_reference": "PT-20261221-85AB13"
}
```

### `GET /api/cases/<case_id>/rules`
Returns stored `rule_engine` findings and a freshly evaluated `rule_evaluation` report for a persisted SQLite case. Historical cases without raw attachment bytes reuse persisted `yara_engine` findings with `provenance: "mixed_with_persisted_findings"` and keep byte-dependent checks as `INDETERMINATE`.

- Invalid non-numeric `<case_id>` → `400 Bad Request`.
- Missing case → `404 Not Found`.
- Preserves `risk_score: null` and `threat_class: null` for Module 11.

### `GET /rules`
Renders the dedicated Module 09 Explainable Detection Rule Engine web workbench (`app/templates/rules.html`). Supports `?case_id=<id>` deep-linking from `/cases`.
