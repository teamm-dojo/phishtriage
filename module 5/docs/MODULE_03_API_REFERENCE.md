# Module 03 — Case Management REST API Reference

Base prefix: `/api/cases`  
All responses use `application/json`. Error responses return `{"error": "<message>"}` without SQL details, stack traces, or internal filesystem paths.

> **Security Note:** No authentication is currently implemented. Intended for local-only usage.

---

## Summary of Endpoints

| Method | Path | Purpose | Success Status |
| --- | --- | --- | --- |
| `POST` | `/api/cases` | Parse email and create a case | `201` |
| `GET` | `/api/cases` | Search, filter, sort, and paginate cases | `200` |
| `GET` | `/api/cases/<case_id>` | Retrieve a full case record | `200` |
| `PATCH` | `/api/cases/<case_id>` | Update case `title` and/or `priority` | `200` |
| `PATCH` | `/api/cases/<case_id>/status` | Transition case workflow status | `200` |
| `DELETE` | `/api/cases/<case_id>` | Archive case (non-destructive soft delete) | `200` |
| `POST` | `/api/cases/<case_id>/archive` | Explicitly archive a case | `200` |
| `POST` | `/api/cases/<case_id>/restore` | Restore an archived case | `200` |
| `GET` | `/api/cases/<case_id>/notes` | List analyst notes | `200` |
| `POST` | `/api/cases/<case_id>/notes` | Add an analyst note | `201` |
| `GET` | `/api/cases/<case_id>/findings` | List findings for a case | `200` |
| `GET` | `/api/cases/<case_id>/iocs` | List IOCs linked to a case | `200` |
| `GET` | `/api/cases/<case_id>/activity` | List investigation activity history | `200` |

---

## Common Error Status Codes

- `400 Bad Request` — Invalid JSON, missing/empty email, invalid case ID, invalid status/priority/sort field, oversized text, or pagination bounds exceeded.
- `404 Not Found` — Case ID does not exist (or unknown `/api/*` route).
- `409 Conflict` — Disallowed status transition, archiving an already archived case, or restoring an active case.
- `413 Payload Too Large` — Request exceeds configured upload limit (`16 MB` default).
- `500 Internal Server Error` — Unexpected database or server failure (sanitized message).

---

## Endpoint Examples

### `POST /api/cases`

Accepts multipart file upload (`file`), form field (`raw_email`), JSON (`{"raw_email": "...", "title": "...", "priority": "HIGH", "actor": "soc-1"}`), or raw RFC 5322 request body.

**Request:**
```json
{
  "raw_email": "From: security@corp.example\r\nTo: user@corp.example\r\nSubject: Verify Session\r\n\r\nBody",
  "title": "Session Phish",
  "priority": "HIGH",
  "actor": "soc-1"
}
```

**Response (`201 Created`):**
```json
{
  "id": 1,
  "case_reference": "PT-20261220-42675F",
  "title": "Session Phish",
  "subject": "Verify Session",
  "sender": "security@corp.example",
  "recipient": "user@corp.example",
  "message_id": null,
  "raw_sha256": "<64-char hex SHA-256>",
  "parsed_email": { "...": "Module 02 ParsedEmail object" },
  "status": "NEW",
  "priority": "HIGH",
  "risk_score": null,
  "threat_class": null,
  "created_at": "2026-12-20T06:16:00.000000+00:00",
  "updated_at": "2026-12-20T06:16:00.000000+00:00",
  "archived_at": null,
  "is_archived": false
}
```

### `GET /api/cases`

Query parameters:
- `q` (or `search`): matches `case_reference`, `subject`, `sender`, `recipient`, `message_id`, `raw_sha256`
- `status`: `NEW`, `IN_PROGRESS`, `UNDER_REVIEW`, `ESCALATED`, `CLOSED`
- `priority`: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
- `created_from`, `created_to`: ISO-8601 date/timestamp bounds
- `archived`: `false` (default), `true`, or `all`
- `sort_by`: `created_at` (default), `updated_at`, `priority`
- `sort_dir`: `desc` (default), `asc`
- `page`: positive integer (default `1`)
- `page_size`: `1..PHISHTRIAGE_MAX_PAGE_SIZE` (default `20`, max `100`)

**Response (`200 OK`):**
```json
{
  "items": [
    {
      "id": 1,
      "case_reference": "PT-20261220-42675F",
      "title": "Session Phish",
      "subject": "Verify Session",
      "sender": "security@corp.example",
      "recipient": "user@corp.example",
      "message_id": null,
      "raw_sha256": "<64-char hex SHA-256>",
      "status": "NEW",
      "priority": "HIGH",
      "risk_score": null,
      "threat_class": null,
      "created_at": "2026-12-20T06:16:00.000000+00:00",
      "updated_at": "2026-12-20T06:16:00.000000+00:00",
      "archived_at": null,
      "is_archived": false
    }
  ],
  "total": 1,
  "page": 1,
  "page_size": 20,
  "total_pages": 1
}
```

### `PATCH /api/cases/<case_id>`
Updates `title` and/or `priority`. Changing `status` via this endpoint is rejected with `400`.
```json
{ "title": "Updated Title", "priority": "CRITICAL", "actor": "soc-2" }
```

### `PATCH /api/cases/<case_id>/status`
Transitions case status according to `ALLOWED_STATUS_TRANSITIONS`.
```json
{ "status": "IN_PROGRESS", "actor": "soc-2" }
```

### `DELETE /api/cases/<case_id>` / `POST /api/cases/<case_id>/archive` / `POST /api/cases/<case_id>/restore`
Archive sets `archived_at` without changing `status`. Restore clears `archived_at` without changing `status`.

### `POST /api/cases/<case_id>/notes`
```json
{ "note": "Verified mismatched Return-Path domain.", "author": "soc-2" }
```
Returns `201 Created` with `id`, `case_id`, `author`, `note`, `created_at`, `updated_at`.

### `GET /api/cases/<case_id>/findings` | `/iocs` | `/activity`
Each returns `200 OK` with `{"case_id": <id>, "items": [...]}`.

### Backward-Compatible Module 01 & 02 Endpoints
- `GET /health` — unchanged (`200 OK`).
- `POST /parse` — unchanged contract; `ParsedEmail` now includes additive `raw_sha256`.
