# Module 04 — Ingestion & Samples API Reference

All endpoints return `application/json`. Error responses return `{"error": "<message>"}` without internal paths, SQL details, or stack traces.

---

## Endpoints

| Method | Path | Purpose | Status Codes |
| --- | --- | --- | --- |
| `POST` | `/api/ingestion/eml` | Upload & ingest single `.eml` file | `200`, `400`, `413`, `415` |
| `POST` | `/api/ingestion/mbox` | Upload & batch-ingest `.mbox`/`.mbx` mailbox | `200`, `400`, `413`, `415` |
| `POST` | `/api/ingestion/raw` | Ingest raw RFC 5322 text (JSON/form/body) | `200`, `400`, `413` |
| `GET` | `/api/samples` | List allowlisted synthetic samples (`?category=`) | `200`, `400`, `500` |
| `GET` | `/api/samples/<sample_id>` | Get metadata for one sample | `200`, `400`, `404`, `500` |
| `POST` | `/api/samples/<sample_id>/ingest` | Ingest a synthetic sample | `200`, `400`, `404`, `413`, `500` |

Backward-compatible endpoints preserved: `GET /health`, `POST /parse`, and all `/api/cases/*` routes.

---

## Request Examples

### `POST /api/ingestion/eml` (`multipart/form-data`)
Fields:
- `file` (required): `.eml` file
- `save_as_case` (optional): `true`/`false` (default `false`)
- `skip_duplicates` (optional): `true`/`false` (default `false`)
- `title`, `priority`, `actor` (optional)

### `POST /api/ingestion/mbox` (`multipart/form-data`)
Fields:
- `file` (required): `.mbox` or `.mbx` file
- `save_as_case` (optional): `true`/`false`
- `skip_duplicates` (optional): `true`/`false`
- `max_messages` (optional): positive integer (clamped to server `PHISHTRIAGE_MAX_MBOX_MESSAGES`)
- `priority`, `actor` (optional)

### `POST /api/ingestion/raw` (`application/json`)
```json
{
  "raw_email": "From: a@northwind.example\r\nSubject: Test\r\n\r\nBody",
  "save_as_case": true,
  "skip_duplicates": false,
  "title": "Optional Title",
  "priority": "MEDIUM",
  "actor": "analyst-1"
}
```

### `POST /api/samples/<sample_id>/ingest` (`application/json`)
```json
{
  "save_as_case": true,
  "skip_duplicates": false,
  "priority": "HIGH",
  "actor": "analyst-1"
}
```

---

## Response Format (`IngestionBatchResult`)

```json
{
  "success": true,
  "batch_id": "ING-5E0C3BFE",
  "source_type": "EML_FILE",
  "source_name": "verify.eml",
  "total_discovered": 1,
  "processed_count": 1,
  "parsed_count": 1,
  "persisted_count": 1,
  "failed_count": 0,
  "skipped_count": 0,
  "duplicate_count": 0,
  "truncated": false,
  "duration_ms": 1.72,
  "warnings": ["Sender header mismatch detected during parsing."],
  "items": [
    {
      "index": 1,
      "status": "PARSED",
      "raw_sha256": "<64-char hex SHA-256>",
      "raw_size_bytes": 620,
      "subject": "Action Required: Verify Your Corporate Account",
      "sender": "alerts@portal-verify.example",
      "message_id": "<phish-verify-001@portal-verify.example>",
      "attachment_count": 0,
      "hop_count": 2,
      "sender_mismatch": true,
      "parsed_email": { "...": "full object for single-message sources; null for MBOX batches" },
      "persisted": true,
      "case_id": 1,
      "case_reference": "PT-20261220-2037D0",
      "duplicate": {
        "is_duplicate": false,
        "in_batch": false,
        "existing_case_references": []
      },
      "warnings": ["Sender header mismatch detected during parsing."],
      "error": null
    }
  ]
}
```
