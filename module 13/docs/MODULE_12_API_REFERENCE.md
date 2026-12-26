# Module 12 API Reference

> **Deployment Note**: PhishTriage is a local offline analyst workbench without user authentication.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/escalation` | Dedicated SOC Escalation & Containment HTML workbench |
| `GET` | `/api/escalation/config` | Read-only SOC tiers, priorities (`P1`–`P3`), and control-plane definitions |
| `GET` | `/api/escalation/stats` | Aggregate escalation counts by tier, total P1 actions, and priority queue |
| `POST` | `/api/escalation/advise` | Generate an escalation plan from `raw_email`, `sample_id`, `.eml`/`.mbox` upload, or `case_id` |
| `POST` | `/api/escalation/escalate-cases` | Idempotently generate and persist escalation plans for stored cases (`limit`, default `500`) |
| `GET` | `/api/cases/<case_id>/escalation` | Retrieve persisted `EscalationPlan` (or evaluate read-only if unpersisted) |
| `POST` | `/api/cases/<case_id>/escalation` | Regenerate & persist `EscalationPlan` (optional `apply_recommendation=true` to transition case status/priority) |

## Error Status Codes

- `400` — Missing/empty payload, invalid `case_id`/`limit`/boolean parameter, or malformed email.
- `404` — Case ID or sample ID not found.
- `413` — Upload exceeds size cap.
- `415` — Unsupported archive or media type.
- `500` — Sanitized database/internal error without stack traces.
