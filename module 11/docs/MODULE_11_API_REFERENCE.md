# Module 11 API Reference

> **Deployment Note**: PhishTriage is a local offline analyst workbench. Scoring endpoints reuse local case storage and offline rules/IOCs without authentication.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/scoring` | Dedicated Risk Scoring & Threat Classification HTML workbench |
| `GET` | `/api/scoring/config` | Read-only category caps, risk band thresholds, threat classes, and confidence levels |
| `GET` | `/api/scoring/stats` | Aggregate scoring counts by band, threat class, confidence, average score, and top-risk cases |
| `POST` | `/api/scoring/evaluate` | Score `raw_email`, `sample_id`, multipart `.eml`/`.mbox` upload (`save_as_case=false` default), or existing `case_id` (`persist=true` default) |
| `POST` | `/api/scoring/score-cases` | Idempotently compute and persist risk scores for stored cases (`limit`, default `500`) |
| `GET` | `/api/cases/<case_id>/score` | Retrieve persisted `RiskAssessment` (or compute read-only if unscored) |
| `POST` | `/api/cases/<case_id>/score` | Re-evaluate and persist `RiskAssessment` (incorporating new feeds or cross-case correlations) and update `cases.risk_score` / `cases.threat_class` |

## Example Calls

```bash
# Score a bundled synthetic sample offline
curl -X POST http://127.0.0.1:5000/api/scoring/evaluate \
  -H "Content-Type: application/json" \
  -d '{"sample_id": "phish-spf-dkim-dmarc-fail"}'

# Re-score case 1 after importing new offline threat feeds
curl -X POST http://127.0.0.1:5000/api/cases/1/score \
  -H "Content-Type: application/json" \
  -d '{"actor": "soc-lead"}'
```

## Error Status Codes

- `400` — Missing/empty payload, invalid `case_id`/`limit`/boolean parameter, or malformed email.
- `404` — Case ID or sample ID not found.
- `413` — Upload exceeds configured size limit.
- `415` — Unsupported archive or media type.
- `500` — Sanitized internal/database error (no stack traces exposed).
