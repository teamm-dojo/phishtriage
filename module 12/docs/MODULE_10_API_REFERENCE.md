# Module 10 API Reference

> **Deployment Note**: PhishTriage is a local offline analyst workbench. Feed import and case indexing endpoints are intended for local use only and are not hardened for unauthenticated public deployment.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/iocs` | Dedicated IOC Intelligence HTML workbench |
| `GET` | `/api/iocs` | Paginated IOC registry (`type`, `classification`, `feed_matched`, `min_cases`, `q`, `include_internal`, `include_common`, `sort_by`, `sort_dir`, `page`, `page_size`) |
| `GET` | `/api/iocs/stats` | Summary KPIs, type distribution, and recently observed indicators |
| `GET` | `/api/iocs/export` | Formula-safe CSV export of defanged indicators |
| `GET` | `/api/iocs/<ioc_id>` | IOC detail including occurrences, feed matches, and related cases |
| `GET` | `/api/iocs/<ioc_id>/cases` | Related distinct cases for an IOC (`include_archived`) |
| `POST` | `/api/iocs/extract` | Extract IOCs from `raw_email`, `sample_id`, multipart `.eml`, or re-index existing `case_id` (`save_as_case=false` default) |
| `POST` | `/api/iocs/index-cases` | Idempotently index existing stored cases |
| `GET` | `/api/iocs/feeds` | List imported feeds, import audit log, and bundled synthetic feeds |
| `POST` | `/api/iocs/feeds/import` | Offline JSON/CSV feed import (`bundled_feed`, multipart `file`, inline `csv_content`, or JSON object with `indicators`; `import_mode`: `strict` or `partial`) |
| `GET` | `/api/cases/<case_id>/iocs` | Backward-compatible Module 03 `items` + enriched `extracted_iocs`, `total_extracted`, and `summary` |
| `GET` | `/api/cases/<case_id>/correlations` | Cross-case correlations (`include_archived`, `include_internal`, `include_common`) |

## Allowlisted Sort Fields (`GET /api/iocs`)

`last_seen_at`, `first_seen_at`, `distinct_case_count`, `occurrence_count`, `indicator_type`, `canonical_value`, `classification`.
Sort directions: `asc`, `desc`. Maximum `page_size`: `100` (configurable via `PHISHTRIAGE_MAX_PAGE_SIZE`).

## Example Calls

```bash
# Import bundled synthetic JSON feed
curl -X POST http://127.0.0.1:5000/api/iocs/feeds/import \
  -H "Content-Type: application/json" \
  -d '{"bundled_feed": "synthetic_threat_feed.json", "import_mode": "strict"}'

# Query shared feed-listed domains
curl "http://127.0.0.1:5000/api/iocs?type=domain&feed_matched=true&min_cases=2&sort_by=distinct_case_count"

# Get cross-case correlations for case 1
curl "http://127.0.0.1:5000/api/cases/1/correlations?include_archived=true"
```

## Error Status Codes

- `400` — Invalid IOC type/value, invalid query/sort/pagination parameter, remote URL or traversal attempt, or `ROLLED_BACK` strict feed import.
- `404` — IOC ID, case ID, sample ID, or bundled feed not found.
- `413` — Payload exceeds configured upload limit.
- `500` — Sanitized database/internal error (no stack traces exposed).
