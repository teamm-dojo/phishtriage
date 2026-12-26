# Module 13 — Dashboard & Reporting API Reference

All endpoints below are registered on `reporting_bp` in `app/routes/reporting.py` and operate strictly offline.

## Web Route

- **`GET /dashboard`**: Renders the Module 13 multi-panel analyst workbench (`app/templates/dashboard.html`).

## REST Endpoints

### 1. Dashboard Overview
- **`GET /api/dashboard/overview`**
- **200 Response**:
  - `total_cases`, `active_cases`, `archived_cases`
  - `by_status` (`NEW`, `IN_PROGRESS`, `UNDER_REVIEW`, `ESCALATED`, `CLOSED`)
  - `by_priority` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
  - `risk_bands` (`Critical`, `High`, `Medium`, `Low`, `Benign`, `Unscored`)
  - `escalation_tiers` (`TIER_1_CLOSE`, `TIER_1_MONITOR`, `TIER_2_IR`, `TIER_3_CSIRT`)
  - `samples_count`
  - `domains` (all 10 domain catalog entries)
  - `supported_formats` (`["json", "markdown", "html"]`)

### 2. Unified 10-Domain Case Report
- **`GET /api/cases/<case_id>/report`**
- **Query Parameters**:
  - `format`: `json` (default), `markdown` (`md`), or `html`
  - `download`: boolean (`1`/`true`/`0`/`false`) — attaches `Content-Disposition: attachment`
  - `include_notes`: boolean (default `true`)
  - `include_activity`: boolean (default `true`)
- **Headers**: Includes `X-Content-Type-Options: nosniff`.
- **Errors**: `400` invalid `case_id` / `format` / boolean query param; `404` case not found.

### 3. Direct Format Endpoints
- **`GET /api/cases/<case_id>/report/json`** (`application/json; charset=utf-8`)
- **`GET /api/cases/<case_id>/report/markdown`** (`text/markdown; charset=utf-8`)
- **`GET /api/cases/<case_id>/report/html`** (`text/html; charset=utf-8`, printable standalone HTML)
