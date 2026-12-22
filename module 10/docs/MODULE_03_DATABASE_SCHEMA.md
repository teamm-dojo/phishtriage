# Module 03 — Database Schema Reference

SQLite schema version: **`1`** (`LATEST_SCHEMA_VERSION = 1`).

All timestamps are stored as UTC ISO-8601 strings (e.g., `2026-12-20T06:16:00.123456+00:00`).  
Foreign keys are enforced on every connection via `PRAGMA foreign_keys = ON`.  
File-backed databases enable `PRAGMA journal_mode = WAL` and `PRAGMA busy_timeout = 5000` (configurable).

---

## Entity-Relationship Diagram

```mermaid
erDiagram
    CASES ||--o{ FINDINGS : "has"
    CASES ||--o{ ANALYST_NOTES : "has"
    CASES ||--o{ CASE_ACTIVITY : "logs"
    CASES ||--o{ CASE_IOCS : "links"
    IOCS ||--o{ CASE_IOCS : "referenced_by"

    SCHEMA_MIGRATIONS {
        INTEGER version PK
        TEXT name
        TEXT applied_at
    }

    CASES {
        INTEGER id PK
        TEXT case_reference UK
        TEXT title
        TEXT subject
        TEXT sender
        TEXT recipient
        TEXT message_id
        TEXT raw_sha256
        TEXT parsed_email_json
        TEXT status
        TEXT priority
        REAL risk_score "nullable"
        TEXT threat_class "nullable"
        TEXT created_at
        TEXT updated_at
        TEXT archived_at "nullable"
    }

    FINDINGS {
        INTEGER id PK
        INTEGER case_id FK
        TEXT source_module
        TEXT finding_type
        TEXT title
        TEXT description "nullable"
        TEXT severity
        TEXT evidence_json "nullable"
        TEXT created_at
    }

    IOCS {
        INTEGER id PK
        TEXT indicator_type
        TEXT indicator_value
        TEXT normalized_value
        TEXT first_seen_at
        TEXT last_seen_at
    }

    CASE_IOCS {
        INTEGER case_id PK,FK
        INTEGER ioc_id PK,FK
        TEXT source
        TEXT created_at
    }

    ANALYST_NOTES {
        INTEGER id PK
        INTEGER case_id FK
        TEXT author
        TEXT note
        TEXT created_at
        TEXT updated_at
    }

    CASE_ACTIVITY {
        INTEGER id PK
        INTEGER case_id FK
        TEXT action
        TEXT previous_value "nullable"
        TEXT new_value "nullable"
        TEXT actor
        TEXT created_at
    }
```

---

## Table Definitions & Constraints

### 1. `schema_migrations`
Tracks applied migration versions for idempotent, version-controlled upgrades.
- `version`: `INTEGER PRIMARY KEY`
- `name`: `TEXT NOT NULL`
- `applied_at`: `TEXT NOT NULL`

### 2. `cases`
Stores investigation metadata and parsed email JSON (no raw email bytes or attachment binary payloads).
- `case_reference`: `TEXT NOT NULL UNIQUE` (`PT-YYYYMMDD-XXXXXX`)
- `raw_sha256`: `TEXT NOT NULL` (indexed, **not** unique so duplicate emails can map to separate cases)
- `status`: `CHECK (status IN ('NEW', 'IN_PROGRESS', 'UNDER_REVIEW', 'ESCALATED', 'CLOSED'))`
- `priority`: `CHECK (priority IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))`
- `risk_score`, `threat_class`: nullable placeholders for Module 11
- `archived_at`: nullable UTC timestamp (`NULL` = active)
- **Indexes:** `status`, `priority`, `created_at`, `updated_at`, `archived_at`, `raw_sha256`, `message_id`, `sender`, `subject`

### 3. `findings`
Stores analysis findings from Module 02 (`parser`) and future modules (`auth`, `url`, `attachment`, `yara`, `rules`).
- `severity`: `CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))`
- `FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT`
- **Indexes:** `case_id`, `source_module`, `severity`

### 4. `iocs`
Stores normalized indicators of compromise prepared for future correlation (Module 10).
- `indicator_type`: `CHECK (indicator_type IN ('IP', 'DOMAIN', 'URL', 'EMAIL', 'SHA256', 'MD5'))`
- `UNIQUE (indicator_type, normalized_value)`
- **Indexes:** `normalized_value`, `indicator_type`

### 5. `case_iocs`
Many-to-many join linking cases and IOCs without duplicate associations.
- `PRIMARY KEY (case_id, ioc_id)`
- `FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT`
- `FOREIGN KEY (ioc_id) REFERENCES iocs(id) ON DELETE RESTRICT`
- **Indexes:** `ioc_id`

### 6. `analyst_notes`
Stores local analyst investigation notes.
- `note`: `CHECK (length(trim(note)) > 0)`
- `FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT`
- **Indexes:** `case_id`

### 7. `case_activity`
Records case creation, title/priority edits, status transitions, note additions/edits, archival, and restoration.
- `FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE RESTRICT`
- **Indexes:** `case_id`
- Note: Intended for investigation traceability; not cryptographically tamper-proof.
