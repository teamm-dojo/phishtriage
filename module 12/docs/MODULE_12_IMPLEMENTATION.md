# Module 12 Implementation — SOC Escalation Advisor

## 1. Overview

Module 12 extends PhishTriage with an offline, deterministic **SOC Escalation & IOC Containment Advisor** (`app/escalation/`) that maps Module 11 `RiskAssessment` and Module 10 IOC intelligence/correlations into:

- **SOC Tiers**: `TIER_1_CLOSE` → `TIER_1_MONITOR` → `TIER_2_IR` → `TIER_3_CSIRT`
- **Control Planes**: `gateway`, `proxy`, `edr`, `iam`, and `soc`
- **Prioritized Action Items**: `P1` (immediate containment) to `P3` (user advisory / closure)
- **IOC-Specific Containment Targets**: Every actionable external IOC mapped to its control plane with strictly defanged presentation (`hxxp://`, `hxxps://`, `[.]`, `[@]`), while excluding private/documentation IPs and common public infrastructure
- **Safe End-User Advisory Draft**: Copyable recipient guidance with zero live URLs or clickable email addresses

## 2. Package Architecture

```text
app/
  escalation/
    __init__.py      # Public exports
    exceptions.py    # EscalationError, EscalationValidationError, EscalationNotFoundError
    models.py        # EscalationPlan, ContainmentAction, IOCContainmentTarget, UserAdvisoryDraft
    schema.py        # Versioned escalation_schema_migrations v1 (case_escalations table)
    advisor.py       # EscalationAdvisor (tier mapping, P1-P3 actions, IOC defanging, advisory)
    service.py       # EscalationService (SQLite persistence, case workflow apply, stats)
  escalation_api.py  # Flask blueprint (/api/escalation/*)
  templates/
    escalation.html  # Dedicated /escalation SOC Escalation workbench
  static/js/
    escalation.js    # Safe DOM client (createElement/textContent/replaceChildren)
```

## 3. Integration Points

- **Schema & Migrations (`app/storage/migrations.py`, `app/escalation/schema.py`)**: Automatically applies `escalation_schema_migrations` v1 (`case_escalations`) without altering Modules 03, 10, or 11 version tables.
- **Case Creation & Ingestion (`app/storage/repository.py`, `app/ingestion/service.py`)**: Automatically computes and persists `EscalationPlan` on `create_case()` and populates `escalation_plan` on `IngestedMessageResult`.
- **Cases API & UI (`app/cases.py`, `app/templates/cases.html`, `app/static/js/cases.js`)**: Added `GET/POST /api/cases/<case_id>/escalation`, Case Detail SOC Escalation Playbook summary, and `/escalation?case_id=...` deep-linking.
- **Navigation & Router (`app/static/js/common.js`, `app/static/js/agent-relay.js`, `app/__init__.py`)**: Registered `/escalation`, added `SOC Escalation` to the Staggered Menu, and added `Escalation` (M12) to the `AgentRelay` router on `/workbench`.
