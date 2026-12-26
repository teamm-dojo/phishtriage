# PhishTriage — Module 12 Presentation: SOC Escalation Advisor

## Slide 1: Title
- **PhishTriage — Module 12**
- **SOC Escalation & IOC Containment Advisor**
- Maps Module 11 Risk Scores & Module 10 IOC Intelligence to SOC Tiers, Control Planes, P1–P3 Playbooks, and Safe User Advisories.

## Slide 2: Objective
- Translate scores and indicators into clear operational decisions:
  - Tier 1 Close → Tier 1 Monitor → Tier 2 IR → Tier 3 CSIRT
  - Concrete Gateway, Proxy, EDR, and IAM actions
  - Prioritized P1–P3 execution order
  - Safe, defanged end-user advisory draft

## Slide 3: IOC-Specific Containment & Safety Guardrails
- `url` / `domain` → Web Proxy / DNS & Gateway
- `email` / external `ipv4`/`ipv6` → Email Gateway
- `sha256` / `sha1` / `md5` → EDR blocklist & endpoint hunt
- Private/documentation IPs & common public providers (`gmail.com`) explicitly excluded (`excluded_iocs`).
- 100% defanged output verified programmatically (`all_iocs_defanged=True`).

## Slide 4: Architecture & Integration
- `app/escalation/`: `advisor.py`, `service.py`, `models.py`, `schema.py`, `exceptions.py`.
- `app/escalation_api.py`: `/api/escalation/config`, `/api/escalation/stats`, `/api/escalation/advise`, `/api/escalation/escalate-cases`.
- `app/cases.py`: `GET/POST /api/cases/<id>/escalation` (with optional `apply_recommendation=true`).
- Dedicated `/escalation` workbench + Case Detail panel + `AgentRelay` router (`11 Modules`).

## Slide 5: Verification
- 10 new Module 12 tests (`test_escalation_advisor.py`, `test_escalation_integration.py`, `test_escalation_api.py`, `test_escalation_security.py`).
- **77 passed in 7.48s** across Module 12, Module 11, and core integration suites.
- `node --check` passed on `escalation.js`, `agent-relay.js`, `common.js`, `cases.js`.
