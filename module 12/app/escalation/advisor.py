"""Deterministic SOC Escalation & IOC Containment Advisor (Module 12).

Maps Module 11 RiskAssessment and Module 10 IOC intelligence / correlations to:
- SOC Tiers: Tier 1 Close -> Tier 1 Monitor -> Tier 2 IR -> Tier 3 CSIRT
- Control Planes: Gateway, Proxy, EDR, IAM, SOC
- Prioritized Action Items: P1 (immediate containment) to P3 (closure / advisory)
- IOC-specific containment steps with strictly defanged indicators
- Safe end-user advisory draft (zero live URLs or clickable addresses)
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from app.escalation.exceptions import EscalationValidationError
from app.escalation.models import (
    ADVISOR_VERSION,
    CONTROL_PLANE_LABELS,
    CONTROL_PLANES,
    PRIORITY_ORDER,
    CONTROL_PLANE_ORDER,
    SOC_TIER_LABELS,
    SOC_TIER_SLAS,
    ContainmentAction,
    EscalationPlan,
    ExcludedIndicatorNote,
    IOCContainmentTarget,
    UserAdvisoryDraft,
)
from app.ioc.normalizer import defang_email
from app.scoring.engine import RiskScoringEngine
from app.urls.defanger import defang_text

_RAW_URL_RE = re.compile(r"https?://", re.IGNORECASE)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _as_dict(obj: Any) -> dict[str, Any] | None:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        res = obj.to_dict()
        return res if isinstance(res, dict) else None
    return None


def _defang_value(value: str, indicator_type: str = "") -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if indicator_type == "email" or ("@" in text and "://" not in text):
        return defang_email(text)
    defanged = defang_text(text)
    # Ensure bare domains/IPs/hashes are also bracket-defanged safely if defang_text left dots
    if indicator_type in {"domain", "ipv4"} and "[.]" not in defanged:
        defanged = defanged.replace(".", "[.]")
    return defanged


def _safe_defang_prose(text: str | None) -> str:
    if not text:
        return ""
    out = defang_text(str(text))
    if "@" in out and "[@]" not in out:
        out = out.replace("@", "[@]")
    return out


def _normalize_ioc_list(
    *,
    ioc_records: list[Any] | None = None,
    ioc_report: Any | None = None,
) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    if ioc_records:
        for rec in ioc_records:
            d = _as_dict(rec)
            if d and d.get("ioc_id"):
                by_id[str(d["ioc_id"])] = d

    rep_dict = _as_dict(ioc_report)
    if rep_dict:
        feed_map = rep_dict.get("feed_matches") if isinstance(rep_dict.get("feed_matches"), dict) else {}
        for ind in rep_dict.get("indicators") or []:
            d = _as_dict(ind)
            if not d or not d.get("ioc_id"):
                continue
            iid = str(d["ioc_id"])
            if iid in by_id:
                continue
            fm_entry = feed_map.get(iid) if isinstance(feed_map, dict) else None
            fm_status = str(fm_entry.get("status") or "no_match") if isinstance(fm_entry, dict) else "no_match"
            by_id[iid] = {
                "ioc_id": iid,
                "indicator_type": d.get("indicator_type", ""),
                "canonical_value": d.get("canonical_value", ""),
                "display_value": d.get("display_value") or d.get("canonical_value", ""),
                "distinct_case_count": int(d.get("distinct_case_count") or 1),
                "significance": d.get("significance", "informational"),
                "feed_match_status": fm_status,
                "is_internal_or_special": bool(d.get("is_internal_or_special", False)),
                "is_common_infrastructure": bool(d.get("is_common_infrastructure", False)),
                "classification": d.get("classification", "observed"),
            }
    return [by_id[k] for k in sorted(by_id)]


class EscalationAdvisor:
    """Deterministic SOC Escalation & Containment Advisor (Module 12)."""

    def advise(
        self,
        *,
        assessment: Any,
        ioc_records: list[Any] | None = None,
        ioc_report: Any | None = None,
        correlations: dict[str, Any] | None = None,
        subject: str | None = None,
        sender: str | None = None,
        recipient: str | None = None,
        case_id: int | None = None,
        case_reference: str | None = None,
    ) -> EscalationPlan:
        """Map a Module 11 RiskAssessment and Module 10 IOCs to a prioritized SOC playbook."""
        assess_dict = _as_dict(assessment)
        if not assess_dict or "risk_score" not in assess_dict:
            raise EscalationValidationError("A valid Module 11 RiskAssessment is required.")

        risk_score = max(0.0, min(100.0, float(assess_dict.get("risk_score") or 0.0)))
        risk_band = str(assess_dict.get("risk_band") or "Benign")
        threat_class = str(assess_dict.get("threat_class") or "benign")
        threat_class_label = str(assess_dict.get("threat_class_label") or threat_class)
        confidence_level = str(assess_dict.get("confidence_level") or "low")
        contributions = list(assess_dict.get("contributions") or [])
        corroboration_count = int(assess_dict.get("corroboration_count") or 0)

        iocs = _normalize_ioc_list(ioc_records=ioc_records, ioc_report=ioc_report)
        related_case_count = int((correlations or {}).get("related_case_count") or 0)

        active_feed_iocs = [
            i for i in iocs
            if not i.get("is_internal_or_special")
            and not i.get("is_common_infrastructure")
            and i.get("feed_match_status") == "matched"
        ]
        shared_campaign_iocs = [
            i for i in iocs
            if not i.get("is_internal_or_special")
            and not i.get("is_common_infrastructure")
            and int(i.get("distinct_case_count") or 1) >= 2
        ]

        # 1. Determine SOC Tier & Case Status/Priority Recommendation
        soc_tier, rec_status, rec_priority, reasons = self._determine_tier(
            risk_score=risk_score,
            risk_band=risk_band,
            threat_class=threat_class,
            confidence_level=confidence_level,
            corroboration_count=corroboration_count,
            active_feed_count=len(active_feed_iocs),
            shared_ioc_count=len(shared_campaign_iocs),
            related_case_count=related_case_count,
        )

        # 2. Map IOCs to Control-Plane Containment Targets (always defanged)
        containment_targets, excluded_iocs = self._build_ioc_targets(
            iocs=iocs,
            risk_band=risk_band,
            threat_class=threat_class,
        )

        # 3. Build Prioritized P1-P3 Action Items across Gateway, Proxy, EDR, IAM, SOC
        action_items = self._build_action_items(
            soc_tier=soc_tier,
            risk_score=risk_score,
            risk_band=risk_band,
            threat_class=threat_class,
            contributions=contributions,
            containment_targets=containment_targets,
            related_case_count=related_case_count,
            shared_ioc_count=len(shared_campaign_iocs),
        )

        # 4. Build Safe Defanged End-User Advisory Draft
        user_advisory = self._build_user_advisory(
            soc_tier=soc_tier,
            risk_band=risk_band,
            threat_class=threat_class,
            threat_class_label=threat_class_label,
            subject=subject,
            sender=sender,
            recipient=recipient,
            containment_targets=containment_targets,
        )

        # Sort action items deterministically: P1 -> P2 -> P3, then control plane
        action_items.sort(
            key=lambda a: (
                PRIORITY_ORDER.get(a.priority, 99),
                CONTROL_PLANE_ORDER.get(a.control_plane, 99),
                a.action_id,
            )
        )

        actions_by_priority = {p: 0 for p in ("P1", "P2", "P3")}
        for item in action_items:
            actions_by_priority[item.priority] = actions_by_priority.get(item.priority, 0) + 1

        actions_by_cp = {cp: 0 for cp in CONTROL_PLANES}
        for item in action_items:
            actions_by_cp[item.control_plane] = actions_by_cp.get(item.control_plane, 0) + 1

        # Guarantee all serialized IOCs are defanged (no raw http:// or https://)
        all_defanged = self._verify_all_defanged(containment_targets, action_items, user_advisory)

        return EscalationPlan(
            soc_tier=soc_tier,
            soc_tier_label=SOC_TIER_LABELS[soc_tier],
            sla_target=SOC_TIER_SLAS[soc_tier],
            recommended_case_status=rec_status,
            recommended_case_priority=rec_priority,
            risk_score=risk_score,
            risk_band=risk_band,
            threat_class=threat_class,
            threat_class_label=threat_class_label,
            confidence_level=confidence_level,
            escalation_reasons=reasons,
            action_items=action_items,
            containment_targets=containment_targets,
            excluded_iocs=excluded_iocs,
            actions_by_priority=actions_by_priority,
            actions_by_control_plane=actions_by_cp,
            user_advisory=user_advisory,
            all_iocs_defanged=all_defanged,
            advisor_mode="offline",
            advisor_version=ADVISOR_VERSION,
            generated_at=_utc_now_iso(),
            case_id=case_id or assess_dict.get("case_id"),
            case_reference=case_reference or assess_dict.get("case_reference"),
            persisted=False,
        )

    @staticmethod
    def _determine_tier(
        *,
        risk_score: float,
        risk_band: str,
        threat_class: str,
        confidence_level: str,
        corroboration_count: int,
        active_feed_count: int,
        shared_ioc_count: int,
        related_case_count: int,
    ) -> tuple[str, str, str, list[str]]:
        reasons: list[str] = []

        if risk_band == "High" or risk_score >= 70.0:
            reasons.append(
                f"Risk score {risk_score}/100 ({risk_band}) crosses the >=70 High-risk CSIRT threshold."
            )
            if active_feed_count > 0:
                reasons.append(f"{active_feed_count} indicator(s) matched active offline threat feeds.")
            if shared_ioc_count > 0 or related_case_count > 0:
                reasons.append(
                    f"Cross-case correlation links {shared_ioc_count} indicator(s) across {related_case_count} related case(s)."
                )
            priority = "CRITICAL" if (risk_score >= 85.0 or threat_class == "malware" or active_feed_count > 0) else "HIGH"
            return "TIER_3_CSIRT", "ESCALATED", priority, reasons

        if risk_band == "Suspicious" or risk_score >= 40.0:
            if active_feed_count > 0 and (shared_ioc_count > 0 or related_case_count > 0) and threat_class != "benign":
                reasons.append(
                    f"Suspicious score ({risk_score}/100) corroborated by both active feed match and cross-case campaign correlation."
                )
                return "TIER_3_CSIRT", "ESCALATED", "HIGH", reasons

            reasons.append(
                f"Risk score {risk_score}/100 ({risk_band}) with class '{threat_class}' ({confidence_level} confidence) requires Tier 2 Incident Response."
            )
            if active_feed_count > 0:
                reasons.append(f"{active_feed_count} indicator(s) matched active threat feeds.")
            priority = "HIGH" if (risk_score >= 55.0 or active_feed_count > 0) else "MEDIUM"
            return "TIER_2_IR", "IN_PROGRESS", priority, reasons

        if risk_band == "Low" or risk_score >= 20.0:
            if active_feed_count > 0:
                reasons.append(
                    f"Low score ({risk_score}/100) elevated to Tier 2 IR due to {active_feed_count} active threat feed match(es)."
                )
                return "TIER_2_IR", "IN_PROGRESS", "MEDIUM", reasons
            reasons.append(
                f"Risk score {risk_score}/100 ({risk_band}) reflects localized signal(s) across {corroboration_count} domain(s); assign Tier 1 monitoring."
            )
            return "TIER_1_MONITOR", "UNDER_REVIEW", "LOW", reasons

        reasons.append(
            f"Risk score {risk_score}/100 ({risk_band}) is below 20 with no active threat classification; eligible for Tier 1 closure."
        )
        return "TIER_1_CLOSE", "CLOSED", "LOW", reasons

    @staticmethod
    def _build_ioc_targets(
        *,
        iocs: list[dict[str, Any]],
        risk_band: str,
        threat_class: str,
    ) -> tuple[list[IOCContainmentTarget], list[ExcludedIndicatorNote]]:
        targets: list[IOCContainmentTarget] = []
        excluded: list[ExcludedIndicatorNote] = []

        for item in iocs:
            iid = str(item.get("ioc_id") or "")
            itype = str(item.get("indicator_type") or "").lower()
            raw_disp = str(item.get("display_value") or item.get("canonical_value") or "")
            defanged = _defang_value(raw_disp, itype)
            if not defanged:
                continue

            if item.get("is_internal_or_special"):
                excluded.append(
                    ExcludedIndicatorNote(
                        ioc_id=iid,
                        indicator_type=itype,
                        defanged_value=defanged,
                        reason="Internal, private, loopback, or documentation IP address; never block on perimeter.",
                    )
                )
                continue

            if item.get("is_common_infrastructure"):
                excluded.append(
                    ExcludedIndicatorNote(
                        ioc_id=iid,
                        indicator_type=itype,
                        defanged_value=defanged,
                        reason="Common public email/cloud provider; blocking bare domain would disrupt legitimate mail.",
                    )
                )
                continue

            fm_status = str(item.get("feed_match_status") or "no_match")
            distinct_cases = int(item.get("distinct_case_count") or 1)
            significance = str(item.get("significance") or "informational")
            classification = str(item.get("classification") or "observed")

            # In Benign emails without active feed matches, skip speculative containment targets
            if risk_band == "Benign" and fm_status != "matched":
                continue

            # Only create active containment targets for suspicious/feed-listed/correlated indicators or High/Suspicious emails
            is_actionable = (
                fm_status in {"matched", "conflicting_match"}
                or classification != "observed"
                or distinct_cases >= 2
                or risk_band in {"Suspicious", "High"}
            )
            if not is_actionable:
                continue

            priority = "P1" if (risk_band == "High" or fm_status == "matched") else "P2"

            if itype == "url":
                cp = "proxy"
                action = f"Block defanged URL {defanged} in Secure Web Proxy and inspect click logs."
            elif itype == "domain":
                cp = "proxy" if risk_band == "High" or threat_class == "credential_phish" else "gateway"
                action = f"Sinkhole/block domain {defanged} at Web Proxy/DNS and inbound Email Gateway."
            elif itype in {"ipv4", "ipv6"}:
                cp = "gateway"
                action = f"Restrict or rate-limit external sender/host IP {defanged} at Email Gateway & perimeter."
            elif itype == "email":
                cp = "gateway"
                action = f"Quarantine messages from/replying to {defanged} at Email Gateway."
            elif itype in {"sha256", "sha1", "md5"}:
                cp = "edr"
                action = f"Block {itype.upper()} file hash {defanged} in EDR and sweep endpoints for presence."
            else:
                continue

            reason_parts = []
            if fm_status == "matched":
                reason_parts.append("active threat feed match")
            elif fm_status == "conflicting_match":
                reason_parts.append("conflicting threat feed classification")
            if distinct_cases >= 2:
                reason_parts.append(f"seen in {distinct_cases} cases ({significance})")
            if classification != "observed":
                reason_parts.append(f"classified '{classification}'")
            if not reason_parts:
                reason_parts.append(f"observed in {risk_band} ({threat_class}) assessment")

            targets.append(
                IOCContainmentTarget(
                    ioc_id=iid,
                    indicator_type=itype,
                    defanged_value=defanged,
                    control_plane=cp,
                    control_plane_label=CONTROL_PLANE_LABELS[cp],
                    priority=priority,
                    recommended_action=action,
                    feed_match_status=fm_status,
                    distinct_case_count=distinct_cases,
                    significance=significance,
                    reason=", ".join(reason_parts).capitalize() + ".",
                )
            )

        return targets, excluded

    @staticmethod
    def _build_action_items(
        *,
        soc_tier: str,
        risk_score: float,
        risk_band: str,
        threat_class: str,
        contributions: list[dict[str, Any]],
        containment_targets: list[IOCContainmentTarget],
        related_case_count: int,
        shared_ioc_count: int,
    ) -> list[ContainmentAction]:
        items: list[ContainmentAction] = []
        rule_ids = {
            str(c.get("signal_id") or "")
            for c in contributions
            if not c.get("deduplicated")
        }

        if soc_tier == "TIER_1_CLOSE":
            items.append(
                ContainmentAction(
                    action_id="SOC_CLOSE_BENIGN",
                    priority="P3",
                    control_plane="soc",
                    control_plane_label=CONTROL_PLANE_LABELS["soc"],
                    title="Close investigation as Benign",
                    instruction="Document assessment outcome (score < 20) and close case without containment blocks.",
                    rationale="No corroborated phishing, BEC, or malware evidence detected.",
                )
            )
            return items

        def _iocs_for(cp: str) -> list[str]:
            return [t.defanged_value for t in containment_targets if t.control_plane == cp][:8]

        # 1. Email Gateway containment
        gw_iocs = _iocs_for("gateway")
        if risk_band == "High" or soc_tier in {"TIER_2_IR", "TIER_3_CSIRT"}:
            items.append(
                ContainmentAction(
                    action_id="GW_QUARANTINE_PURGE",
                    priority="P1" if risk_band == "High" else "P2",
                    control_plane="gateway",
                    control_plane_label=CONTROL_PLANE_LABELS["gateway"],
                    title="Quarantine and purge message across mailboxes",
                    instruction=(
                        "Search Email Security Gateway and mail server logs by Message-ID/Subject, "
                        "quarantine delivered copies, and block malicious sender/Reply-To addresses."
                    ),
                    target_iocs=gw_iocs,
                    rationale=f"Email scored {risk_score}/100 ({risk_band}) under threat class '{threat_class}'.",
                )
            )
        else:
            items.append(
                ContainmentAction(
                    action_id="GW_REVIEW_HEADERS",
                    priority="P2",
                    control_plane="gateway",
                    control_plane_label=CONTROL_PLANE_LABELS["gateway"],
                    title="Verify gateway authentication & sender policy",
                    instruction="Review SPF/DKIM/DMARC disposition and Reply-To mismatch at the Email Gateway.",
                    target_iocs=gw_iocs,
                    rationale="Low-risk header/authentication anomaly observed.",
                )
            )

        # 2. Proxy / Web & DNS containment
        proxy_iocs = _iocs_for("proxy")
        if proxy_iocs or threat_class == "credential_phish" or any(r.startswith("URL_") or r == "COMP_002" for r in rule_ids):
            items.append(
                ContainmentAction(
                    action_id="PROXY_BLOCK_URLS_DOMAINS",
                    priority="P1" if (risk_band == "High" or threat_class == "credential_phish") else "P2",
                    control_plane="proxy",
                    control_plane_label=CONTROL_PLANE_LABELS["proxy"],
                    title="Block defanged URLs/domains & audit click telemetry",
                    instruction=(
                        "Add defanged lure URLs and domains to Secure Web Gateway / DNS sinkhole "
                        "and query proxy logs for any user HTTP GET/POST hits."
                    ),
                    target_iocs=proxy_iocs,
                    rationale="Deceptive URL, redirect wrapper, or credential-lure indicator detected.",
                )
            )

        # 3. EDR / Endpoint containment
        edr_iocs = _iocs_for("edr")
        if edr_iocs or threat_class == "malware" or any(r.startswith("ATT_") or r in {"YARA_002", "COMP_003"} for r in rule_ids):
            items.append(
                ContainmentAction(
                    action_id="EDR_HASH_BLOCK_HUNT",
                    priority="P1" if (risk_band == "High" or threat_class == "malware") else "P2",
                    control_plane="edr",
                    control_plane_label=CONTROL_PLANE_LABELS["edr"],
                    title="Block attachment hashes & hunt endpoint execution",
                    instruction=(
                        "Add attachment SHA-256/MD5 hashes to EDR blocklist, check for Office macro/script/PDF execution "
                        "or child processes on recipient hosts, and isolate any affected endpoint."
                    ),
                    target_iocs=edr_iocs,
                    rationale="Malicious or suspicious attachment/macro/YARA signature identified.",
                )
            )

        # 4. IAM / Identity actions
        if threat_class in {"credential_phish", "bec"} or (risk_band == "High"):
            items.append(
                ContainmentAction(
                    action_id="IAM_SESSION_AUDIT",
                    priority="P1" if risk_band == "High" else "P2",
                    control_plane="iam",
                    control_plane_label=CONTROL_PLANE_LABELS["iam"],
                    title="Audit recipient sessions, MFA & mailbox forwarding rules",
                    instruction=(
                        "If any recipient interacted with the lure or proxy logs show clicks, immediately revoke active "
                        "SSO/OAuth tokens, force password + MFA reset, and inspect mailbox inbox/forwarding rules."
                    ),
                    rationale=f"Threat class '{threat_class}' targets account credentials or financial authorization.",
                )
            )

        # 5. Cross-case SOC hunt & user advisory (P2 / P3)
        if related_case_count > 0 or shared_ioc_count > 0:
            items.append(
                ContainmentAction(
                    action_id="SOC_CAMPAIGN_SWEEP",
                    priority="P2",
                    control_plane="soc",
                    control_plane_label=CONTROL_PLANE_LABELS["soc"],
                    title="Sweep related cases & correlate campaign scope",
                    instruction=(
                        f"Pivot across {related_case_count} correlated case(s) sharing {shared_ioc_count} indicator(s) "
                        "to identify additional targeted recipients and consolidate CSIRT tracking."
                    ),
                    rationale="Cross-case IOC correlation indicates potential multi-message campaign.",
                )
            )

        items.append(
            ContainmentAction(
                action_id="SOC_SEND_USER_ADVISORY",
                priority="P3",
                control_plane="soc",
                control_plane_label=CONTROL_PLANE_LABELS["soc"],
                title="Notify targeted recipient(s) with safe advisory",
                instruction="Send the defanged user advisory draft instructing recipients not to click links, reply, or open attachments.",
                rationale="Prevent delayed user interaction and gather confirmation of any prior clicks.",
            )
        )

        # Acceptance guarantee: every High risk MUST have at least one P1 containment step
        if risk_band == "High" and not any(a.priority == "P1" for a in items):
            items.insert(
                0,
                ContainmentAction(
                    action_id="SOC_HIGH_RISK_CONTAIN",
                    priority="P1",
                    control_plane="gateway",
                    control_plane_label=CONTROL_PLANE_LABELS["gateway"],
                    title="Immediate High-Risk Quarantine & Containment",
                    instruction="Quarantine the message across all mailboxes and restrict sender delivery pending Tier 3 CSIRT review.",
                    rationale="Mandatory P1 containment step for High-risk assessment.",
                ),
            )

        return items

    @staticmethod
    def _build_user_advisory(
        *,
        soc_tier: str,
        risk_band: str,
        threat_class: str,
        threat_class_label: str,
        subject: str | None,
        sender: str | None,
        recipient: str | None,
        containment_targets: list[IOCContainmentTarget],
    ) -> UserAdvisoryDraft:
        safe_subject = _safe_defang_prose(subject or "Suspicious Message")
        safe_sender = _safe_defang_prose(sender or "External Sender")
        defanged_list = [t.defanged_value for t in containment_targets[:6]]

        if soc_tier == "TIER_1_CLOSE":
            return UserAdvisoryDraft(
                audience=_safe_defang_prose(recipient) or "Targeted Recipient",
                send_recommended=False,
                subject=f"[SOC Info] Review Completed: {safe_subject}",
                body=(
                    "Security Operations completed automated triage of the reported message "
                    f"(Subject: '{safe_subject}', From: {safe_sender}) and classified it as Benign. "
                    "No further action is required."
                ),
                safety_reminders=["Continue reporting unexpected emails to Security Operations."],
                defanged_indicators=[],
            )

        reminders = [
            "Do NOT click any links or visit domains referenced in the message.",
            "Do NOT reply to the sender or Reply-To address, and do NOT initiate wire transfers or bank changes.",
            "Do NOT open or enable macros in any attached files.",
            "If you already clicked a link, entered credentials, or opened an attachment, contact SOC / IT Helpdesk immediately.",
        ]
        ioc_summary = (
            "Defanged Indicators (DO NOT VISIT):\n- " + "\n- ".join(defanged_list)
            if defanged_list
            else "No external actionable URLs/hashes listed."
        )
        body = (
            f"Security Operations flagged a {risk_band}-risk {threat_class_label} email.\n"
            f"Subject: {safe_subject}\n"
            f"Reported Sender: {safe_sender}\n\n"
            "Please delete/leave the email quarantined and follow these safety precautions:\n"
            + "\n".join(f"- {r}" for r in reminders)
            + f"\n\n{ioc_summary}"
        )
        return UserAdvisoryDraft(
            audience=_safe_defang_prose(recipient) or "Targeted Recipient(s)",
            send_recommended=soc_tier in {"TIER_2_IR", "TIER_3_CSIRT"},
            subject=f"[Security Advisory - {risk_band} Risk] Do Not Interact: {safe_subject}",
            body=body,
            safety_reminders=reminders,
            defanged_indicators=defanged_list,
        )

    @staticmethod
    def _verify_all_defanged(
        targets: list[IOCContainmentTarget],
        actions: list[ContainmentAction],
        advisory: UserAdvisoryDraft,
    ) -> bool:
        for t in targets:
            if _RAW_URL_RE.search(t.defanged_value):
                return False
            if t.indicator_type == "email" and "@" in t.defanged_value and "[@]" not in t.defanged_value:
                return False
        for a in actions:
            if _RAW_URL_RE.search(a.instruction) or any(_RAW_URL_RE.search(x) for x in a.target_iocs):
                return False
        if _RAW_URL_RE.search(advisory.body) or _RAW_URL_RE.search(advisory.subject):
            return False
        return True


def advise_escalation(
    raw_email: bytes | str | None = None,
    *,
    assessment: Any | None = None,
    ioc_records: list[Any] | None = None,
    ioc_report: Any | None = None,
    correlations: dict[str, Any] | None = None,
) -> EscalationPlan:
    """Convenience helper running Module 11 scoring (if needed) + Module 12 EscalationAdvisor."""
    subject: str | None = None
    sender: str | None = None
    recipient: str | None = None
    if assessment is None:
        if raw_email is None:
            raise EscalationValidationError("Provide assessment or raw_email to generate escalation plan.")
        from app.parser import parse_email
        from app.ioc import IOCExtractor

        parsed = parse_email(raw_email)
        subject = parsed.headers.subject
        sender = parsed.headers.sender.address if parsed.headers.sender else None
        recipient = parsed.headers.to[0].address if parsed.headers.to else None
        assessment = RiskScoringEngine().score_email(raw_email, parsed_email=parsed)
        if ioc_records is None and ioc_report is None:
            ioc_report = IOCExtractor().extract_from_email(parsed_email=parsed)

    return EscalationAdvisor().advise(
        assessment=assessment,
        ioc_records=ioc_records,
        ioc_report=ioc_report,
        correlations=correlations,
        subject=subject,
        sender=sender,
        recipient=recipient,
    )
