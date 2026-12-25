"""Deterministic, explainable YAML Detection Rule Engine (Module 09).

Security guarantees:
- Strictly offline; never fetches URLs, performs DNS lookups, or executes attachments.
- Declarative YAML only; zero eval(), exec(), or unrestricted regular expressions.
- Explicit operator dispatch table and bounded 3-valued logic (TRUE / FALSE / UNKNOWN).
- Preserves risk_score and threat_class for Module 11 (does not compute final risk score).
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable

from app.attachments import AttachmentInspector
from app.auth import analyze_email_auth
from app.detection.evidence_adapter import (
    AttachmentEvidenceContext,
    NormalizedEvidence,
    normalize_evidence,
)
from app.detection.exceptions import RuleEvaluationError, RuleLoadError
from app.detection.rule_loader import load_detection_rules, load_rules_from_sources
from app.detection.rule_models import (
    DetectionRule,
    RULE_SEVERITIES,
    RuleConditionGroup,
    RuleConditionLeaf,
    RuleConfig,
    RuleEvaluationEntry,
    RuleEvaluationReport,
    RuleEvidenceItem,
    RuleFinding,
    RuleInventory,
    SEVERITY_RANK,
    default_detection_rules_dir,
    stable_finding_id,
)
from app.detection.yara_engine import YaraEngine
from app.logger import logger
from app.parser import parse_email
from app.parser.models import ParsedEmail
from app.urls import analyze_email_urls
from app.urls.defanger import defang_text

# Internal 3-valued logic states
_TRUE = "TRUE"
_FALSE = "FALSE"
_UNKNOWN = "UNKNOWN"

_MODULE_AVAILABILITY_KEY: dict[int, str] = {
    2: "email_parser",
    5: "email_auth",
    6: "url_analyzer",
    7: "attachment_inspector",
    8: "yara_engine",
}


def _is_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float))


def _op_eq(actual: Any, expected: Any) -> str:
    if isinstance(actual, bool) != isinstance(expected, bool):
        return _UNKNOWN
    if isinstance(actual, str) and isinstance(expected, str):
        return _TRUE if actual.lower() == expected.lower() else _FALSE
    if _is_number(actual) and _is_number(expected):
        return _TRUE if actual == expected else _FALSE
    if type(actual) is not type(expected):
        return _UNKNOWN
    return _TRUE if actual == expected else _FALSE


def _op_ne(actual: Any, expected: Any) -> str:
    res = _op_eq(actual, expected)
    if res == _UNKNOWN:
        return _UNKNOWN
    return _FALSE if res == _TRUE else _TRUE


def _op_gt(actual: Any, expected: Any) -> str:
    if not (_is_number(actual) and _is_number(expected)):
        return _UNKNOWN
    return _TRUE if actual > expected else _FALSE


def _op_gte(actual: Any, expected: Any) -> str:
    if not (_is_number(actual) and _is_number(expected)):
        return _UNKNOWN
    return _TRUE if actual >= expected else _FALSE


def _op_lt(actual: Any, expected: Any) -> str:
    if not (_is_number(actual) and _is_number(expected)):
        return _UNKNOWN
    return _TRUE if actual < expected else _FALSE


def _op_lte(actual: Any, expected: Any) -> str:
    if not (_is_number(actual) and _is_number(expected)):
        return _UNKNOWN
    return _TRUE if actual <= expected else _FALSE


def _op_in(actual: Any, expected: Any) -> str:
    if not isinstance(expected, list):
        return _UNKNOWN
    if isinstance(actual, str):
        lowered = actual.lower()
        return _TRUE if any(isinstance(e, str) and e.lower() == lowered for e in expected) else _FALSE
    if _is_number(actual):
        return _TRUE if any(_is_number(e) and e == actual for e in expected) else _FALSE
    if isinstance(actual, bool):
        return _TRUE if any(isinstance(e, bool) and e is actual for e in expected) else _FALSE
    return _UNKNOWN


def _op_not_in(actual: Any, expected: Any) -> str:
    res = _op_in(actual, expected)
    if res == _UNKNOWN:
        return _UNKNOWN
    return _FALSE if res == _TRUE else _TRUE


def _op_contains(actual: Any, expected: Any) -> str:
    if isinstance(actual, str):
        if not isinstance(expected, str):
            return _UNKNOWN
        return _TRUE if expected.lower() in actual.lower() else _FALSE
    if isinstance(actual, list):
        for item in actual:
            if isinstance(item, str) and isinstance(expected, str):
                if expected.lower() == item.lower() or expected.lower() in item.lower():
                    return _TRUE
            elif _op_eq(item, expected) == _TRUE:
                return _TRUE
        return _FALSE
    return _UNKNOWN


_OPERATOR_DISPATCH: dict[str, Callable[[Any, Any], str]] = {
    "eq": _op_eq,
    "ne": _op_ne,
    "gt": _op_gt,
    "gte": _op_gte,
    "lt": _op_lt,
    "lte": _op_lte,
    "in": _op_in,
    "not_in": _op_not_in,
    "contains": _op_contains,
}


def _bound_evidence_value(value: Any, max_len: int) -> tuple[Any, bool]:
    """Defang string values and bound length so findings stay compact and safe."""
    if isinstance(value, str):
        defanged = defang_text(value)
        if len(defanged) > max_len:
            return defanged[:max_len] + "...", True
        return defanged, False
    if isinstance(value, list):
        bounded_items: list[Any] = []
        truncated = len(value) > 20
        for item in value[:20]:
            b_val, b_trunc = _bound_evidence_value(item, max_len)
            bounded_items.append(b_val)
            truncated = truncated or b_trunc
        return bounded_items, truncated
    if isinstance(value, (int, float, bool)) or value is None:
        return value, False
    text = defang_text(str(value))
    if len(text) > max_len:
        return text[:max_len] + "...", True
    return text, False


def _determine_trust_and_verification(
    evidence_items: list[RuleEvidenceItem],
) -> tuple[str, str]:
    """Aggregate conservative trust level and verification status across supporting evidence."""
    trust_priority = {
        "unavailable": 0,
        "incomplete": 1,
        "reported": 2,
        "derived": 3,
        "structural": 4,
        "verified": 5,
    }
    ver_priority = {
        "unavailable": 0,
        "incomplete": 1,
        "not_verified": 2,
        "reported": 3,
        "verified": 4,
    }
    if not evidence_items:
        return "incomplete", "incomplete"
    min_trust = min(
        (item.trust_level for item in evidence_items),
        key=lambda t: trust_priority.get(t, 0),
    )
    min_ver = min(
        (item.verification_status for item in evidence_items),
        key=lambda v: ver_priority.get(v, 0),
    )
    return min_trust, min_ver


def _infer_affected_target(rule: DetectionRule, att_ctx: AttachmentEvidenceContext | None) -> str:
    if att_ctx is not None:
        return f"attachment:{att_ctx.filename or att_ctx.target_id}"
    if rule.category == "headers":
        return "email.headers"
    if rule.category == "authentication":
        return "email.authentication"
    if rule.category == "urls":
        return "email.urls"
    if rule.category == "attachments":
        return "email.attachments"
    if rule.category == "yara":
        return "email.yara"
    return "email.composite"


class RuleEngine:
    """Reusable, deterministic, explainable YAML detection rule engine."""

    def __init__(
        self,
        *,
        config: RuleConfig | None = None,
        inventory: RuleInventory | None = None,
        approved_base: Path | None = None,
        auto_load: bool = True,
    ) -> None:
        self._config = config or RuleConfig()
        self._approved_base = (
            Path(approved_base) if approved_base is not None else default_detection_rules_dir()
        )
        if inventory is not None:
            self._inventory = inventory
        elif auto_load:
            self._inventory = self.load_rules()
        else:
            self._inventory = RuleInventory(
                catalog_version="empty",
                rules_dir=str(self._config.rules_dir or self._approved_base),
                total_rules=0,
                enabled_rules=0,
                disabled_rules=0,
            )

    @property
    def config(self) -> RuleConfig:
        return self._config

    def load_rules(self, rules_dir: Path | str | None = None) -> RuleInventory:
        """Load and validate bundled YAML rules from the approved directory."""
        target = rules_dir or self._config.rules_dir or self._approved_base
        inventory = load_detection_rules(
            target,
            approved_base=self._approved_base,
            config=self._config,
        )
        logger.info(
            "Rule engine initialized: catalog=%s total=%d enabled=%d disabled=%d categories=%s",
            inventory.catalog_version,
            inventory.total_rules,
            inventory.enabled_rules,
            inventory.disabled_rules,
            inventory.categories,
        )
        return inventory

    def validate_rules(
        self,
        *,
        rules_dir: Path | str | None = None,
        sources: dict[str, str] | None = None,
    ) -> RuleInventory:
        """Validate rules without replacing the active engine catalog."""
        if sources is not None:
            return load_rules_from_sources(
                sources,
                config=self._config,
                rules_dir_label="<validation>",
            )
        return load_detection_rules(
            rules_dir or self._config.rules_dir or self._approved_base,
            approved_base=self._approved_base,
            config=self._config,
        )

    def get_rule_inventory(self) -> RuleInventory:
        """Return the validated rule inventory loaded at startup."""
        return self._inventory

    def normalize_evidence(
        self,
        *,
        parsed_email: ParsedEmail | dict[str, Any] | None = None,
        auth_result: Any | None = None,
        url_result: Any | None = None,
        attachment_result: Any | None = None,
        yara_report: Any | None = None,
        persisted_yara_findings: list[dict[str, Any]] | None = None,
    ) -> NormalizedEvidence:
        """Normalize real upstream analyzer outputs into a unified evidence bundle."""
        return normalize_evidence(
            parsed_email=parsed_email,
            auth_result=auth_result,
            url_result=url_result,
            attachment_result=attachment_result,
            yara_report=yara_report,
            persisted_yara_findings=persisted_yara_findings,
        )

    # ------------------------------------------------------------------
    # Condition evaluation (explicit Kleene 3-valued logic)
    # ------------------------------------------------------------------

    def _eval_leaf(
        self,
        leaf: RuleConditionLeaf,
        fields: dict[str, Any],
        missing_fields: list[str],
    ) -> str:
        present = leaf.field in fields
        actual = fields.get(leaf.field)

        if leaf.operator == "exists":
            want = bool(leaf.value) if leaf.has_value else True
            exists = present and actual is not None
            return _TRUE if (exists == want) else _FALSE

        if not present or actual is None:
            if leaf.field not in missing_fields:
                missing_fields.append(leaf.field)
            return _UNKNOWN

        handler = _OPERATOR_DISPATCH.get(leaf.operator)
        if handler is None:
            raise RuleEvaluationError(f"Unsupported operator '{leaf.operator}'.")
        result = handler(actual, leaf.value)
        if result == _UNKNOWN and leaf.field not in missing_fields:
            missing_fields.append(leaf.field)
        return result

    def _eval_group(
        self,
        group: RuleConditionGroup,
        fields: dict[str, Any],
        missing_fields: list[str],
    ) -> str:
        outcomes: list[str] = []
        for item in group.items:
            if isinstance(item, RuleConditionGroup):
                outcomes.append(self._eval_group(item, fields, missing_fields))
            else:
                outcomes.append(self._eval_leaf(item, fields, missing_fields))

        if group.combinator == "all":
            if _FALSE in outcomes:
                return _FALSE
            if _UNKNOWN in outcomes:
                return _UNKNOWN
            return _TRUE

        # combinator == "any"
        if _TRUE in outcomes:
            return _TRUE
        if _UNKNOWN in outcomes:
            return _UNKNOWN
        return _FALSE

    def _build_finding(
        self,
        rule: DetectionRule,
        evidence: NormalizedEvidence,
        att_ctx: AttachmentEvidenceContext | None = None,
    ) -> RuleFinding:
        evidence_items: list[RuleEvidenceItem] = []
        fingerprint: dict[str, Any] = {}
        combined_fields = dict(evidence.fields)
        combined_prov = dict(evidence.provenance)
        if att_ctx is not None:
            combined_fields.update(att_ctx.fields)
            combined_prov.update(att_ctx.provenance)

        for path in rule.evidence:
            raw_val = combined_fields.get(path)
            bounded_val, truncated = _bound_evidence_value(raw_val, self._config.max_evidence_length)
            prov = combined_prov.get(path) or {}
            source_mod = int(prov.get("source_module") or rule.source_modules[0])
            evidence_items.append(
                RuleEvidenceItem(
                    field=path,
                    value=bounded_val,
                    source_module=source_mod,
                    location=str(prov.get("location") or path),
                    trust_level=str(prov.get("trust_level") or "incomplete"),
                    verification_status=str(prov.get("verification_status") or "incomplete"),
                    target=str(prov.get("target") or _infer_affected_target(rule, att_ctx)),
                    attachment_sha256=prov.get("attachment_sha256"),
                    backend=prov.get("backend"),
                    rule_version=prov.get("rule_version"),
                    truncated=truncated,
                )
            )
            fingerprint[path] = bounded_val

        affected_target = _infer_affected_target(rule, att_ctx)
        if att_ctx is not None and att_ctx.sha256:
            fingerprint["_attachment_sha256"] = att_ctx.sha256

        trust_level, ver_status = _determine_trust_and_verification(evidence_items)
        finding_id = stable_finding_id(
            rule_id=rule.id,
            rule_version=rule.version,
            affected_target=affected_target,
            evidence_fingerprint=fingerprint,
        )
        return RuleFinding(
            finding_id=finding_id,
            rule_id=rule.id,
            rule_name=rule.name,
            description=rule.description,
            category=rule.category,
            source_modules=list(rule.source_modules),
            severity=rule.severity,
            weight=rule.weight,
            supporting_evidence=evidence_items,
            analyst_explanation=rule.explanation,
            affected_target=affected_target,
            evidence_trust_level=trust_level,
            verification_status=ver_status,
            rule_version=rule.version,
            mitre_attack=list(rule.mitre_attack),
            provenance=evidence.provenance_mode,
        )

    def evaluate_rule(
        self,
        rule: DetectionRule,
        evidence: NormalizedEvidence,
    ) -> tuple[RuleEvaluationEntry, list[RuleFinding]]:
        """Evaluate a single validated rule against normalized evidence."""
        if not rule.enabled:
            return (
                RuleEvaluationEntry(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    weight=rule.weight,
                    enabled=False,
                    state="SKIPPED",
                    reason="Rule is disabled in catalog configuration.",
                    source_modules=list(rule.source_modules),
                ),
                [],
            )

        # Check required upstream analyzer availability
        unavailable_mods = []
        for mod in rule.source_modules:
            key = _MODULE_AVAILABILITY_KEY.get(mod)
            info = evidence.analyzer_availability.get(key) if key else None
            if not info or not info.get("available"):
                # Allow persisted YARA findings to supply Module 08 evidence explicitly
                if mod == 8 and evidence.fields.get("yara.yara_available"):
                    continue
                unavailable_mods.append(mod)

        if unavailable_mods:
            mod_list = ", ".join(f"Module {m:02d}" for m in unavailable_mods)
            return (
                RuleEvaluationEntry(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    weight=rule.weight,
                    enabled=True,
                    state="SKIPPED",
                    reason=f"Required upstream analyzer unavailable: {mod_list}.",
                    source_modules=list(rule.source_modules),
                ),
                [],
            )

        try:
            if rule.correlate_on == "attachment":
                return self._evaluate_per_attachment(rule, evidence)

            missing_fields: list[str] = []
            outcome = self._eval_group(rule.conditions, evidence.fields, missing_fields)
            if outcome == _TRUE:
                finding = self._build_finding(rule, evidence)
                return (
                    RuleEvaluationEntry(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        category=rule.category,
                        severity=rule.severity,
                        weight=rule.weight,
                        enabled=True,
                        state="MATCHED",
                        reason="All required rule conditions matched supporting evidence.",
                        source_modules=list(rule.source_modules),
                        matched_targets=[finding.affected_target],
                        finding_ids=[finding.finding_id],
                    ),
                    [finding],
                )
            if outcome == _UNKNOWN:
                return (
                    RuleEvaluationEntry(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        category=rule.category,
                        severity=rule.severity,
                        weight=rule.weight,
                        enabled=True,
                        state="INDETERMINATE",
                        reason="Insufficient or incomplete evidence to determine rule outcome.",
                        source_modules=list(rule.source_modules),
                        missing_fields=missing_fields,
                    ),
                    [],
                )
            return (
                RuleEvaluationEntry(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    weight=rule.weight,
                    enabled=True,
                    state="NOT_MATCHED",
                    reason="Conditions evaluated to false against available evidence.",
                    source_modules=list(rule.source_modules),
                ),
                [],
            )
        except Exception as exc:
            logger.error("Rule evaluation error for %s: %s", rule.id, type(exc).__name__)
            return (
                RuleEvaluationEntry(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    weight=rule.weight,
                    enabled=True,
                    state="ERROR",
                    reason=f"Rule evaluation failed safely: {type(exc).__name__}.",
                    source_modules=list(rule.source_modules),
                ),
                [],
            )

    def _evaluate_per_attachment(
        self,
        rule: DetectionRule,
        evidence: NormalizedEvidence,
    ) -> tuple[RuleEvaluationEntry, list[RuleFinding]]:
        """Evaluate rule strictly per attachment so unrelated attachments cannot combine."""
        if not evidence.attachments:
            return (
                RuleEvaluationEntry(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    weight=rule.weight,
                    enabled=True,
                    state="NOT_MATCHED",
                    reason="No attachments present for per-attachment correlation.",
                    source_modules=list(rule.source_modules),
                ),
                [],
            )

        findings: list[RuleFinding] = []
        matched_targets: list[str] = []
        missing_all: list[str] = []
        any_unknown = False

        for att_ctx in evidence.attachments:
            combined = dict(evidence.fields)
            combined.update(att_ctx.fields)
            missing_local: list[str] = []
            outcome = self._eval_group(rule.conditions, combined, missing_local)
            if outcome == _TRUE:
                finding = self._build_finding(rule, evidence, att_ctx=att_ctx)
                findings.append(finding)
                matched_targets.append(finding.affected_target)
            elif outcome == _UNKNOWN:
                any_unknown = True
                for mf in missing_local:
                    if mf not in missing_all:
                        missing_all.append(mf)

        if findings:
            return (
                RuleEvaluationEntry(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    weight=rule.weight,
                    enabled=True,
                    state="MATCHED",
                    reason=f"Correlated conditions matched on {len(findings)} attachment(s).",
                    source_modules=list(rule.source_modules),
                    matched_targets=matched_targets,
                    finding_ids=[f.finding_id for f in findings],
                ),
                findings,
            )
        if any_unknown:
            return (
                RuleEvaluationEntry(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    weight=rule.weight,
                    enabled=True,
                    state="INDETERMINATE",
                    reason="Per-attachment correlation incomplete due to missing or skipped evidence.",
                    source_modules=list(rule.source_modules),
                    missing_fields=missing_all,
                ),
                [],
            )
        return (
            RuleEvaluationEntry(
                rule_id=rule.id,
                rule_name=rule.name,
                category=rule.category,
                severity=rule.severity,
                weight=rule.weight,
                enabled=True,
                state="NOT_MATCHED",
                reason="No single attachment satisfied all correlated rule conditions.",
                source_modules=list(rule.source_modules),
            ),
            [],
        )

    def generate_findings(
        self,
        evidence: NormalizedEvidence,
        *,
        rules: list[DetectionRule] | None = None,
    ) -> RuleEvaluationReport:
        """Evaluate all rules deterministically against normalized evidence."""
        t_start = time.perf_counter()
        deadline = time.monotonic() + self._config.max_evaluation_seconds
        active_rules = list(rules) if rules is not None else list(self._inventory.rules)

        evaluations: list[RuleEvaluationEntry] = []
        raw_findings: list[RuleFinding] = []
        seen_finding_ids: set[str] = set()
        warnings = list(evidence.warnings)

        for rule in active_rules:
            if time.monotonic() > deadline:
                evaluations.append(
                    RuleEvaluationEntry(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        category=rule.category,
                        severity=rule.severity,
                        weight=rule.weight,
                        enabled=rule.enabled,
                        state="SKIPPED",
                        reason=f"Rule evaluation time budget ({self._config.max_evaluation_seconds}s) exceeded.",
                        source_modules=list(rule.source_modules),
                    )
                )
                if "Evaluation time budget exceeded; remaining rules skipped." not in warnings:
                    warnings.append("Evaluation time budget exceeded; remaining rules skipped.")
                continue

            entry, matched = self.evaluate_rule(rule, evidence)
            evaluations.append(entry)
            for finding in matched:
                if finding.finding_id not in seen_finding_ids:
                    seen_finding_ids.add(finding.finding_id)
                    raw_findings.append(finding)

        # Deterministic ordering: severity desc, weight desc, rule_id asc, finding_id asc
        raw_findings.sort(
            key=lambda f: (
                -SEVERITY_RANK.get(f.severity, 0),
                -f.weight,
                f.rule_id,
                f.finding_id,
            )
        )

        # Flag overlapping evidence for future Module 11 risk scoring (do NOT score here)
        evidence_usage: dict[str, list[str]] = {}
        for f in raw_findings:
            for ev_item in f.supporting_evidence:
                evidence_usage.setdefault(ev_item.field, []).append(f.rule_id)
        overlapping_fields = sorted(
            field_path for field_path, r_ids in evidence_usage.items() if len(set(r_ids)) > 1
        )
        if overlapping_fields:
            for f in raw_findings:
                shared = sorted(
                    {
                        ev.field
                        for ev in f.supporting_evidence
                        if ev.field in overlapping_fields
                    }
                )
                if shared:
                    f.overlap_note = (
                        "Shares underlying evidence with other matched rule(s): "
                        + ", ".join(shared)
                        + " (Module 11 should apply de-duplication/capping)."
                    )
            warnings.append(
                f"Overlapping evidence detected across matched rules ({len(overlapping_fields)} field(s)); "
                "final risk scoring (Module 11) should account for potential double counting."
            )

        severity_breakdown = {sev: 0 for sev in RULE_SEVERITIES}
        for f in raw_findings:
            severity_breakdown[f.severity] = severity_breakdown.get(f.severity, 0) + 1

        total_rules = len(active_rules)
        enabled_rules = sum(1 for r in active_rules if r.enabled)
        disabled_rules = total_rules - enabled_rules
        rules_matched = sum(1 for e in evaluations if e.state == "MATCHED")
        rules_not_matched = sum(1 for e in evaluations if e.state == "NOT_MATCHED")
        rules_skipped = sum(1 for e in evaluations if e.state == "SKIPPED")
        rules_indeterminate = sum(1 for e in evaluations if e.state == "INDETERMINATE")
        rules_errored = sum(1 for e in evaluations if e.state == "ERROR")
        # Skipped rules are explicitly NOT counted as successfully evaluated
        rules_evaluated = rules_matched + rules_not_matched + rules_indeterminate + rules_errored

        duration_ms = (time.perf_counter() - t_start) * 1000.0
        return RuleEvaluationReport(
            catalog_version=self._inventory.catalog_version,
            total_rules=total_rules,
            enabled_rules=enabled_rules,
            disabled_rules=disabled_rules,
            rules_evaluated=rules_evaluated,
            rules_matched=rules_matched,
            rules_not_matched=rules_not_matched,
            rules_skipped=rules_skipped,
            rules_indeterminate=rules_indeterminate,
            rules_errored=rules_errored,
            severity_breakdown=severity_breakdown,
            findings=raw_findings,
            evaluations=evaluations,
            warnings=warnings,
            processing_duration_ms=duration_ms,
            analyzer_availability=evidence.analyzer_availability,
            evaluation_mode="offline",
            provenance=evidence.provenance_mode,
        )

    def evaluate_email(
        self,
        raw_email: bytes | str | None = None,
        *,
        parsed_email: ParsedEmail | dict[str, Any] | None = None,
        auth_result: Any | None = None,
        url_result: Any | None = None,
        attachment_result: Any | None = None,
        yara_report: Any | None = None,
        yara_engine: YaraEngine | None = None,
        persisted_yara_findings: list[dict[str, Any]] | None = None,
    ) -> RuleEvaluationReport:
        """Evaluate all bundled YAML detection rules against an email reusing upstream results."""
        if raw_email is None and parsed_email is None:
            raise RuleEvaluationError("Provide raw_email or parsed_email for rule evaluation.")

        parsed_obj: ParsedEmail | dict[str, Any] | None = parsed_email
        if parsed_obj is None and raw_email is not None:
            parsed_obj = parse_email(raw_email)

        if auth_result is None and parsed_obj is not None:
            auth_result = analyze_email_auth(parsed_obj, enable_dns=False)

        if url_result is None and parsed_obj is not None:
            url_result = analyze_email_urls(parsed_obj)

        if attachment_result is None:
            inspector = AttachmentInspector()
            if raw_email is not None:
                attachment_result = inspector.inspect_raw_email(raw_email)
            elif parsed_obj is not None:
                attachment_result = inspector.inspect_parsed_metadata(parsed_obj)

        if yara_report is None and yara_engine is not None:
            yara_report = yara_engine.scan_email(raw_email=raw_email, parsed_email=parsed_obj)
        elif yara_report is None and yara_engine is None:
            try:
                yara_report = YaraEngine().scan_email(raw_email=raw_email, parsed_email=parsed_obj)
            except Exception as exc:
                logger.warning("Default YARA scan unavailable during rule evaluation: %s", type(exc).__name__)
                yara_report = None

        evidence = self.normalize_evidence(
            parsed_email=parsed_obj,
            auth_result=auth_result,
            url_result=url_result,
            attachment_result=attachment_result,
            yara_report=yara_report,
            persisted_yara_findings=persisted_yara_findings,
        )
        return self.generate_findings(evidence)
