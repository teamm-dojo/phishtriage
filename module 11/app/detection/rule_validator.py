"""Strict schema, operator, field allowlist, and YAML safety validation (Module 09)."""

from __future__ import annotations

import re
from typing import Any

import yaml

from app.detection.exceptions import RuleLoadError, RuleSchemaError
from app.detection.rule_models import (
    DEFAULT_MAX_CONDITIONS_PER_RULE,
    DEFAULT_MAX_NESTING_DEPTH,
    DEFAULT_MAX_WEIGHT,
    DEFAULT_MAX_YAML_ALIASES,
    DEFAULT_MAX_YAML_EVENTS,
    DEFAULT_MIN_WEIGHT,
    DetectionRule,
    RULE_CATEGORIES,
    RULE_SEVERITIES,
    RuleConditionGroup,
    RuleConditionLeaf,
    SUPPORTED_OPERATORS,
    SUPPORTED_SOURCE_MODULES,
)

_RULE_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{2,63}$")
_VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
_MITRE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

REQUIRED_RULE_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "name",
        "description",
        "category",
        "source_modules",
        "severity",
        "weight",
        "enabled",
        "conditions",
        "evidence",
        "explanation",
        "version",
    }
)

ALLOWED_RULE_KEYS: frozenset[str] = REQUIRED_RULE_KEYS | frozenset(
    {"mitre_attack", "correlate_on"}
)

# Canonical allowlist of real evidence paths mapped from Modules 02, 05, 06, 07, 08.
# Scope: "global" (email-level) or "attachment" (per-attachment correlated context).
APPROVED_EVIDENCE_PATHS: dict[str, str] = {
    # Module 02 — Email Parser / Headers / Delivery path
    "headers.from_domain": "global",
    "headers.reply_to_domains": "global",
    "headers.return_path_domain": "global",
    "headers.sender_mismatch": "global",
    "headers.reply_to_domain_mismatch": "global",
    "headers.return_path_domain_mismatch": "global",
    "headers.multiple_from_addresses": "global",
    "headers.mismatch_reasons": "global",
    "headers.missing_from": "global",
    "headers.missing_subject": "global",
    "headers.missing_date": "global",
    "headers.missing_message_id": "global",
    "headers.no_received_headers": "global",
    "headers.hop_count": "global",
    "headers.has_negative_delay": "global",
    "headers.has_high_delay": "global",
    "headers.has_unparseable_timestamp": "global",
    "headers.has_missing_hop_timestamp": "global",
    "headers.delivery_anomalies": "global",
    "headers.x_mailer": "global",
    "headers.subject": "global",
    # Module 05 — Email Authentication (reported header evidence, never claimed verified)
    "authentication.analysis_mode": "global",
    "authentication.independent_verification": "global",
    "authentication.has_any_auth_headers": "global",
    "authentication.domain_alignment": "global",
    "authentication.spf.reported_result": "global",
    "authentication.spf.raw_status": "global",
    "authentication.spf.authenticated_domain": "global",
    "authentication.spf.source_header": "global",
    "authentication.dkim.reported_result": "global",
    "authentication.dkim.raw_status": "global",
    "authentication.dkim.signing_domains": "global",
    "authentication.dkim.signature_count": "global",
    "authentication.dkim.source_header": "global",
    "authentication.dkim.has_structural_issues": "global",
    "authentication.dmarc.reported_result": "global",
    "authentication.dmarc.raw_status": "global",
    "authentication.dmarc.policy": "global",
    "authentication.dmarc.spf_aligned": "global",
    "authentication.dmarc.dkim_aligned": "global",
    "authentication.dmarc.alignment_status": "global",
    "authentication.header_trust_warnings": "global",
    "authentication.has_header_trust_warnings": "global",
    "authentication.dmarc_pass_alignment_conflict": "global",
    # Module 06 — URL Analysis (offline, defanged)
    "urls.unique_url_count": "global",
    "urls.suspicious_url_count": "global",
    "urls.anchor_mismatch_count": "global",
    "urls.unwrapped_count": "global",
    "urls.ip_host_count": "global",
    "urls.punycode_count": "global",
    "urls.shortener_count": "global",
    "urls.has_lure_keywords": "global",
    "urls.has_insecure_http_lure": "global",
    "urls.has_suspicious_scheme": "global",
    "urls.has_userinfo_trap": "global",
    "urls.has_excessive_subdomains": "global",
    "urls.risk_flags": "global",
    "urls.defanged_samples": "global",
    # Module 07 — Attachment Inspection (global aggregates)
    "attachments.attachment_count": "global",
    "attachments.suspicious_count": "global",
    "attachments.mismatch_count": "global",
    "attachments.double_extension_count": "global",
    "attachments.macro_count": "global",
    "attachments.zip_bomb_count": "global",
    "attachments.has_rtl_override": "global",
    "attachments.has_executable_magic": "global",
    "attachments.has_executable_extension": "global",
    "attachments.has_dde": "global",
    "attachments.has_zip_risky_files": "global",
    "attachments.has_encrypted_zip": "global",
    "attachments.has_pdf_active_content": "global",
    "attachments.has_html_suspicious_content": "global",
    "attachments.has_metadata_only": "global",
    "attachments.risk_flags": "global",
    "attachments.filenames": "global",
    # Module 08 — Native YARA Detection (global aggregates)
    "yara.yara_available": "global",
    "yara.status": "global",
    "yara.backend": "global",
    "yara.matched_rule_count": "global",
    "yara.match_count": "global",
    "yara.targets_skipped": "global",
    "yara.targets_timed_out": "global",
    "yara.targets_errored": "global",
    "yara.has_email_content_match": "global",
    "yara.has_header_match": "global",
    "yara.has_body_text_match": "global",
    "yara.has_body_html_match": "global",
    "yara.has_attachment_match": "global",
    "yara.has_raw_match": "global",
    "yara.has_credential_lure_match": "global",
    "yara.matched_rule_ids": "global",
    "yara.matched_rule_tags": "global",
    "yara.matched_severities": "global",
    # Per-attachment correlated fields (for correlate_on: attachment)
    "attachment.filename": "attachment",
    "attachment.sha256": "attachment",
    "attachment.inspected_from_bytes": "attachment",
    "attachment.risk_level": "attachment",
    "attachment.is_suspicious": "attachment",
    "attachment.has_double_extension": "attachment",
    "attachment.has_rtl_override": "attachment",
    "attachment.magic_vs_extension_mismatch": "attachment",
    "attachment.declared_mime_mismatch": "attachment",
    "attachment.has_executable_indicator": "attachment",
    "attachment.has_macro_indicator": "attachment",
    "attachment.has_suspicious_archive_or_active": "attachment",
    "attachment.risk_flags": "attachment",
    "attachment.has_yara_match": "attachment",
    "attachment.yara_status": "attachment",
    "attachment.yara_rule_ids": "attachment",
    "attachment.yara_max_severity": "attachment",
}


class _SafeUniqueKeyLoader(yaml.SafeLoader):
    """YAML SafeLoader subclass that rejects duplicate keys and unsafe constructs."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._alias_count = 0
        self._max_aliases = DEFAULT_MAX_YAML_ALIASES


def _construct_unique_mapping(
    loader: _SafeUniqueKeyLoader,
    node: yaml.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            hashable = key
            hash(hashable)
        except TypeError as exc:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"unhashable mapping key: {type(key).__name__}",
                key_node.start_mark,
            ) from exc
        if hashable in mapping:
            line_no = key_node.start_mark.line + 1 if key_node.start_mark else None
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"duplicate mapping key '{key}' (line {line_no})",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_SafeUniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def safe_load_yaml_text(
    text: str,
    *,
    filename: str = "<in-memory>",
    max_aliases: int = DEFAULT_MAX_YAML_ALIASES,
    max_events: int = DEFAULT_MAX_YAML_EVENTS,
    max_nesting_depth: int = DEFAULT_MAX_NESTING_DEPTH + 6,
) -> Any:
    """Safely parse YAML text with event, alias, depth, duplicate-key, and tag checks."""
    if not isinstance(text, str) or not text.strip():
        raise RuleLoadError(
            f"YAML rule file '{filename}' is empty.",
            filename=filename,
            detail="empty YAML file",
        )

    # First pass: inspect raw YAML event stream to stop alias bombs / deep nesting early
    alias_count = 0
    event_count = 0
    depth = 0
    try:
        for event in yaml.parse(text, Loader=_SafeUniqueKeyLoader):
            event_count += 1
            if event_count > max_events:
                raise RuleLoadError(
                    f"YAML rule file '{filename}' exceeds maximum event limit ({max_events}).",
                    filename=filename,
                    detail="excessive YAML complexity",
                )
            if isinstance(event, yaml.AliasEvent):
                alias_count += 1
                if alias_count > max_aliases:
                    raise RuleLoadError(
                        f"YAML rule file '{filename}' exceeds maximum alias limit ({max_aliases}).",
                        filename=filename,
                        detail="excessive YAML aliases",
                    )
            elif isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                depth += 1
                if depth > max_nesting_depth:
                    line_no = event.start_mark.line + 1 if event.start_mark else None
                    raise RuleLoadError(
                        f"YAML rule file '{filename}' exceeds maximum nesting depth ({max_nesting_depth}).",
                        filename=filename,
                        line_number=line_no,
                        detail="excessive YAML nesting",
                    )
            elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                depth = max(0, depth - 1)
    except RuleLoadError:
        raise
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line_no = mark.line + 1 if mark is not None else None
        raise RuleLoadError(
            f"Invalid YAML syntax in '{filename}'"
            + (f" (line {line_no})" if line_no else "")
            + f": {exc}",
            filename=filename,
            line_number=line_no,
            detail=str(exc),
        ) from exc

    # Second pass: construct with safe loader rejecting duplicate keys and unsafe tags
    try:
        loader = _SafeUniqueKeyLoader(text)
        loader._max_aliases = max_aliases
        try:
            return loader.get_single_data()
        finally:
            loader.dispose()
    except yaml.constructor.ConstructorError as exc:
        mark = getattr(exc, "problem_mark", None)
        line_no = mark.line + 1 if mark is not None else None
        raise RuleLoadError(
            f"Rejected unsafe or invalid YAML construct in '{filename}'"
            + (f" (line {line_no})" if line_no else "")
            + f": {exc.problem or exc}",
            filename=filename,
            line_number=line_no,
            detail=str(exc.problem or exc),
        ) from exc
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line_no = mark.line + 1 if mark is not None else None
        raise RuleLoadError(
            f"Failed to load YAML in '{filename}'"
            + (f" (line {line_no})" if line_no else "")
            + f": {exc}",
            filename=filename,
            line_number=line_no,
            detail=str(exc),
        ) from exc


def _is_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def _validate_condition_value(
    *,
    operator: str,
    value: Any,
    has_value: bool,
    filename: str,
    rule_id: str,
    field: str,
) -> None:
    if operator == "exists":
        if has_value and not isinstance(value, bool):
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': operator 'exists' on '{field}' requires a boolean value.",
                filename=filename,
                rule_id=rule_id,
                detail="exists value must be boolean",
            )
        return

    if not has_value:
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': operator '{operator}' on '{field}' requires 'value'.",
            filename=filename,
            rule_id=rule_id,
            detail="missing condition value",
        )

    if operator in {"gt", "gte", "lt", "lte"}:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': operator '{operator}' on '{field}' requires a numeric value.",
                filename=filename,
                rule_id=rule_id,
                detail="numeric value required",
            )
    elif operator in {"in", "not_in"}:
        if not isinstance(value, list) or not value:
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': operator '{operator}' on '{field}' requires a non-empty list.",
                filename=filename,
                rule_id=rule_id,
                detail="non-empty list required",
            )
        if not all(_is_scalar(item) for item in value):
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': operator '{operator}' list items must be scalars.",
                filename=filename,
                rule_id=rule_id,
                detail="non-scalar list item",
            )
    elif operator == "contains":
        if not _is_scalar(value) or value is None:
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': operator 'contains' on '{field}' requires a non-null scalar value.",
                filename=filename,
                rule_id=rule_id,
                detail="invalid contains value",
            )
    elif operator in {"eq", "ne"}:
        if not _is_scalar(value):
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': operator '{operator}' on '{field}' requires a scalar value.",
                filename=filename,
                rule_id=rule_id,
                detail="invalid eq/ne value",
            )


def _validate_condition_node(
    node: Any,
    *,
    filename: str,
    rule_id: str,
    correlate_on: str | None,
    depth: int,
    max_depth: int,
    counter: list[int],
    max_conditions: int,
) -> RuleConditionGroup | RuleConditionLeaf:
    if depth > max_depth:
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': condition nesting exceeds maximum depth ({max_depth}).",
            filename=filename,
            rule_id=rule_id,
            detail="condition nesting depth exceeded",
        )
    if not isinstance(node, dict):
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': condition node must be a mapping.",
            filename=filename,
            rule_id=rule_id,
            detail="invalid condition node type",
        )

    has_all = "all" in node
    has_any = "any" in node
    if has_all or has_any:
        if has_all and has_any:
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': condition group cannot specify both 'all' and 'any'.",
                filename=filename,
                rule_id=rule_id,
                detail="ambiguous logical group",
            )
        combinator = "all" if has_all else "any"
        if set(node.keys()) != {combinator}:
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': logical group '{combinator}' contains unexpected keys.",
                filename=filename,
                rule_id=rule_id,
                detail="unexpected keys in logical group",
            )
        raw_items = node[combinator]
        if not isinstance(raw_items, list) or not raw_items:
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': logical group '{combinator}' must be a non-empty list.",
                filename=filename,
                rule_id=rule_id,
                detail="empty logical group",
            )
        parsed_items = tuple(
            _validate_condition_node(
                item,
                filename=filename,
                rule_id=rule_id,
                correlate_on=correlate_on,
                depth=depth + 1,
                max_depth=max_depth,
                counter=counter,
                max_conditions=max_conditions,
            )
            for item in raw_items
        )
        return RuleConditionGroup(combinator=combinator, items=parsed_items)

    # Leaf condition
    allowed_leaf_keys = {"field", "operator", "value"}
    unknown_keys = set(node.keys()) - allowed_leaf_keys
    if unknown_keys:
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': condition has unsupported keys: {', '.join(sorted(unknown_keys))}.",
            filename=filename,
            rule_id=rule_id,
            detail="unsupported condition keys",
        )

    field_name = node.get("field")
    if not isinstance(field_name, str) or not field_name.strip():
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': condition 'field' must be a non-empty string.",
            filename=filename,
            rule_id=rule_id,
            detail="invalid condition field",
        )
    field_name = field_name.strip()
    scope = APPROVED_EVIDENCE_PATHS.get(field_name)
    if scope is None:
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': evidence field '{field_name}' is not in the approved allowlist.",
            filename=filename,
            rule_id=rule_id,
            detail=f"unapproved evidence field '{field_name}'",
        )
    if scope == "attachment" and correlate_on != "attachment":
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': attachment-scoped field '{field_name}' requires 'correlate_on: attachment'.",
            filename=filename,
            rule_id=rule_id,
            detail="missing correlate_on: attachment",
        )

    operator = node.get("operator")
    if not isinstance(operator, str) or operator not in SUPPORTED_OPERATORS:
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': unsupported operator '{operator}'.",
            filename=filename,
            rule_id=rule_id,
            detail=f"unsupported operator '{operator}'",
        )

    counter[0] += 1
    if counter[0] > max_conditions:
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': exceeds maximum condition count ({max_conditions}).",
            filename=filename,
            rule_id=rule_id,
            detail="excessive condition count",
        )

    has_value = "value" in node
    value = node.get("value", True if operator == "exists" else None)
    _validate_condition_value(
        operator=operator,
        value=value,
        has_value=has_value or operator == "exists",
        filename=filename,
        rule_id=rule_id,
        field=field_name,
    )
    return RuleConditionLeaf(
        field=field_name,
        operator=operator,
        value=value,
        has_value=has_value or operator == "exists",
    )


def validate_rule_dict(
    raw: Any,
    *,
    filename: str = "<in-memory>",
    max_nesting_depth: int = DEFAULT_MAX_NESTING_DEPTH,
    max_conditions: int = DEFAULT_MAX_CONDITIONS_PER_RULE,
) -> DetectionRule:
    """Validate a single parsed YAML rule mapping and return a typed DetectionRule."""
    if not isinstance(raw, dict):
        raise RuleSchemaError(
            f"Rule definition in '{filename}' must be a YAML mapping.",
            filename=filename,
            detail="rule must be a mapping",
        )

    raw_id = raw.get("id")
    rule_id_label = str(raw_id) if isinstance(raw_id, str) and raw_id.strip() else "<missing-id>"

    missing = sorted(REQUIRED_RULE_KEYS - set(raw.keys()))
    if missing:
        raise RuleSchemaError(
            f"Rule '{rule_id_label}' in '{filename}' is missing required fields: {', '.join(missing)}.",
            filename=filename,
            rule_id=rule_id_label,
            detail=f"missing fields: {', '.join(missing)}",
        )

    extra = sorted(set(raw.keys()) - ALLOWED_RULE_KEYS)
    if extra:
        raise RuleSchemaError(
            f"Rule '{rule_id_label}' in '{filename}' contains unexpected fields: {', '.join(extra)}.",
            filename=filename,
            rule_id=rule_id_label,
            detail=f"unexpected fields: {', '.join(extra)}",
        )

    if not isinstance(raw_id, str) or not _RULE_ID_RE.match(raw_id.strip()):
        raise RuleSchemaError(
            f"Rule '{rule_id_label}' in '{filename}': invalid 'id' format.",
            filename=filename,
            rule_id=rule_id_label,
            detail="invalid rule id format",
        )
    rule_id = raw_id.strip()

    def _req_str(key: str) -> str:
        val = raw.get(key)
        if not isinstance(val, str) or not val.strip():
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': '{key}' must be a non-empty string.",
                filename=filename,
                rule_id=rule_id,
                detail=f"invalid '{key}'",
            )
        return val.strip()

    name = _req_str("name")
    description = _req_str("description")
    explanation = _req_str("explanation")
    version = _req_str("version")
    if not _VERSION_RE.match(version):
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': version '{version}' must match N.N or N.N.N.",
            filename=filename,
            rule_id=rule_id,
            detail="invalid rule version",
        )

    category = _req_str("category").lower()
    if category not in RULE_CATEGORIES:
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': invalid category '{category}'.",
            filename=filename,
            rule_id=rule_id,
            detail=f"invalid category '{category}'",
        )

    raw_modules = raw.get("source_modules")
    if not isinstance(raw_modules, list) or not raw_modules:
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': 'source_modules' must be a non-empty list of module integers.",
            filename=filename,
            rule_id=rule_id,
            detail="invalid source_modules",
        )
    modules: list[int] = []
    for mod in raw_modules:
        if isinstance(mod, bool) or not isinstance(mod, int) or mod not in SUPPORTED_SOURCE_MODULES:
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': invalid source module '{mod}'. Allowed: {sorted(SUPPORTED_SOURCE_MODULES)}.",
                filename=filename,
                rule_id=rule_id,
                detail=f"invalid source module '{mod}'",
            )
        if mod not in modules:
            modules.append(mod)

    severity = _req_str("severity").upper()
    if severity not in RULE_SEVERITIES:
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': invalid severity '{severity}'.",
            filename=filename,
            rule_id=rule_id,
            detail=f"invalid severity '{severity}'",
        )

    weight = raw.get("weight")
    if isinstance(weight, bool) or not isinstance(weight, int):
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': 'weight' must be an integer.",
            filename=filename,
            rule_id=rule_id,
            detail="weight must be integer",
        )
    if not (DEFAULT_MIN_WEIGHT <= weight <= DEFAULT_MAX_WEIGHT):
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': weight {weight} out of bounds [{DEFAULT_MIN_WEIGHT}, {DEFAULT_MAX_WEIGHT}].",
            filename=filename,
            rule_id=rule_id,
            detail="weight out of bounds",
        )

    enabled = raw.get("enabled")
    if not isinstance(enabled, bool):
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': 'enabled' must be a boolean.",
            filename=filename,
            rule_id=rule_id,
            detail="enabled must be boolean",
        )

    correlate_on = raw.get("correlate_on")
    if correlate_on is not None:
        if not isinstance(correlate_on, str) or correlate_on != "attachment":
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': 'correlate_on' must be 'attachment' or omitted.",
                filename=filename,
                rule_id=rule_id,
                detail="invalid correlate_on",
            )

    raw_evidence = raw.get("evidence")
    if not isinstance(raw_evidence, list) or not raw_evidence:
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': 'evidence' must be a non-empty list of approved field paths.",
            filename=filename,
            rule_id=rule_id,
            detail="invalid evidence list",
        )
    evidence_paths: list[str] = []
    for ev in raw_evidence:
        if not isinstance(ev, str) or ev.strip() not in APPROVED_EVIDENCE_PATHS:
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': evidence reference '{ev}' is not in the approved allowlist.",
                filename=filename,
                rule_id=rule_id,
                detail=f"unapproved evidence reference '{ev}'",
            )
        ev_clean = ev.strip()
        if APPROVED_EVIDENCE_PATHS[ev_clean] == "attachment" and correlate_on != "attachment":
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': attachment-scoped evidence '{ev_clean}' requires 'correlate_on: attachment'.",
                filename=filename,
                rule_id=rule_id,
                detail="attachment evidence requires correlate_on",
            )
        if ev_clean not in evidence_paths:
            evidence_paths.append(ev_clean)

    raw_conditions = raw.get("conditions")
    if not isinstance(raw_conditions, dict) or (
        "all" not in raw_conditions and "any" not in raw_conditions
    ):
        raise RuleSchemaError(
            f"Rule '{rule_id}' in '{filename}': 'conditions' must start with an 'all' or 'any' logical group.",
            filename=filename,
            rule_id=rule_id,
            detail="conditions must be a logical group",
        )
    cond_node = _validate_condition_node(
        raw_conditions,
        filename=filename,
        rule_id=rule_id,
        correlate_on=correlate_on,
        depth=1,
        max_depth=max_nesting_depth,
        counter=[0],
        max_conditions=max_conditions,
    )
    assert isinstance(cond_node, RuleConditionGroup)

    mitre_list: list[str] = []
    if "mitre_attack" in raw and raw["mitre_attack"] is not None:
        raw_mitre = raw["mitre_attack"]
        if not isinstance(raw_mitre, list):
            raise RuleSchemaError(
                f"Rule '{rule_id}' in '{filename}': 'mitre_attack' must be a list of technique IDs.",
                filename=filename,
                rule_id=rule_id,
                detail="invalid mitre_attack",
            )
        for tech in raw_mitre:
            if not isinstance(tech, str) or not _MITRE_RE.match(tech.strip()):
                raise RuleSchemaError(
                    f"Rule '{rule_id}' in '{filename}': invalid MITRE ATT&CK ID '{tech}'.",
                    filename=filename,
                    rule_id=rule_id,
                    detail="invalid mitre_attack id",
                )
            mitre_list.append(tech.strip())

    return DetectionRule(
        id=rule_id,
        name=name,
        description=description,
        category=category,
        source_modules=tuple(sorted(modules)),
        severity=severity,
        weight=weight,
        enabled=enabled,
        conditions=cond_node,
        evidence=tuple(evidence_paths),
        explanation=explanation,
        version=version,
        filename=filename,
        mitre_attack=tuple(mitre_list),
        correlate_on=correlate_on,
    )
