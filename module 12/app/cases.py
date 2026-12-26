"""REST API Blueprint for PhishTriage case management (Module 03)."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, jsonify, request

from app.attachments import AttachmentInspector
from app.auth import analyze_email_auth
from app.logger import logger
from app.urls import analyze_email_urls
from app.parser import EmailParseError, parse_email
from app.storage import (
    CaseNotFoundError,
    CaseRepository,
    ConflictError,
    InvalidStatusTransitionError,
    StorageError,
    ValidationError,
    get_app_db,
)

cases_bp = Blueprint("cases", __name__, url_prefix="/api/cases")


def _extract_raw_email() -> bytes | str | None:
    """Extract raw email payload from file upload, form field, JSON, or raw body."""
    if "file" in request.files:
        uploaded = request.files["file"]
        if uploaded and uploaded.filename:
            return uploaded.read()
        data = uploaded.read() if uploaded else b""
        if data:
            return data

    if "raw_email" in request.form:
        return request.form["raw_email"]

    if request.is_json:
        payload = request.get_json(silent=True)
        if isinstance(payload, dict) and "raw_email" in payload:
            return payload["raw_email"]
        return None

    raw_data = request.get_data()
    return raw_data if raw_data else None


def _get_json_object(*, required: bool = True) -> dict[str, Any]:
    """Parse and strictly validate a JSON object request body."""
    if not request.is_json:
        if required:
            raise ValidationError("Request Content-Type must be application/json.")
        return {}
    payload = request.get_json(silent=True)
    if payload is None:
        raise ValidationError("Invalid JSON request body.")
    if not isinstance(payload, dict):
        raise ValidationError("JSON request body must be an object.")
    return payload


def _parse_case_id(raw_case_id: str) -> int:
    """Strictly parse a positive integer case identifier from URL path."""
    if not raw_case_id.isdigit():
        raise ValidationError("Invalid case identifier. Must be a positive integer.")
    case_id = int(raw_case_id)
    if case_id <= 0:
        raise ValidationError("Invalid case identifier. Must be a positive integer.")
    return case_id


def _parse_positive_int_param(name: str, default: int) -> int:
    raw = request.args.get(name)
    if raw is None or raw.strip() == "":
        return default
    if not raw.strip().isdigit():
        raise ValidationError(f"Query parameter '{name}' must be a positive integer.")
    value = int(raw.strip())
    if value <= 0:
        raise ValidationError(f"Query parameter '{name}' must be a positive integer.")
    return value


def _parse_archived_param(raw: str | None) -> bool | None:
    if raw is None or raw.strip() == "":
        return False
    lowered = raw.strip().lower()
    if lowered in {"true", "1", "yes", "archived"}:
        return True
    if lowered in {"false", "0", "no", "active"}:
        return False
    if lowered == "all":
        return None
    raise ValidationError("Query parameter 'archived' must be one of: true, false, all.")


def _repo() -> CaseRepository:
    return CaseRepository(get_app_db())


@cases_bp.errorhandler(ValidationError)
def _handle_validation_error(exc: ValidationError):
    return jsonify({"error": str(exc)}), 400


@cases_bp.errorhandler(CaseNotFoundError)
def _handle_not_found_error(exc: CaseNotFoundError):
    return jsonify({"error": str(exc)}), 404


@cases_bp.errorhandler(InvalidStatusTransitionError)
def _handle_invalid_transition(exc: InvalidStatusTransitionError):
    return jsonify({"error": str(exc)}), 409


@cases_bp.errorhandler(ConflictError)
def _handle_conflict(exc: ConflictError):
    return jsonify({"error": str(exc)}), 409


@cases_bp.errorhandler(StorageError)
def _handle_storage_error(exc: StorageError):
    logger.error("Case API storage error: %s", type(exc).__name__)
    return jsonify({"error": "A database error occurred while processing the request."}), 500


@cases_bp.route("", methods=["POST"])
def create_case():
    """Parse an incoming email and persist it as a new investigation case."""
    title: str | None = None
    priority: str = "MEDIUM"
    actor: str | None = None

    if request.is_json:
        payload = _get_json_object(required=True)
        raw_email = payload.get("raw_email")
        title = payload.get("title")
        if payload.get("priority") is not None:
            priority = payload["priority"]
        actor = payload.get("actor")
    else:
        raw_email = _extract_raw_email()
        title = request.form.get("title") or request.args.get("title")
        form_priority = request.form.get("priority") or request.args.get("priority")
        if form_priority:
            priority = form_priority
        actor = request.form.get("actor") or request.args.get("actor")

    if raw_email is None:
        return jsonify({
            "error": "Missing email payload. Provide 'file' upload, JSON 'raw_email', form field, or raw RFC 5322 body."
        }), 400

    try:
        parsed = parse_email(raw_email)
    except EmailParseError as exc:
        logger.warning("Case creation email parse failed: %s", exc)
        return jsonify({"error": str(exc)}), 400

    record = _repo().create_case(
        parsed,
        raw_sha256=parsed.raw_sha256,
        title=title,
        priority=priority,
        actor=actor,
        raw_email=raw_email,
        yara_engine=current_app.extensions.get("phishtriage_yara_engine"),
        rule_engine=current_app.extensions.get("phishtriage_rule_engine"),
    )
    return jsonify(record.to_dict()), 201


@cases_bp.route("", methods=["GET"])
def list_cases():
    """List cases with search, filtering, allowlisted sorting, and pagination."""
    default_page_size = int(current_app.config.get("PHISHTRIAGE_DEFAULT_PAGE_SIZE", 20))
    max_page_size = int(current_app.config.get("PHISHTRIAGE_MAX_PAGE_SIZE", 100))

    page = _parse_positive_int_param("page", 1)
    page_size = _parse_positive_int_param("page_size", default_page_size)
    archived = _parse_archived_param(request.args.get("archived"))

    result = _repo().list_cases(
        search=request.args.get("q") or request.args.get("search"),
        status=request.args.get("status"),
        priority=request.args.get("priority"),
        created_from=request.args.get("created_from"),
        created_to=request.args.get("created_to"),
        archived=archived,
        sort_by=request.args.get("sort_by", "created_at"),
        sort_dir=request.args.get("sort_dir", "desc"),
        page=page,
        page_size=page_size,
        max_page_size=max_page_size,
    )
    return jsonify(result.to_dict()), 200


@cases_bp.route("/<case_id>", methods=["GET"])
def get_case(case_id: str):
    """Retrieve a single case by numeric ID."""
    parsed_id = _parse_case_id(case_id)
    record = _repo().get_case(parsed_id)
    return jsonify(record.to_dict()), 200


@cases_bp.route("/<case_id>", methods=["PATCH"])
def update_case(case_id: str):
    """Update mutable case metadata (title, priority)."""
    parsed_id = _parse_case_id(case_id)
    payload = _get_json_object(required=True)

    if "status" in payload:
        raise ValidationError(
            "Use PATCH /api/cases/<case_id>/status to change investigation status."
        )

    record = _repo().update_case(
        parsed_id,
        title=payload.get("title"),
        priority=payload.get("priority"),
        actor=payload.get("actor"),
    )
    return jsonify(record.to_dict()), 200


@cases_bp.route("/<case_id>/status", methods=["PATCH"])
def update_case_status(case_id: str):
    """Transition a case to a permitted workflow status."""
    parsed_id = _parse_case_id(case_id)
    payload = _get_json_object(required=True)
    if "status" not in payload:
        raise ValidationError("Field 'status' is required.")

    record = _repo().change_status(
        parsed_id,
        payload["status"],
        actor=payload.get("actor"),
    )
    return jsonify(record.to_dict()), 200


@cases_bp.route("/<case_id>", methods=["DELETE"])
def delete_case(case_id: str):
    """Archive a case by default rather than permanently deleting evidence."""
    parsed_id = _parse_case_id(case_id)
    payload = _get_json_object(required=False)
    actor = payload.get("actor") or request.args.get("actor")
    record = _repo().archive_case(parsed_id, actor=actor)
    return jsonify({"message": "Case archived.", "case": record.to_dict()}), 200


@cases_bp.route("/<case_id>/archive", methods=["POST"])
def archive_case(case_id: str):
    """Explicitly archive an active case."""
    parsed_id = _parse_case_id(case_id)
    payload = _get_json_object(required=False)
    record = _repo().archive_case(parsed_id, actor=payload.get("actor"))
    return jsonify(record.to_dict()), 200


@cases_bp.route("/<case_id>/restore", methods=["POST"])
def restore_case(case_id: str):
    """Restore a previously archived case without changing its status."""
    parsed_id = _parse_case_id(case_id)
    payload = _get_json_object(required=False)
    record = _repo().restore_case(parsed_id, actor=payload.get("actor"))
    return jsonify(record.to_dict()), 200


@cases_bp.route("/<case_id>/notes", methods=["GET"])
def get_case_notes(case_id: str):
    """Retrieve analyst notes linked to a case."""
    parsed_id = _parse_case_id(case_id)
    notes = _repo().get_notes(parsed_id)
    return jsonify({"case_id": parsed_id, "items": [n.to_dict() for n in notes]}), 200


@cases_bp.route("/<case_id>/notes", methods=["POST"])
def add_case_note(case_id: str):
    """Append an analyst note to a case."""
    parsed_id = _parse_case_id(case_id)
    payload = _get_json_object(required=True)
    if "note" not in payload:
        raise ValidationError("Field 'note' is required.")

    note_record = _repo().add_note(
        parsed_id,
        payload["note"],
        author=payload.get("author"),
    )
    return jsonify(note_record.to_dict()), 201


@cases_bp.route("/<case_id>/findings", methods=["GET"])
def get_case_findings(case_id: str):
    """Retrieve structured analysis findings linked to a case."""
    parsed_id = _parse_case_id(case_id)
    findings = _repo().get_findings(parsed_id)
    return jsonify({"case_id": parsed_id, "items": [f.to_dict() for f in findings]}), 200


@cases_bp.route("/<case_id>/auth", methods=["GET"])
def get_case_auth(case_id: str):
    """Return Module 05 SPF/DKIM/DMARC analysis and persisted auth findings for a case."""
    parsed_id = _parse_case_id(case_id)
    repo = _repo()
    record = repo.get_case(parsed_id)
    enable_dns = bool(current_app.config.get("PHISHTRIAGE_AUTH_ENABLE_DNS", False))
    auth_result = analyze_email_auth(record.parsed_email, enable_dns=enable_dns)
    auth_findings = [
        f.to_dict()
        for f in repo.get_findings(parsed_id)
        if f.source_module == "email_auth"
    ]
    return jsonify(
        {
            "case_id": parsed_id,
            "case_reference": record.case_reference,
            "authentication": auth_result.to_dict(),
            "persisted_findings": auth_findings,
        }
    ), 200


@cases_bp.route("/<case_id>/urls", methods=["GET"])
def get_case_urls(case_id: str):
    """Return Module 06 defanged URL analysis and persisted url_analyzer findings for a case."""
    parsed_id = _parse_case_id(case_id)
    repo = _repo()
    record = repo.get_case(parsed_id)
    url_result = analyze_email_urls(record.parsed_email)
    url_findings = [
        f.to_dict()
        for f in repo.get_findings(parsed_id)
        if f.source_module == "url_analyzer"
    ]
    return jsonify(
        {
            "case_id": parsed_id,
            "case_reference": record.case_reference,
            "url_analysis": url_result.to_dict(),
            "persisted_findings": url_findings,
        }
    ), 200


@cases_bp.route("/<case_id>/attachments", methods=["GET"])
def get_case_attachments(case_id: str):
    """Return Module 07 attachment inspection metadata and persisted attachment_inspector findings."""
    parsed_id = _parse_case_id(case_id)
    repo = _repo()
    record = repo.get_case(parsed_id)
    att_result = AttachmentInspector().inspect_parsed_metadata(record.parsed_email)
    att_findings = [
        f.to_dict()
        for f in repo.get_findings(parsed_id)
        if f.source_module == "attachment_inspector"
    ]
    return jsonify(
        {
            "case_id": parsed_id,
            "case_reference": record.case_reference,
            "attachment_inspection": att_result.to_dict(),
            "persisted_findings": att_findings,
        }
    ), 200


@cases_bp.route("/<case_id>/yara", methods=["GET"])
def get_case_yara(case_id: str):
    """Return Module 08 YARA scan report and persisted yara_engine findings for a case."""
    parsed_id = _parse_case_id(case_id)
    repo = _repo()
    record = repo.get_case(parsed_id)
    engine = current_app.extensions.get("phishtriage_yara_engine")
    if engine is None:
        from app.detection import YaraEngine
        engine = YaraEngine()
    yara_report = engine.scan_email(parsed_email=record.parsed_email)
    yara_findings = [
        f.to_dict()
        for f in repo.get_findings(parsed_id)
        if f.source_module == "yara_engine"
    ]
    return jsonify(
        {
            "case_id": parsed_id,
            "case_reference": record.case_reference,
            "yara_scan": yara_report.to_dict(),
            "persisted_findings": yara_findings,
        }
    ), 200


@cases_bp.route("/<case_id>/rules", methods=["GET"])
def get_case_rules(case_id: str):
    """Return Module 09 YAML detection rule evaluation and persisted rule_engine findings."""
    parsed_id = _parse_case_id(case_id)
    repo = _repo()
    record = repo.get_case(parsed_id)
    all_findings = repo.get_findings(parsed_id)
    rule_findings = [f.to_dict() for f in all_findings if f.source_module == "rule_engine"]
    persisted_yara = [f.to_dict() for f in all_findings if f.source_module == "yara_engine"]

    yara_engine = current_app.extensions.get("phishtriage_yara_engine")
    rule_engine = current_app.extensions.get("phishtriage_rule_engine")
    if rule_engine is None:
        from app.detection import RuleEngine
        rule_engine = RuleEngine()

    enable_dns = bool(current_app.config.get("PHISHTRIAGE_AUTH_ENABLE_DNS", False))
    auth_result = analyze_email_auth(record.parsed_email, enable_dns=enable_dns)
    url_result = analyze_email_urls(record.parsed_email)
    att_result = AttachmentInspector().inspect_parsed_metadata(record.parsed_email)
    if yara_engine is None:
        from app.detection import YaraEngine
        yara_engine = YaraEngine()
    yara_report = yara_engine.scan_email(parsed_email=record.parsed_email)

    evaluation = rule_engine.evaluate_email(
        parsed_email=record.parsed_email,
        auth_result=auth_result,
        url_result=url_result,
        attachment_result=att_result,
        yara_report=yara_report,
        persisted_yara_findings=persisted_yara,
    )
    return jsonify(
        {
            "case_id": parsed_id,
            "case_reference": record.case_reference,
            "risk_score": record.risk_score,
            "threat_class": record.threat_class,
            "rule_evaluation": evaluation.to_dict(),
            "persisted_findings": rule_findings,
        }
    ), 200


@cases_bp.route("/<case_id>/iocs", methods=["GET"])
def get_case_iocs(case_id: str):
    """Retrieve Module 03 associated IOCs and enriched Module 10 extracted IOCs for a case."""
    from app.ioc import IOCRepository

    parsed_id = _parse_case_id(case_id)
    repo = _repo()
    # Preserve Module 03 contract: `items` contains legacy `case_iocs` associations
    legacy_iocs = repo.get_case_iocs(parsed_id)
    ioc_repo = IOCRepository(get_app_db())
    extracted = ioc_repo.get_case_iocs(parsed_id)
    by_type: dict[str, int] = {}
    shared_count = 0
    feed_matched_count = 0
    for rec in extracted:
        by_type[rec.indicator_type] = by_type.get(rec.indicator_type, 0) + 1
        if rec.distinct_case_count >= 2:
            shared_count += 1
        if rec.feed_match_status in {"matched", "conflicting_match"}:
            feed_matched_count += 1
    return jsonify(
        {
            "case_id": parsed_id,
            "items": [i.to_dict() for i in legacy_iocs],
            "extracted_iocs": [r.to_dict() for r in extracted],
            "total_extracted": len(extracted),
            "summary": {
                "total_unique": len(extracted),
                "shared_across_cases": shared_count,
                "feed_matched": feed_matched_count,
                "by_type": by_type,
                "legacy_associated_count": len(legacy_iocs),
            },
            "ioc_engine": "module_10",
            "risk_score": None,
            "threat_class": None,
        }
    ), 200


@cases_bp.route("/<case_id>/correlations", methods=["GET"])
def get_case_correlations(case_id: str):
    """Return Module 10 cross-case IOC correlations for an investigation case."""
    from app.ioc import IOCCorrelator, IOCRepository

    parsed_id = _parse_case_id(case_id)
    include_archived = request.args.get("include_archived", "true").strip().lower() not in {
        "false",
        "0",
        "no",
    }
    include_internal = request.args.get("include_internal", "false").strip().lower() in {
        "true",
        "1",
        "yes",
    }
    include_common = request.args.get("include_common", "false").strip().lower() in {
        "true",
        "1",
        "yes",
    }
    correlator = IOCCorrelator(IOCRepository(get_app_db()))
    result = correlator.correlate_case(
        parsed_id,
        include_archived=include_archived,
        include_internal=include_internal,
        include_common=include_common,
    )
    return jsonify(result), 200


@cases_bp.route("/<case_id>/score", methods=["GET"])
def get_case_score(case_id: str):
    """Return Module 11 risk assessment for a case (persisted or evaluated on-demand)."""
    from app.scoring import CaseAssessmentNotFoundError, ScoringService

    parsed_id = _parse_case_id(case_id)
    svc = ScoringService(
        get_app_db(),
        yara_engine=current_app.extensions.get("phishtriage_yara_engine"),
        rule_engine=current_app.extensions.get("phishtriage_rule_engine"),
    )
    try:
        assessment = svc.get_case_assessment(parsed_id)
    except CaseAssessmentNotFoundError:
        assessment = svc.score_existing_case(parsed_id, persist=False)
    return jsonify(assessment.to_dict()), 200


@cases_bp.route("/<case_id>/score", methods=["POST"])
def rescore_case(case_id: str):
    """Re-evaluate and persist Module 11 risk assessment for an existing case."""
    from app.scoring import ScoringService

    parsed_id = _parse_case_id(case_id)
    payload = _get_json_object(required=False)
    actor = payload.get("actor") if isinstance(payload, dict) else None
    svc = ScoringService(
        get_app_db(),
        yara_engine=current_app.extensions.get("phishtriage_yara_engine"),
        rule_engine=current_app.extensions.get("phishtriage_rule_engine"),
    )
    assessment = svc.score_existing_case(
        parsed_id,
        persist=True,
        record_activity=True,
        actor=actor if isinstance(actor, str) else None,
    )
    return jsonify(assessment.to_dict()), 200


@cases_bp.route("/<case_id>/escalation", methods=["GET"])
def get_case_escalation(case_id: str):
    """Return Module 12 SOC escalation & containment playbook for a case."""
    from app.escalation import EscalationNotFoundError, EscalationService

    parsed_id = _parse_case_id(case_id)
    svc = EscalationService(
        get_app_db(),
        yara_engine=current_app.extensions.get("phishtriage_yara_engine"),
        rule_engine=current_app.extensions.get("phishtriage_rule_engine"),
    )
    try:
        plan = svc.get_case_escalation(parsed_id)
    except EscalationNotFoundError:
        plan = svc.advise_for_case(parsed_id, persist=False)
    return jsonify(plan.to_dict()), 200


@cases_bp.route("/<case_id>/escalation", methods=["POST"])
def refresh_case_escalation(case_id: str):
    """Regenerate and persist Module 12 SOC escalation plan for an existing case."""
    from app.escalation import EscalationService

    parsed_id = _parse_case_id(case_id)
    payload = _get_json_object(required=False)
    actor = payload.get("actor") if isinstance(payload, dict) else None
    apply_rec = bool(payload.get("apply_recommendation", False)) if isinstance(payload, dict) else False
    svc = EscalationService(
        get_app_db(),
        yara_engine=current_app.extensions.get("phishtriage_yara_engine"),
        rule_engine=current_app.extensions.get("phishtriage_rule_engine"),
    )
    plan = svc.advise_for_case(
        parsed_id,
        persist=True,
        apply_recommendation=apply_rec,
        record_activity=True,
        actor=actor if isinstance(actor, str) else None,
    )
    return jsonify(plan.to_dict()), 200


@cases_bp.route("/<case_id>/activity", methods=["GET"])
def get_case_activity(case_id: str):
    """Retrieve the investigation activity history for a case."""
    parsed_id = _parse_case_id(case_id)
    activity = _repo().get_activity(parsed_id)
    return jsonify({"case_id": parsed_id, "items": [a.to_dict() for a in activity]}), 200
