"""REST API Blueprint for PhishTriage Module 11 (Risk Scoring Engine).

Local workbench deployment model:
- Endpoints are intended for local analyst triage (authentication is out of scope).
- Strictly offline evaluation reusing Modules 02, 04, 05, 06, 07, 08, 09, and 10.
- Bounded payloads, safe error responses without stack traces, and zero outbound network calls.
"""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, jsonify, request

from app.detection import RuleEngine, YaraEngine
from app.ingestion import (
    IngestionLimits,
    IngestionService,
    MailboxReadError,
    PayloadTooLargeError,
    SampleLibrary,
    SampleNotFoundError,
    UnsupportedMediaError,
    ValidationError as IngestionValidationError,
)
from app.logger import logger
from app.parser import EmailParseError
from app.scoring import (
    CaseAssessmentNotFoundError,
    ScoringConfig,
    ScoringError,
    ScoringService,
    ScoringValidationError,
)
from app.storage import CaseNotFoundError, CaseRepository, StorageError, get_app_db

scoring_bp = Blueprint("scoring", __name__, url_prefix="/api/scoring")


def _get_yara_engine() -> YaraEngine:
    engine = current_app.extensions.get("phishtriage_yara_engine")
    if isinstance(engine, YaraEngine):
        return engine
    return YaraEngine()


def _get_rule_engine() -> RuleEngine:
    engine = current_app.extensions.get("phishtriage_rule_engine")
    if isinstance(engine, RuleEngine):
        return engine
    return RuleEngine()


def _scoring_service() -> ScoringService:
    return ScoringService(
        get_app_db(),
        yara_engine=_get_yara_engine(),
        rule_engine=_get_rule_engine(),
    )


def _ingestion_service() -> IngestionService:
    limits: IngestionLimits = current_app.extensions["phishtriage_ingestion_limits"]
    sample_lib: SampleLibrary = current_app.extensions["phishtriage_sample_library"]
    repo = CaseRepository(get_app_db())
    return IngestionService(
        repository=repo,
        sample_library=sample_lib,
        limits=limits,
        yara_engine=_get_yara_engine(),
        rule_engine=_get_rule_engine(),
    )


def _parse_bool(value: Any, *, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes", "on"}:
            return True
        if lowered in {"false", "0", "no", "off", ""}:
            return False
    raise ScoringValidationError("Boolean parameter must be true or false.")


@scoring_bp.errorhandler(ScoringValidationError)
def _handle_scoring_validation(exc: ScoringValidationError):
    return jsonify({"error": str(exc)}), 400


@scoring_bp.errorhandler(CaseNotFoundError)
def _handle_case_not_found(exc: CaseNotFoundError):
    return jsonify({"error": str(exc)}), 404


@scoring_bp.errorhandler(CaseAssessmentNotFoundError)
def _handle_assessment_not_found(exc: CaseAssessmentNotFoundError):
    return jsonify({"error": str(exc)}), 404


@scoring_bp.errorhandler(StorageError)
def _handle_storage_error(exc: StorageError):
    logger.error("Scoring API storage error: %s", type(exc).__name__)
    return jsonify({"error": "A database error occurred while processing the scoring request."}), 500


@scoring_bp.route("/config", methods=["GET"])
def scoring_config_endpoint():
    """Return read-only Module 11 scoring model configuration (caps, bands, classes)."""
    return jsonify(ScoringConfig().to_dict()), 200


@scoring_bp.route("/stats", methods=["GET"])
def scoring_stats_endpoint():
    """Return aggregate risk scoring statistics across stored cases."""
    return jsonify(_scoring_service().get_summary_stats()), 200


@scoring_bp.route("/alerts", methods=["GET"])
def scoring_alerts_endpoint():
    """Return recent detected phishing/threat cases for header SourceStack notifications."""
    raw_min = request.args.get("min_score", "40")
    raw_limit = request.args.get("limit", "10")
    try:
        min_score = float(raw_min)
    except ValueError as exc:
        raise ScoringValidationError("Query parameter 'min_score' must be a number.") from exc
    if not str(raw_limit).strip().isdigit() or int(str(raw_limit).strip()) <= 0:
        raise ScoringValidationError("Query parameter 'limit' must be a positive integer.")
    return jsonify(
        _scoring_service().get_recent_alerts(
            min_score=min_score,
            limit=int(str(raw_limit).strip()),
        )
    ), 200


@scoring_bp.route("/score-cases", methods=["POST"])
def score_all_cases_endpoint():
    """Idempotently compute and persist risk scores for existing stored cases."""
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        raise ScoringValidationError("JSON request body must be an object.")
    raw_limit = payload.get("limit", 500)
    if isinstance(raw_limit, bool) or not isinstance(raw_limit, int) or raw_limit <= 0:
        raise ScoringValidationError("Field 'limit' must be a positive integer.")
    summary = _scoring_service().score_all_cases(limit=raw_limit)
    return jsonify(summary), 200


@scoring_bp.route("/evaluate", methods=["POST"])
def evaluate_risk_score_endpoint():
    """Score an email (.eml/.mbox upload, raw_email, sample_id) or stored case_id."""
    try:
        if "file" in request.files:
            uploaded = request.files["file"]
            filename = (uploaded.filename or "").strip() if uploaded else ""
            save_as_case = _parse_bool(request.form.get("save_as_case"), default=False)
            priority = request.form.get("priority") or "MEDIUM"
            actor = request.form.get("actor")
            title = request.form.get("title")
            service = _ingestion_service()
            lower_name = filename.lower()
            if lower_name.endswith(".mbox") or lower_name.endswith(".mbx"):
                batch = service.ingest_mbox(
                    uploaded.stream,
                    filename=filename,
                    save_as_case=save_as_case,
                    priority=priority,
                    actor=actor,
                )
            else:
                raw_bytes = uploaded.read() if uploaded else b""
                if not raw_bytes:
                    return jsonify({"error": "Uploaded file cannot be empty."}), 400
                batch = service.ingest_eml(
                    raw_bytes,
                    filename=filename or "upload.eml",
                    save_as_case=save_as_case,
                    title=title,
                    priority=priority,
                    actor=actor,
                )
            return _format_batch_response(batch)

        if request.is_json:
            payload = request.get_json(silent=True)
            if payload is None or not isinstance(payload, dict):
                return jsonify({"error": "JSON request body must be an object."}), 400

            if "case_id" in payload:
                cid = payload["case_id"]
                if isinstance(cid, bool) or not isinstance(cid, int) or cid <= 0:
                    raise ScoringValidationError("Field 'case_id' must be a positive integer.")
                persist = _parse_bool(payload.get("persist"), default=True)
                actor = payload.get("actor")
                assessment = _scoring_service().score_existing_case(
                    cid,
                    persist=persist,
                    record_activity=persist,
                    actor=actor if isinstance(actor, str) else None,
                )
                return jsonify(assessment.to_dict()), 200

            save_as_case = _parse_bool(payload.get("save_as_case"), default=False)
            priority = str(payload.get("priority") or "MEDIUM")
            actor = payload.get("actor")
            title = payload.get("title")
            service = _ingestion_service()

            if "sample_id" in payload:
                sample_id = payload["sample_id"]
                if not isinstance(sample_id, str) or not sample_id.strip():
                    return jsonify({"error": "Field 'sample_id' must be a non-empty string."}), 400
                batch = service.ingest_sample(
                    sample_id.strip(),
                    save_as_case=save_as_case,
                    title=title,
                    priority=priority,
                    actor=actor,
                )
                return _format_batch_response(batch)

            if "raw_email" in payload:
                raw_email = payload["raw_email"]
                if not isinstance(raw_email, str) or not raw_email.strip():
                    return jsonify({"error": "Field 'raw_email' must be a non-empty string."}), 400
                batch = service.ingest_raw(
                    raw_email,
                    save_as_case=save_as_case,
                    title=title,
                    priority=priority,
                    actor=actor,
                )
                return _format_batch_response(batch)

            return jsonify(
                {
                    "error": (
                        "Provide 'file', JSON 'raw_email', JSON 'sample_id', JSON 'case_id', "
                        "form 'raw_email', or raw RFC 5322 body."
                    )
                }
            ), 400

        if "raw_email" in request.form:
            raw_email = request.form["raw_email"]
            if not raw_email.strip():
                return jsonify({"error": "Field 'raw_email' cannot be empty."}), 400
            save_as_case = _parse_bool(request.form.get("save_as_case"), default=False)
            batch = _ingestion_service().ingest_raw(
                raw_email,
                save_as_case=save_as_case,
                title=request.form.get("title"),
                priority=request.form.get("priority") or "MEDIUM",
                actor=request.form.get("actor"),
            )
            return _format_batch_response(batch)

        raw_data = request.get_data()
        if not raw_data or not raw_data.strip():
            return jsonify({"error": "Missing email payload."}), 400
        save_as_case = _parse_bool(request.args.get("save_as_case"), default=False)
        batch = _ingestion_service().ingest_raw(
            raw_data,
            save_as_case=save_as_case,
            priority=request.args.get("priority") or "MEDIUM",
            actor=request.args.get("actor"),
        )
        return _format_batch_response(batch)

    except SampleNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except CaseNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except PayloadTooLargeError as exc:
        return jsonify({"error": str(exc)}), 413
    except UnsupportedMediaError as exc:
        return jsonify({"error": str(exc)}), 415
    except (
        IngestionValidationError,
        MailboxReadError,
        EmailParseError,
        ScoringValidationError,
        ScoringError,
    ) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.error("Unexpected Scoring API error: %s", type(exc).__name__)
        return jsonify({"error": "Risk scoring failed due to an internal error."}), 500


def _format_batch_response(batch):
    if not batch.items:
        return jsonify({"error": "No email messages could be scored."}), 400

    if len(batch.items) == 1:
        item = batch.items[0]
        if item.status == "FAILED":
            return jsonify({"error": item.error or "Email scoring failed."}), 400
        assessment = dict(item.risk_assessment or {})
        assessment["source_type"] = batch.source_type
        assessment["source_name"] = batch.source_name
        assessment["raw_sha256"] = item.raw_sha256
        assessment["subject"] = item.subject
        assessment["sender"] = item.sender
        assessment["persisted"] = item.persisted
        assessment["case_id"] = item.case_id
        assessment["case_reference"] = item.case_reference
        return jsonify(assessment), 200

    messages = []
    for item in batch.items:
        ra = item.risk_assessment or {}
        messages.append(
            {
                "index": item.index,
                "status": item.status,
                "raw_sha256": item.raw_sha256,
                "subject": item.subject,
                "sender": item.sender,
                "persisted": item.persisted,
                "case_id": item.case_id,
                "case_reference": item.case_reference,
                "risk_score": ra.get("risk_score"),
                "risk_band": ra.get("risk_band"),
                "threat_class": ra.get("threat_class"),
                "threat_class_label": ra.get("threat_class_label"),
                "confidence_level": ra.get("confidence_level"),
                "confidence_score": ra.get("confidence_score"),
                "risk_assessment": ra if ra else None,
                "error": item.error,
            }
        )
    return jsonify(
        {
            "batch_id": batch.batch_id,
            "source_type": batch.source_type,
            "source_name": batch.source_name,
            "processed_count": batch.processed_count,
            "parsed_count": batch.parsed_count,
            "persisted_count": batch.persisted_count,
            "failed_count": batch.failed_count,
            "messages": messages,
        }
    ), 200
