"""REST API Blueprint for PhishTriage Module 09 (Explainable YAML Detection Rule Engine).

Security guarantees:
- Read-only validated rule catalog (no rule uploads, arbitrary file paths, or dynamic expressions).
- Strictly offline evaluation reusing safe ingestion, parser, analyzer, and native YARA interfaces.
- Bounded evidence and sanitized JSON error responses without stack traces.
"""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, jsonify, request

from app.detection import RuleEngine, RuleEvaluationError, YaraEngine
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
from app.storage import CaseRepository, get_app_db

rules_bp = Blueprint("rules", __name__, url_prefix="/api/rules")

_FORBIDDEN_FIELDS = frozenset(
    {
        "rule",
        "rules",
        "rule_yaml",
        "rule_source",
        "rule_path",
        "rules_dir",
        "expression",
        "eval",
        "code",
        "script",
        "include",
    }
)


def _get_rule_engine() -> RuleEngine:
    engine = current_app.extensions.get("phishtriage_rule_engine")
    if isinstance(engine, RuleEngine):
        return engine
    return RuleEngine()


def _get_yara_engine() -> YaraEngine:
    engine = current_app.extensions.get("phishtriage_yara_engine")
    if isinstance(engine, YaraEngine):
        return engine
    return YaraEngine()


def _build_ingestion_service() -> IngestionService:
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
    raise RuleEvaluationError("Boolean parameter must be true or false.")


@rules_bp.route("", methods=["GET"])
def get_rules_inventory_endpoint():
    """Return the validated YAML detection rule catalog inventory."""
    inventory = _get_rule_engine().get_rule_inventory()
    return jsonify(inventory.to_dict()), 200


@rules_bp.route("/evaluate", methods=["POST"])
def evaluate_rules_endpoint():
    """Evaluate bundled YAML detection rules against an email, MBOX, or synthetic sample."""
    try:
        for key in request.form.keys():
            if key in _FORBIDDEN_FIELDS:
                return jsonify({"error": f"Parameter '{key}' is not permitted."}), 400
        for key in request.args.keys():
            if key in _FORBIDDEN_FIELDS:
                return jsonify({"error": f"Parameter '{key}' is not permitted."}), 400

        service = _build_ingestion_service()

        if "file" in request.files:
            uploaded = request.files["file"]
            filename = (uploaded.filename or "").strip() if uploaded else ""
            save_as_case = _parse_bool(request.form.get("save_as_case"), default=False)
            priority = request.form.get("priority") or "MEDIUM"
            actor = request.form.get("actor")
            title = request.form.get("title")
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
            for forbidden in _FORBIDDEN_FIELDS:
                if forbidden in payload:
                    return jsonify({"error": f"Field '{forbidden}' is not permitted."}), 400

            save_as_case = _parse_bool(payload.get("save_as_case"), default=False)
            priority = str(payload.get("priority") or "MEDIUM")
            actor = payload.get("actor")
            title = payload.get("title")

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
                {"error": "Provide 'file', JSON 'raw_email', JSON 'sample_id', form 'raw_email', or raw RFC 5322 body."}
            ), 400

        if "raw_email" in request.form:
            raw_email = request.form["raw_email"]
            if not raw_email.strip():
                return jsonify({"error": "Field 'raw_email' cannot be empty."}), 400
            save_as_case = _parse_bool(request.form.get("save_as_case"), default=False)
            batch = service.ingest_raw(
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
        batch = service.ingest_raw(
            raw_data,
            save_as_case=save_as_case,
            priority=request.args.get("priority") or "MEDIUM",
            actor=request.args.get("actor"),
        )
        return _format_batch_response(batch)

    except SampleNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except PayloadTooLargeError as exc:
        return jsonify({"error": str(exc)}), 413
    except UnsupportedMediaError as exc:
        return jsonify({"error": str(exc)}), 415
    except (IngestionValidationError, MailboxReadError, EmailParseError, RuleEvaluationError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.error("Unexpected Rule Engine API error: %s", type(exc).__name__)
        return jsonify({"error": "Rule evaluation failed due to an internal error."}), 500


def _format_batch_response(batch):
    """Return a clean Rule Engine evaluation payload for single or batch inputs."""
    if not batch.items:
        return jsonify({"error": "No email messages could be evaluated."}), 400

    if len(batch.items) == 1:
        item = batch.items[0]
        if item.status == "FAILED":
            return jsonify({"error": item.error or "Email evaluation failed."}), 400
        report = dict(item.rule_evaluation or {})
        report["source_type"] = batch.source_type
        report["source_name"] = batch.source_name
        report["raw_sha256"] = item.raw_sha256
        report["subject"] = item.subject
        report["sender"] = item.sender
        report["persisted"] = item.persisted
        report["case_id"] = item.case_id
        report["case_reference"] = item.case_reference
        return jsonify(report), 200

    # Batch (MBOX) evaluation
    messages = []
    for item in batch.items:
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
                "warnings": list(item.warnings),
                "error": item.error,
                "rule_evaluation": item.rule_evaluation,
            }
        )
    return (
        jsonify(
            {
                "batch_id": batch.batch_id,
                "source_type": batch.source_type,
                "source_name": batch.source_name,
                "processed_count": batch.processed_count,
                "parsed_count": batch.parsed_count,
                "persisted_count": batch.persisted_count,
                "failed_count": batch.failed_count,
                "skipped_count": batch.skipped_count,
                "messages": messages,
                "warnings": list(batch.warnings),
            }
        ),
        200,
    )
