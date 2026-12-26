"""REST API Blueprint for PhishTriage Module 12 (SOC Escalation Advisor).

Local workbench deployment model:
- Strictly offline playbook generation reusing Modules 10 & 11.
- All IOCs in responses and advisory drafts are guaranteed defanged.
"""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, jsonify, request

from app.detection import RuleEngine, YaraEngine
from app.escalation import (
    EscalationError,
    EscalationNotFoundError,
    EscalationService,
    EscalationValidationError,
    get_escalation_config_dict,
)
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
from app.storage import CaseNotFoundError, CaseRepository, StorageError, get_app_db

escalation_bp = Blueprint("escalation", __name__, url_prefix="/api/escalation")


def _get_yara_engine() -> YaraEngine:
    engine = current_app.extensions.get("phishtriage_yara_engine")
    return engine if isinstance(engine, YaraEngine) else YaraEngine()


def _get_rule_engine() -> RuleEngine:
    engine = current_app.extensions.get("phishtriage_rule_engine")
    return engine if isinstance(engine, RuleEngine) else RuleEngine()


def _escalation_service() -> EscalationService:
    return EscalationService(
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
    raise EscalationValidationError("Boolean parameter must be true or false.")


@escalation_bp.errorhandler(EscalationValidationError)
def _handle_validation(exc: EscalationValidationError):
    return jsonify({"error": str(exc)}), 400


@escalation_bp.errorhandler(CaseNotFoundError)
def _handle_case_not_found(exc: CaseNotFoundError):
    return jsonify({"error": str(exc)}), 404


@escalation_bp.errorhandler(EscalationNotFoundError)
def _handle_esc_not_found(exc: EscalationNotFoundError):
    return jsonify({"error": str(exc)}), 404


@escalation_bp.errorhandler(StorageError)
def _handle_storage(exc: StorageError):
    logger.error("Escalation API storage error: %s", type(exc).__name__)
    return jsonify({"error": "A database error occurred while processing the escalation request."}), 500


@escalation_bp.route("/config", methods=["GET"])
def escalation_config_endpoint():
    """Return read-only SOC tier, priority, and control-plane definitions."""
    return jsonify(get_escalation_config_dict()), 200


@escalation_bp.route("/stats", methods=["GET"])
def escalation_stats_endpoint():
    """Return aggregate SOC escalation counts and Tier 3/2 priority queue."""
    return jsonify(_escalation_service().get_summary_stats()), 200


@escalation_bp.route("/escalate-cases", methods=["POST"])
def escalate_all_cases_endpoint():
    """Idempotently compute and persist escalation plans for existing stored cases."""
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        raise EscalationValidationError("JSON request body must be an object.")
    raw_limit = payload.get("limit", 500)
    if isinstance(raw_limit, bool) or not isinstance(raw_limit, int) or raw_limit <= 0:
        raise EscalationValidationError("Field 'limit' must be a positive integer.")
    return jsonify(_escalation_service().escalate_all_cases(limit=raw_limit)), 200


@escalation_bp.route("/advise", methods=["POST"])
def advise_escalation_endpoint():
    """Generate a SOC escalation & IOC containment plan from an email, sample, or case_id."""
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
                    raise EscalationValidationError("Field 'case_id' must be a positive integer.")
                persist = _parse_bool(payload.get("persist"), default=True)
                apply_rec = _parse_bool(payload.get("apply_recommendation"), default=False)
                actor = payload.get("actor")
                plan = _escalation_service().advise_for_case(
                    cid,
                    persist=persist,
                    apply_recommendation=apply_rec,
                    record_activity=persist,
                    actor=actor if isinstance(actor, str) else None,
                )
                return jsonify(plan.to_dict()), 200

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
        EscalationValidationError,
        EscalationError,
    ) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.error("Unexpected Escalation API error: %s", type(exc).__name__)
        return jsonify({"error": "Escalation playbook generation failed due to an internal error."}), 500


def _format_batch_response(batch):
    if not batch.items:
        return jsonify({"error": "No email messages could be processed."}), 400

    if len(batch.items) == 1:
        item = batch.items[0]
        if item.status == "FAILED":
            return jsonify({"error": item.error or "Email escalation generation failed."}), 400
        plan = dict(item.escalation_plan or {})
        plan["source_type"] = batch.source_type
        plan["source_name"] = batch.source_name
        plan["raw_sha256"] = item.raw_sha256
        plan["subject"] = item.subject
        plan["sender"] = item.sender
        plan["persisted"] = item.persisted
        plan["case_id"] = item.case_id
        plan["case_reference"] = item.case_reference
        return jsonify(plan), 200

    messages = []
    for item in batch.items:
        ep = item.escalation_plan or {}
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
                "soc_tier": ep.get("soc_tier"),
                "soc_tier_label": ep.get("soc_tier_label"),
                "risk_score": ep.get("risk_score"),
                "escalation_plan": ep if ep else None,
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
