"""REST API Blueprint for PhishTriage Module 10 (IOC Extraction and Correlation Engine).

Local workbench deployment model:
- Endpoints are intended for local analyst triage (authentication is out of scope for Module 10).
- Feed import and extraction endpoints enforce strict offline validation, bounded payloads,
  path/symlink restrictions, and parameterized SQLite queries.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request

from app.attachments import inspect_email_attachments
from app.auth import analyze_email_auth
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
from app.ioc import (
    DEFAULT_MAX_FEED_FILE_BYTES,
    DEFAULT_MAX_FEED_RECORDS,
    DEFAULT_MAX_PAGE_SIZE,
    DEFAULT_PAGE_SIZE,
    FeedNotFoundError,
    FeedSecurityError,
    FeedValidationError,
    IOCNotFoundError,
    IOCService,
    IOCValidationError,
    default_feeds_dir,
)
from app.logger import logger
from app.parser import EmailParseError, parse_email
from app.storage import CaseNotFoundError, CaseRepository, StorageError, get_app_db
from app.urls import analyze_email_urls

ioc_bp = Blueprint("iocs", __name__, url_prefix="/api/iocs")


def _ioc_service() -> IOCService:
    feeds_dir = Path(
        current_app.config.get("PHISHTRIAGE_FEEDS_DIR", str(default_feeds_dir()))
    )
    max_bytes = int(
        current_app.config.get("PHISHTRIAGE_FEED_MAX_BYTES", DEFAULT_MAX_FEED_FILE_BYTES)
    )
    max_records = int(
        current_app.config.get("PHISHTRIAGE_FEED_MAX_RECORDS", DEFAULT_MAX_FEED_RECORDS)
    )
    return IOCService(
        get_app_db(),
        feeds_dir=feeds_dir,
        max_feed_bytes=max_bytes,
        max_feed_records=max_records,
    )


def _parse_int_arg(name: str, default: int, *, minimum: int = 1) -> int:
    raw = request.args.get(name)
    if raw is None or raw.strip() == "":
        return default
    text = raw.strip()
    if not text.isdigit():
        raise IOCValidationError(f"Query parameter '{name}' must be an integer >= {minimum}.")
    val = int(text)
    if val < minimum:
        raise IOCValidationError(f"Query parameter '{name}' must be an integer >= {minimum}.")
    return val


def _parse_bool_arg(value: Any, *, default: bool = False) -> bool:
    if value is None or (isinstance(value, str) and value.strip() == ""):
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes", "on"}:
            return True
        if lowered in {"false", "0", "no", "off"}:
            return False
    raise IOCValidationError("Boolean parameter must be true or false.")


def _parse_optional_bool_arg(name: str) -> bool | None:
    raw = request.args.get(name)
    if raw is None or raw.strip() == "":
        return None
    return _parse_bool_arg(raw)


@ioc_bp.errorhandler(IOCValidationError)
def _handle_ioc_validation(exc: IOCValidationError):
    return jsonify({"error": str(exc)}), 400


@ioc_bp.errorhandler(IOCNotFoundError)
def _handle_ioc_not_found(exc: IOCNotFoundError):
    return jsonify({"error": str(exc)}), 404


@ioc_bp.errorhandler(CaseNotFoundError)
def _handle_case_not_found(exc: CaseNotFoundError):
    return jsonify({"error": str(exc)}), 404


@ioc_bp.errorhandler(FeedNotFoundError)
def _handle_feed_not_found(exc: FeedNotFoundError):
    return jsonify({"error": str(exc)}), 404


@ioc_bp.errorhandler(FeedValidationError)
def _handle_feed_validation(exc: FeedValidationError):
    return jsonify({"error": str(exc)}), 400


@ioc_bp.errorhandler(FeedSecurityError)
def _handle_feed_security(exc: FeedSecurityError):
    return jsonify({"error": str(exc)}), 400


@ioc_bp.errorhandler(StorageError)
def _handle_storage_error(exc: StorageError):
    logger.error("IOC API storage error: %s", type(exc).__name__)
    return jsonify({"error": "A database error occurred while processing the IOC request."}), 500


@ioc_bp.route("", methods=["GET"])
def list_iocs_endpoint():
    """List normalized IOCs with filtering, search, allowlisted sorting, and pagination."""
    default_ps = int(current_app.config.get("PHISHTRIAGE_DEFAULT_PAGE_SIZE", DEFAULT_PAGE_SIZE))
    max_ps = int(current_app.config.get("PHISHTRIAGE_MAX_PAGE_SIZE", DEFAULT_MAX_PAGE_SIZE))
    page = _parse_int_arg("page", 1, minimum=1)
    page_size = _parse_int_arg("page_size", default_ps, minimum=1)

    min_cases_raw = request.args.get("min_cases")
    min_cases: int | None = None
    if min_cases_raw is not None and min_cases_raw.strip() != "":
        min_cases = _parse_int_arg("min_cases", 0, minimum=0)

    include_internal = _parse_bool_arg(request.args.get("include_internal"), default=True)
    include_common = _parse_bool_arg(request.args.get("include_common"), default=True)
    feed_matched = _parse_optional_bool_arg("feed_matched")

    result = _ioc_service().repository.list_iocs(
        indicator_type=request.args.get("type"),
        classification=request.args.get("classification"),
        feed_matched=feed_matched,
        min_cases=min_cases,
        search=request.args.get("q") or request.args.get("search"),
        include_internal=include_internal,
        include_common=include_common,
        sort_by=request.args.get("sort_by", "last_seen_at"),
        sort_dir=request.args.get("sort_dir", "desc"),
        page=page,
        page_size=page_size,
        max_page_size=max_ps,
    )
    return jsonify(result.to_dict()), 200


@ioc_bp.route("/stats", methods=["GET"])
def ioc_stats_endpoint():
    """Return IOC intelligence summary counts for the Module 10 workbench."""
    return jsonify(_ioc_service().repository.get_summary_stats()), 200


@ioc_bp.route("/feeds", methods=["GET"])
def list_feeds_endpoint():
    """Return imported offline threat feeds, import history, and bundled synthetic feeds."""
    svc = _ioc_service()
    return (
        jsonify(
            {
                "feeds": [f.to_dict() for f in svc.repository.list_feeds()],
                "imports": svc.repository.list_feed_imports(limit=50),
                "bundled_feeds": svc.feed_loader.list_bundled_feeds(),
                "analysis_mode": "offline",
            }
        ),
        200,
    )


@ioc_bp.route("/feeds/import", methods=["POST"])
def import_feed_endpoint():
    """Import an offline JSON or CSV threat intelligence feed (local upload, JSON body, or bundled)."""
    svc = _ioc_service()

    if "file" in request.files:
        uploaded = request.files["file"]
        filename = (uploaded.filename or "").strip() if uploaded else ""
        if not filename:
            return jsonify({"error": "Uploaded feed file must have a filename."}), 400
        ext = Path(filename).suffix.lower()
        if ext not in {".json", ".csv"}:
            return jsonify({"error": "Only .json and .csv feed files are supported."}), 400
        raw_bytes = uploaded.read()
        import_mode = request.form.get("import_mode", "strict")
        summary = svc.feed_loader.import_bytes(
            raw_bytes,
            source_type=ext.lstrip("."),
            source_name=Path(filename).name,
            feed_name=request.form.get("name") or None,
            feed_version=request.form.get("version") or None,
            description=request.form.get("description") or None,
            import_mode=import_mode,
        )
        status_code = 400 if summary.status == "ROLLED_BACK" else 200
        return jsonify(summary.to_dict()), status_code

    if request.is_json:
        payload = request.get_json(silent=True)
        if payload is None or not isinstance(payload, dict):
            return jsonify({"error": "JSON request body must be an object."}), 400

        # Reject remote URL or arbitrary filesystem path imports
        for forbidden in ("url", "feed_url", "remote_url", "path", "file_path"):
            if forbidden in payload:
                return jsonify({"error": f"Field '{forbidden}' is prohibited in offline workbench mode."}), 400

        import_mode = str(payload.get("import_mode") or "strict")
        if "bundled_feed" in payload:
            bundled = payload["bundled_feed"]
            if not isinstance(bundled, str) or not bundled.strip():
                return jsonify({"error": "Field 'bundled_feed' must be a non-empty string."}), 400
            summary = svc.feed_loader.import_bundled_feed(
                bundled.strip(),
                feed_name=payload.get("name"),
                feed_version=payload.get("version"),
                import_mode=import_mode,
            )
            status_code = 400 if summary.status == "ROLLED_BACK" else 200
            return jsonify(summary.to_dict()), status_code

        if "csv_content" in payload:
            csv_text = payload["csv_content"]
            if not isinstance(csv_text, str) or not csv_text.strip():
                return jsonify({"error": "Field 'csv_content' must be a non-empty string."}), 400
            summary = svc.feed_loader.import_bytes(
                csv_text.encode("utf-8"),
                source_type="csv",
                source_name=str(payload.get("source_name") or "inline_feed.csv"),
                feed_name=payload.get("name"),
                feed_version=payload.get("version"),
                description=payload.get("description"),
                import_mode=import_mode,
            )
            status_code = 400 if summary.status == "ROLLED_BACK" else 200
            return jsonify(summary.to_dict()), status_code

        if "indicators" in payload:
            import json

            raw_bytes = json.dumps(payload).encode("utf-8")
            summary = svc.feed_loader.import_bytes(
                raw_bytes,
                source_type="json",
                source_name=str(payload.get("source_name") or "inline_feed.json"),
                feed_name=payload.get("name"),
                feed_version=payload.get("version"),
                description=payload.get("description"),
                import_mode=import_mode,
            )
            status_code = 400 if summary.status == "ROLLED_BACK" else 200
            return jsonify(summary.to_dict()), status_code

        return jsonify(
            {"error": "Provide 'file' upload, 'bundled_feed', 'csv_content', or JSON feed object with 'indicators'."}
        ), 400

    return jsonify(
        {"error": "Unsupported request format. Upload a .json/.csv file or send JSON payload."}
    ), 400


@ioc_bp.route("/extract", methods=["POST"])
def extract_iocs_endpoint():
    """Extract normalized IOCs from an email, synthetic sample, or existing case_id."""
    try:
        svc = _ioc_service()
        yara_engine = current_app.extensions.get("phishtriage_yara_engine") or YaraEngine()
        rule_engine = current_app.extensions.get("phishtriage_rule_engine") or RuleEngine()
        limits: IngestionLimits = current_app.extensions["phishtriage_ingestion_limits"]
        sample_lib: SampleLibrary = current_app.extensions["phishtriage_sample_library"]
        repo = CaseRepository(get_app_db())

        if request.is_json:
            payload = request.get_json(silent=True)
            if payload is None or not isinstance(payload, dict):
                return jsonify({"error": "JSON request body must be an object."}), 400

            if "case_id" in payload:
                raw_cid = payload["case_id"]
                if isinstance(raw_cid, bool) or not isinstance(raw_cid, int) or raw_cid <= 0:
                    return jsonify({"error": "Field 'case_id' must be a positive integer."}), 400
                result = svc.index_existing_case(raw_cid)
                return jsonify(result), 200

            save_as_case = _parse_bool_arg(payload.get("save_as_case"), default=False)
            priority = str(payload.get("priority") or "MEDIUM")
            title = payload.get("title")
            actor = payload.get("actor")

            if "sample_id" in payload:
                sample_id = payload["sample_id"]
                if not isinstance(sample_id, str) or not sample_id.strip():
                    return jsonify({"error": "Field 'sample_id' must be a non-empty string."}), 400
                ing = IngestionService(
                    repository=repo,
                    sample_library=sample_lib,
                    limits=limits,
                    yara_engine=yara_engine,
                    rule_engine=rule_engine,
                )
                batch = ing.ingest_sample(
                    sample_id.strip(),
                    save_as_case=save_as_case,
                    title=title,
                    priority=priority,
                    actor=actor,
                )
                if not batch.items or batch.items[0].status == "FAILED":
                    return jsonify({"error": "Failed to extract IOCs from sample."}), 400
                item = batch.items[0]
                res = dict(item.ioc_extraction or {})
                res["persisted"] = item.persisted
                res["case_id"] = item.case_id
                res["case_reference"] = item.case_reference
                res["source_name"] = batch.source_name
                ioc_ids = [i["ioc_id"] for i in res.get("indicators") or []]
                feed_map = svc.repository.match_iocs_against_feeds(ioc_ids)
                res["feed_matches"] = {
                    iid: {"status": st, "matches": [m.to_dict() for m in entries]}
                    for iid, (st, entries) in feed_map.items()
                }
                return jsonify(res), 200

            if "raw_email" in payload:
                raw_email = payload["raw_email"]
                if not isinstance(raw_email, str) or not raw_email.strip():
                    return jsonify({"error": "Field 'raw_email' must be a non-empty string."}), 400
                if save_as_case:
                    ing = IngestionService(
                        repository=repo,
                        sample_library=sample_lib,
                        limits=limits,
                        yara_engine=yara_engine,
                        rule_engine=rule_engine,
                    )
                    batch = ing.ingest_raw(
                        raw_email,
                        save_as_case=True,
                        title=title,
                        priority=priority,
                        actor=actor,
                    )
                    if not batch.items or batch.items[0].status == "FAILED":
                        return jsonify({"error": batch.items[0].error if batch.items else "Parse failed."}), 400
                    item = batch.items[0]
                    res = dict(item.ioc_extraction or {})
                    res["persisted"] = item.persisted
                    res["case_id"] = item.case_id
                    res["case_reference"] = item.case_reference
                    ioc_ids = [i["ioc_id"] for i in res.get("indicators") or []]
                    feed_map = svc.repository.match_iocs_against_feeds(ioc_ids)
                    res["feed_matches"] = {
                        iid: {"status": st, "matches": [m.to_dict() for m in entries]}
                        for iid, (st, entries) in feed_map.items()
                    }
                    return jsonify(res), 200

                # Analyze-only mode (does NOT create case relationships)
                parsed = parse_email(raw_email)
                auth_obj = analyze_email_auth(parsed, enable_dns=False)
                url_obj = analyze_email_urls(parsed)
                att_obj = inspect_email_attachments(raw_email.encode("utf-8", errors="replace"))
                yara_rep = yara_engine.scan_email(raw_email, parsed_email=parsed)
                rule_rep = rule_engine.evaluate_email(
                    parsed_email=parsed,
                    auth_result=auth_obj,
                    url_result=url_obj,
                    attachment_result=att_obj,
                    yara_report=yara_rep,
                )
                res = svc.extract_and_optionally_persist(
                    parsed_email=parsed,
                    auth_result=auth_obj,
                    url_result=url_obj,
                    attachment_result=att_obj,
                    yara_report=yara_rep,
                    rule_report=rule_rep,
                    persist=False,
                )
                return jsonify(res), 200

            return jsonify({"error": "Provide 'raw_email', 'sample_id', 'case_id', or uploaded 'file'."}), 400

        if "file" in request.files:
            uploaded = request.files["file"]
            raw_bytes = uploaded.read() if uploaded else b""
            if not raw_bytes:
                return jsonify({"error": "Uploaded file cannot be empty."}), 400
            save_as_case = _parse_bool_arg(request.form.get("save_as_case"), default=False)
            ing = IngestionService(
                repository=repo,
                sample_library=sample_lib,
                limits=limits,
                yara_engine=yara_engine,
                rule_engine=rule_engine,
            )
            batch = ing.ingest_eml(
                raw_bytes,
                filename=uploaded.filename or "upload.eml",
                save_as_case=save_as_case,
                title=request.form.get("title"),
                priority=request.form.get("priority") or "MEDIUM",
                actor=request.form.get("actor"),
            )
            if not batch.items or batch.items[0].status == "FAILED":
                return jsonify({"error": batch.items[0].error if batch.items else "Parse failed."}), 400
            item = batch.items[0]
            res = dict(item.ioc_extraction or {})
            res["persisted"] = item.persisted
            res["case_id"] = item.case_id
            res["case_reference"] = item.case_reference
            ioc_ids = [i["ioc_id"] for i in res.get("indicators") or []]
            feed_map = svc.repository.match_iocs_against_feeds(ioc_ids)
            res["feed_matches"] = {
                iid: {"status": st, "matches": [m.to_dict() for m in entries]}
                for iid, (st, entries) in feed_map.items()
            }
            return jsonify(res), 200

        return jsonify({"error": "Provide JSON payload or uploaded .eml file."}), 400
    except SampleNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except PayloadTooLargeError as exc:
        return jsonify({"error": str(exc)}), 413
    except UnsupportedMediaError as exc:
        return jsonify({"error": str(exc)}), 415
    except (IngestionValidationError, MailboxReadError, EmailParseError) as exc:
        return jsonify({"error": str(exc)}), 400
    except CaseNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404
    except IOCValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.error("Unexpected IOC extraction API error: %s", type(exc).__name__)
        return jsonify({"error": "IOC extraction failed due to an internal error."}), 500


@ioc_bp.route("/index-cases", methods=["POST"])
def index_cases_endpoint():
    """Idempotently index existing stored cases into the Module 10 IOC registry."""
    summary = _ioc_service().index_all_cases()
    return jsonify(summary), 200


@ioc_bp.route("/export", methods=["GET"])
def export_iocs_csv_endpoint():
    """Export filtered, defanged IOC inventory as formula-safe CSV."""
    min_cases_raw = request.args.get("min_cases")
    min_cases = _parse_int_arg("min_cases", 0, minimum=0) if (min_cases_raw and min_cases_raw.strip()) else None
    csv_text = _ioc_service().export_iocs_csv(
        indicator_type=request.args.get("type"),
        classification=request.args.get("classification"),
        feed_matched=_parse_optional_bool_arg("feed_matched"),
        min_cases=min_cases,
        search=request.args.get("q") or request.args.get("search"),
    )
    return Response(
        csv_text,
        status=200,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=phishtriage_iocs.csv"},
    )


@ioc_bp.route("/<ioc_id>", methods=["GET"])
def get_ioc_detail_endpoint(ioc_id: str):
    """Retrieve a single IOC record with occurrences, feed matches, and related cases."""
    svc = _ioc_service()
    record = svc.repository.get_ioc(ioc_id)
    occurrences = svc.repository.get_ioc_occurrences(ioc_id)
    cases = svc.repository.get_ioc_cases(ioc_id, include_archived=True)
    payload = record.to_dict()
    payload["occurrences"] = [o.to_dict() for o in occurrences]
    payload["cases"] = cases
    return jsonify(payload), 200


@ioc_bp.route("/<ioc_id>/cases", methods=["GET"])
def get_ioc_cases_endpoint(ioc_id: str):
    """Retrieve all distinct cases linked to a specific canonical IOC."""
    include_archived = _parse_bool_arg(request.args.get("include_archived"), default=True)
    result = _ioc_service().correlator.correlate_by_ioc(
        ioc_id, include_archived=include_archived
    )
    return jsonify(result), 200
