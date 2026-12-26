"""REST API Blueprints for PhishTriage ingestion and synthetic samples (Module 04)."""

from __future__ import annotations

import re
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from app.ingestion import (
    ImapConfig,
    ImapConnectionError,
    ImapConnector,
    ImapPoller,
    IngestionLimits,
    IngestionService,
    MailboxReadError,
    PayloadTooLargeError,
    SampleLibrary,
    SampleLibraryError,
    SampleNotFoundError,
    UnsupportedMediaError,
    ValidationError,
)
from app.logger import logger
from app.storage import CaseRepository, get_app_db

ingestion_bp = Blueprint("ingestion", __name__, url_prefix="/api/ingestion")
samples_bp = Blueprint("samples", __name__, url_prefix="/api/samples")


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
    raise ValidationError("Boolean parameter must be true or false.")


def _parse_optional_positive_int(value: Any, *, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValidationError(f"{field_name} must be a positive integer.")
    if isinstance(value, int):
        if value <= 0:
            raise ValidationError(f"{field_name} must be a positive integer.")
        return value
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        if not cleaned.isdigit() or int(cleaned) <= 0:
            raise ValidationError(f"{field_name} must be a positive integer.")
        return int(cleaned)
    raise ValidationError(f"{field_name} must be a positive integer.")


def _get_json_object(*, required: bool = False) -> dict[str, Any]:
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


def _build_service() -> IngestionService:
    limits: IngestionLimits = current_app.extensions["phishtriage_ingestion_limits"]
    sample_lib: SampleLibrary = current_app.extensions["phishtriage_sample_library"]
    yara_engine = current_app.extensions.get("phishtriage_yara_engine")
    rule_engine = current_app.extensions.get("phishtriage_rule_engine")
    repo = CaseRepository(get_app_db())
    return IngestionService(
        repository=repo,
        sample_library=sample_lib,
        limits=limits,
        yara_engine=yara_engine,
        rule_engine=rule_engine,
    )


def _register_error_handlers(bp: Blueprint) -> None:
    @bp.errorhandler(ValidationError)
    def _handle_validation(exc: ValidationError):
        return jsonify({"error": str(exc)}), 400

    @bp.errorhandler(MailboxReadError)
    def _handle_mailbox(exc: MailboxReadError):
        return jsonify({"error": str(exc)}), 400

    @bp.errorhandler(SampleNotFoundError)
    def _handle_sample_not_found(exc: SampleNotFoundError):
        return jsonify({"error": str(exc)}), 404

    @bp.errorhandler(PayloadTooLargeError)
    def _handle_too_large(exc: PayloadTooLargeError):
        return jsonify({"error": str(exc)}), 413

    @bp.errorhandler(UnsupportedMediaError)
    def _handle_unsupported(exc: UnsupportedMediaError):
        return jsonify({"error": str(exc)}), 415

    @bp.errorhandler(SampleLibraryError)
    def _handle_sample_library(exc: SampleLibraryError):
        logger.error("Sample library error: %s", type(exc).__name__)
        return jsonify({"error": "Sample library is unavailable or misconfigured."}), 500

    @bp.errorhandler(ImapConnectionError)
    def _handle_imap_error(exc: ImapConnectionError):
        logger.warning("IMAP connector error: %s", str(exc))
        return jsonify({"error": str(exc)}), 502


_register_error_handlers(ingestion_bp)
_register_error_handlers(samples_bp)


# ----------------------------------------------------------------------
# Ingestion Endpoints (/api/ingestion/*)
# ----------------------------------------------------------------------


_RAW_FILENAME_RE = re.compile(r'filename="([^"]*)"')


def _get_uploaded_filename(uploaded) -> str:
    """Prefer the raw multipart Content-Disposition filename so traversal is rejected."""
    if not uploaded:
        return ""
    cd_header = uploaded.headers.get("Content-Disposition", "") if getattr(uploaded, "headers", None) else ""
    match = _RAW_FILENAME_RE.search(cd_header)
    if match:
        return match.group(1)
    return uploaded.filename or ""


@ingestion_bp.route("/eml", methods=["POST"])
def ingest_eml_endpoint():
    """Ingest a single uploaded ``.eml`` file with optional case persistence."""
    if "file" not in request.files:
        raise ValidationError("Missing 'file' field in multipart upload.")

    uploaded = request.files["file"]
    filename = _get_uploaded_filename(uploaded)
    raw_bytes = uploaded.read() if uploaded else b""

    save_as_case = _parse_bool(request.form.get("save_as_case"), default=False)
    skip_duplicates = _parse_bool(request.form.get("skip_duplicates"), default=False)
    title = request.form.get("title")
    priority = request.form.get("priority") or "MEDIUM"
    actor = request.form.get("actor")

    result = _build_service().ingest_eml(
        raw_bytes,
        filename=filename,
        save_as_case=save_as_case,
        title=title,
        priority=priority,
        actor=actor,
        skip_duplicates=skip_duplicates,
    )
    status_code = 200 if result.success else 400
    return jsonify(result.to_dict()), status_code


@ingestion_bp.route("/mbox", methods=["POST"])
def ingest_mbox_endpoint():
    """Ingest a Thunderbird-compatible ``.mbox`` mailbox as a bounded batch."""
    if "file" not in request.files:
        raise ValidationError("Missing 'file' field in multipart upload.")

    uploaded = request.files["file"]
    filename = _get_uploaded_filename(uploaded)
    save_as_case = _parse_bool(request.form.get("save_as_case"), default=False)
    skip_duplicates = _parse_bool(request.form.get("skip_duplicates"), default=False)
    priority = request.form.get("priority") or "MEDIUM"
    actor = request.form.get("actor")
    max_messages = _parse_optional_positive_int(
        request.form.get("max_messages"), field_name="max_messages"
    )

    result = _build_service().ingest_mbox(
        uploaded.stream,
        filename=filename,
        save_as_case=save_as_case,
        priority=priority,
        actor=actor,
        max_messages=max_messages,
        skip_duplicates=skip_duplicates,
    )
    status_code = 200 if result.success or result.processed_count > 0 else 400
    return jsonify(result.to_dict()), status_code


@ingestion_bp.route("/raw", methods=["POST"])
def ingest_raw_endpoint():
    """Ingest raw RFC 5322 email text via JSON, form field, or raw request body."""
    title: str | None = None
    priority = "MEDIUM"
    actor: str | None = None
    save_as_case = False
    skip_duplicates = False

    if request.is_json:
        payload = _get_json_object(required=True)
        raw_email = payload.get("raw_email")
        if raw_email is None:
            raise ValidationError("Field 'raw_email' is required.")
        save_as_case = _parse_bool(payload.get("save_as_case"), default=False)
        skip_duplicates = _parse_bool(payload.get("skip_duplicates"), default=False)
        title = payload.get("title")
        if payload.get("priority") is not None:
            priority = payload["priority"]
        actor = payload.get("actor")
    elif "raw_email" in request.form:
        raw_email = request.form["raw_email"]
        save_as_case = _parse_bool(request.form.get("save_as_case"), default=False)
        skip_duplicates = _parse_bool(request.form.get("skip_duplicates"), default=False)
        title = request.form.get("title")
        priority = request.form.get("priority") or "MEDIUM"
        actor = request.form.get("actor")
    else:
        raw_email = request.get_data()
        save_as_case = _parse_bool(request.args.get("save_as_case"), default=False)
        skip_duplicates = _parse_bool(request.args.get("skip_duplicates"), default=False)
        priority = request.args.get("priority") or "MEDIUM"
        actor = request.args.get("actor")

    result = _build_service().ingest_raw(
        raw_email,
        save_as_case=save_as_case,
        title=title,
        priority=priority,
        actor=actor,
        skip_duplicates=skip_duplicates,
    )
    status_code = 200 if result.success else 400
    return jsonify(result.to_dict()), status_code


# ----------------------------------------------------------------------
# Synthetic Sample Library Endpoints (/api/samples/*)
# ----------------------------------------------------------------------


@samples_bp.route("", methods=["GET"])
def list_samples_endpoint():
    """List allowlisted synthetic email and mailbox samples."""
    sample_lib: SampleLibrary = current_app.extensions["phishtriage_sample_library"]
    category = request.args.get("category")
    items = sample_lib.list_samples(category=category)
    return jsonify({"items": [s.to_dict() for s in items], "total": len(items)}), 200


@samples_bp.route("/<sample_id>", methods=["GET"])
def get_sample_endpoint(sample_id: str):
    """Retrieve metadata for a single allowlisted synthetic sample."""
    sample_lib: SampleLibrary = current_app.extensions["phishtriage_sample_library"]
    descriptor = sample_lib.get_sample(sample_id)
    return jsonify(descriptor.to_dict()), 200


@samples_bp.route("/<sample_id>/ingest", methods=["POST"])
def ingest_sample_endpoint(sample_id: str):
    """Ingest a server-side synthetic sample through Module 02 (+ optional Module 03)."""
    payload = _get_json_object(required=False)
    save_as_case = _parse_bool(
        payload.get("save_as_case", request.args.get("save_as_case")),
        default=False,
    )
    skip_duplicates = _parse_bool(
        payload.get("skip_duplicates", request.args.get("skip_duplicates")),
        default=False,
    )
    title = payload.get("title")
    priority = payload.get("priority") or "MEDIUM"
    actor = payload.get("actor")
    max_messages = _parse_optional_positive_int(
        payload.get("max_messages", request.args.get("max_messages")),
        field_name="max_messages",
    )

    result = _build_service().ingest_sample(
        sample_id,
        save_as_case=save_as_case,
        title=title,
        priority=priority,
        actor=actor,
        max_messages=max_messages,
        skip_duplicates=skip_duplicates,
    )
    status_code = 200 if result.success or result.processed_count > 0 else 400
    return jsonify(result.to_dict()), status_code


# ----------------------------------------------------------------------
# Gmail / RFC 3501 IMAP Live Sync Endpoints (/api/ingestion/imap/*)
# ----------------------------------------------------------------------


def _get_imap_poller() -> ImapPoller:
    poller = current_app.extensions.get("phishtriage_imap_poller")
    if poller is None:
        poller = ImapPoller(current_app._get_current_object(), ImapConfig())
        current_app.extensions["phishtriage_imap_poller"] = poller
    return poller


def _build_override_imap_config(base: ImapConfig, payload: dict[str, Any]) -> ImapConfig:
    if not payload:
        return base
    return ImapConfig(
        enabled=base.enabled,
        host=str(payload["host"]) if payload.get("host") is not None else base.host,
        port=payload["port"] if payload.get("port") is not None else base.port,
        username=(
            str(payload["username"])
            if payload.get("username") is not None
            else base.username
        ),
        app_password=(
            str(payload["app_password"])
            if payload.get("app_password") is not None
            else base.app_password
        ),
        mailbox=(
            str(payload["mailbox"])
            if payload.get("mailbox") is not None
            else base.mailbox
        ),
        search_criteria=(
            str(payload["search_criteria"])
            if payload.get("search_criteria") is not None
            else base.search_criteria
        ),
        readonly=True,
        poll_interval_seconds=(
            payload["poll_interval_seconds"]
            if payload.get("poll_interval_seconds") is not None
            else base.poll_interval_seconds
        ),
        max_messages_per_poll=(
            payload["max_messages_per_poll"]
            if payload.get("max_messages_per_poll") is not None
            else base.max_messages_per_poll
        ),
        default_priority=(
            str(payload["default_priority"])
            if payload.get("default_priority") is not None
            else base.default_priority
        ),
        skip_duplicates=(
            _parse_bool(payload["skip_duplicates"], default=base.skip_duplicates)
            if "skip_duplicates" in payload
            else base.skip_duplicates
        ),
    )


@ingestion_bp.route("/imap/status", methods=["GET"])
def imap_status_endpoint():
    """Return non-secret Gmail IMAP configuration and background poller metrics."""
    poller = _get_imap_poller()
    return jsonify(poller.get_status()), 200


@ingestion_bp.route("/imap/test", methods=["POST"])
def imap_test_endpoint():
    """Test read-only IMAP over TLS connectivity using configured or supplied credentials."""
    poller = _get_imap_poller()
    payload = _get_json_object(required=False)
    cfg = _build_override_imap_config(poller.config, payload)
    connector = ImapConnector(
        cfg,
        limits=current_app.extensions.get("phishtriage_ingestion_limits"),
        client_factory=poller._client_factory,
    )
    result = connector.test_connection()
    return jsonify(result), 200


@ingestion_bp.route("/imap/sync", methods=["POST"])
def imap_sync_endpoint():
    """Fetch unread Gmail IMAP messages read-only and run full PhishTriage triage."""
    poller = _get_imap_poller()
    payload = _get_json_object(required=False)

    override_cfg = _build_override_imap_config(poller.config, payload) if payload else None
    save_as_case = _parse_bool(payload.get("save_as_case"), default=True)
    skip_duplicates = (
        _parse_bool(payload.get("skip_duplicates"), default=True)
        if "skip_duplicates" in payload
        else None
    )
    max_messages = _parse_optional_positive_int(
        payload.get("max_messages"), field_name="max_messages"
    )
    priority = payload.get("priority")
    actor = payload.get("actor") or "gmail-imap-manual"

    outcome = poller.sync_now(
        override_config=override_cfg,
        save_as_case=save_as_case,
        skip_duplicates=skip_duplicates,
        max_messages=max_messages,
        priority=priority,
        actor=actor,
    )
    return jsonify(outcome), 200


@ingestion_bp.route("/imap/poller", methods=["POST"])
def imap_poller_control_endpoint():
    """Start, stop, or reconfigure the runtime Gmail IMAP auto-poller (in memory)."""
    poller = _get_imap_poller()
    payload = _get_json_object(required=True)
    action = str(payload.get("action") or "").strip().lower()
    if action not in {"start", "stop", "configure"}:
        raise ValidationError("Field 'action' must be one of: start, stop, configure.")

    poller.update_config(
        host=payload.get("host"),
        port=payload.get("port"),
        username=payload.get("username"),
        app_password=payload.get("app_password"),
        mailbox=payload.get("mailbox"),
        search_criteria=payload.get("search_criteria"),
        poll_interval_seconds=payload.get("poll_interval_seconds"),
        max_messages_per_poll=payload.get("max_messages_per_poll"),
        default_priority=payload.get("default_priority"),
        skip_duplicates=(
            _parse_bool(payload.get("skip_duplicates"), default=True)
            if "skip_duplicates" in payload
            else None
        ),
    )

    if action == "start":
        poller.start()
    elif action == "stop":
        poller.stop()

    return jsonify(poller.get_status()), 200
