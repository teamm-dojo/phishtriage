import os
from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge
from app.attachments_api import attachments_bp
from app.auth_api import auth_bp
from app.cases import cases_bp
from app.detection import (
    DEFAULT_MAX_ATTACHMENTS,
    DEFAULT_MAX_EVALUATION_SECONDS,
    DEFAULT_MAX_EVIDENCE_BYTES,
    DEFAULT_MAX_EVIDENCE_LENGTH,
    DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_MAX_OFFSETS_PER_STRING,
    DEFAULT_MAX_STRINGS_PER_MATCH,
    DEFAULT_SCAN_TIMEOUT_SECONDS,
    DEFAULT_TOTAL_BUDGET_SECONDS,
    RuleConfig,
    RuleEngine,
    YaraConfig,
    YaraEngine,
    default_detection_rules_dir,
    default_rules_dir,
)
from app.ingestion import (
    DEFAULT_MAX_FILENAME_LENGTH,
    DEFAULT_MAX_MBOX_MESSAGES,
    DEFAULT_MAX_MESSAGE_MB,
    DEFAULT_MAX_UPLOAD_MB,
    ImapConfig,
    ImapPoller,
    IngestionLimits,
    SampleLibrary,
    default_samples_dir,
)
from app.ingestion_api import ingestion_bp, samples_bp
from app.ioc import (
    DEFAULT_MAX_FEED_FILE_BYTES,
    DEFAULT_MAX_FEED_RECORDS,
    default_feeds_dir,
)
from app.ioc_api import ioc_bp
from app.logger import logger
from app.parser import EmailParseError, parse_email
from app.escalation_api import escalation_bp
from app.routes import reporting_bp
from app.rules_api import rules_bp
from app.scoring_api import scoring_bp
from app.storage import DEFAULT_DB_PATH, DEFAULT_DB_TIMEOUT, init_app as init_storage
from app.urls_api import urls_bp
from app.yara_api import yara_bp


def _extract_raw_email_from_request() -> bytes | str | None:
    """Extract raw email payload from multipart file upload, form field, JSON, or raw body."""
    if "file" in request.files:
        uploaded = request.files["file"]
        if uploaded and uploaded.filename:
            return uploaded.read()
        data = uploaded.read() if uploaded else b""
        if data:
            return data

    if "raw_email" in request.form:
        raw_text = request.form["raw_email"]
        if raw_text and raw_text.strip():
            return raw_text
        return raw_text

    if request.is_json:
        payload = request.get_json(silent=True) or {}
        if isinstance(payload, dict) and "raw_email" in payload:
            return payload["raw_email"]
        return None

    raw_data = request.get_data()
    return raw_data if raw_data else None


def _parse_int_env(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return value if value >= minimum else default


def _parse_float_env(name: str, default: float, *, minimum: float = 0.1) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw.strip())
    except ValueError:
        return default
    return value if value >= minimum else default


def _parse_bool_env(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_positive_int_setting(value, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a positive integer.")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a positive integer.") from exc
    if parsed <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    return parsed


def create_app(config: dict | None = None):
    app = Flask(__name__)
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
    app.config["PHISHTRIAGE_MAX_UPLOAD_MB"] = _parse_int_env(
        "PHISHTRIAGE_MAX_UPLOAD_MB", DEFAULT_MAX_UPLOAD_MB
    )
    app.config["PHISHTRIAGE_MAX_MBOX_MESSAGES"] = _parse_int_env(
        "PHISHTRIAGE_MAX_MBOX_MESSAGES", DEFAULT_MAX_MBOX_MESSAGES
    )
    app.config["PHISHTRIAGE_MAX_MESSAGE_MB"] = _parse_int_env(
        "PHISHTRIAGE_MAX_MESSAGE_MB", DEFAULT_MAX_MESSAGE_MB
    )
    app.config["PHISHTRIAGE_MAX_FILENAME_LENGTH"] = _parse_int_env(
        "PHISHTRIAGE_MAX_FILENAME_LENGTH", DEFAULT_MAX_FILENAME_LENGTH
    )
    app.config["PHISHTRIAGE_SAMPLES_DIR"] = os.getenv(
        "PHISHTRIAGE_SAMPLES_DIR", str(default_samples_dir())
    )
    app.config["PHISHTRIAGE_DB_PATH"] = os.getenv("PHISHTRIAGE_DB_PATH", DEFAULT_DB_PATH)
    app.config["PHISHTRIAGE_DB_TIMEOUT"] = _parse_float_env(
        "PHISHTRIAGE_DB_TIMEOUT", DEFAULT_DB_TIMEOUT
    )
    app.config["PHISHTRIAGE_DEFAULT_PAGE_SIZE"] = _parse_int_env(
        "PHISHTRIAGE_DEFAULT_PAGE_SIZE", 20
    )
    app.config["PHISHTRIAGE_MAX_PAGE_SIZE"] = _parse_int_env(
        "PHISHTRIAGE_MAX_PAGE_SIZE", 100
    )
    app.config["PHISHTRIAGE_AUTH_ENABLE_DNS"] = _parse_bool_env(
        "PHISHTRIAGE_AUTH_ENABLE_DNS", False
    )
    app.config["PHISHTRIAGE_YARA_RULES_DIR"] = os.getenv(
        "PHISHTRIAGE_YARA_RULES_DIR", str(default_rules_dir())
    )
    app.config["PHISHTRIAGE_YARA_SCAN_TIMEOUT"] = _parse_int_env(
        "PHISHTRIAGE_YARA_SCAN_TIMEOUT", DEFAULT_SCAN_TIMEOUT_SECONDS
    )
    app.config["PHISHTRIAGE_YARA_MAX_INPUT_BYTES"] = _parse_int_env(
        "PHISHTRIAGE_YARA_MAX_INPUT_BYTES", DEFAULT_MAX_INPUT_BYTES
    )
    app.config["PHISHTRIAGE_YARA_MAX_ATTACHMENTS"] = _parse_int_env(
        "PHISHTRIAGE_YARA_MAX_ATTACHMENTS", DEFAULT_MAX_ATTACHMENTS
    )
    app.config["PHISHTRIAGE_YARA_TOTAL_BUDGET_SECONDS"] = _parse_float_env(
        "PHISHTRIAGE_YARA_TOTAL_BUDGET_SECONDS", DEFAULT_TOTAL_BUDGET_SECONDS
    )
    app.config["PHISHTRIAGE_YARA_MAX_EVIDENCE_BYTES"] = _parse_int_env(
        "PHISHTRIAGE_YARA_MAX_EVIDENCE_BYTES", DEFAULT_MAX_EVIDENCE_BYTES
    )
    app.config["PHISHTRIAGE_YARA_MAX_STRINGS_PER_MATCH"] = _parse_int_env(
        "PHISHTRIAGE_YARA_MAX_STRINGS_PER_MATCH", DEFAULT_MAX_STRINGS_PER_MATCH
    )
    app.config["PHISHTRIAGE_YARA_MAX_OFFSETS_PER_STRING"] = _parse_int_env(
        "PHISHTRIAGE_YARA_MAX_OFFSETS_PER_STRING", DEFAULT_MAX_OFFSETS_PER_STRING
    )
    app.config["PHISHTRIAGE_RULES_DIR"] = os.getenv(
        "PHISHTRIAGE_RULES_DIR", str(default_detection_rules_dir())
    )
    app.config["PHISHTRIAGE_RULES_MAX_EVAL_SECONDS"] = _parse_float_env(
        "PHISHTRIAGE_RULES_MAX_EVAL_SECONDS", DEFAULT_MAX_EVALUATION_SECONDS
    )
    app.config["PHISHTRIAGE_RULES_MAX_EVIDENCE_LEN"] = _parse_int_env(
        "PHISHTRIAGE_RULES_MAX_EVIDENCE_LEN", DEFAULT_MAX_EVIDENCE_LENGTH
    )
    app.config["PHISHTRIAGE_FEEDS_DIR"] = os.getenv(
        "PHISHTRIAGE_FEEDS_DIR", str(default_feeds_dir())
    )
    app.config["PHISHTRIAGE_FEED_MAX_BYTES"] = _parse_int_env(
        "PHISHTRIAGE_FEED_MAX_BYTES", DEFAULT_MAX_FEED_FILE_BYTES
    )
    app.config["PHISHTRIAGE_FEED_MAX_RECORDS"] = _parse_int_env(
        "PHISHTRIAGE_FEED_MAX_RECORDS", DEFAULT_MAX_FEED_RECORDS
    )
    app.config["PHISHTRIAGE_IMAP_ENABLED"] = _parse_bool_env(
        "PHISHTRIAGE_IMAP_ENABLED", False
    )
    app.config["PHISHTRIAGE_IMAP_HOST"] = os.getenv(
        "PHISHTRIAGE_IMAP_HOST", "imap.gmail.com"
    )
    app.config["PHISHTRIAGE_IMAP_PORT"] = _parse_int_env(
        "PHISHTRIAGE_IMAP_PORT", 993
    )
    app.config["PHISHTRIAGE_IMAP_USERNAME"] = os.getenv(
        "PHISHTRIAGE_IMAP_USERNAME", ""
    )
    app.config["PHISHTRIAGE_IMAP_APP_PASSWORD"] = os.getenv(
        "PHISHTRIAGE_IMAP_APP_PASSWORD", ""
    )
    app.config["PHISHTRIAGE_IMAP_MAILBOX"] = os.getenv(
        "PHISHTRIAGE_IMAP_MAILBOX", "INBOX"
    )
    app.config["PHISHTRIAGE_IMAP_SEARCH"] = os.getenv(
        "PHISHTRIAGE_IMAP_SEARCH", "UNSEEN"
    )
    app.config["PHISHTRIAGE_IMAP_POLL_SECONDS"] = _parse_int_env(
        "PHISHTRIAGE_IMAP_POLL_SECONDS", 60, minimum=15
    )
    app.config["PHISHTRIAGE_IMAP_MAX_MESSAGES"] = _parse_int_env(
        "PHISHTRIAGE_IMAP_MAX_MESSAGES", 10
    )
    app.config["PHISHTRIAGE_IMAP_PRIORITY"] = os.getenv(
        "PHISHTRIAGE_IMAP_PRIORITY", "MEDIUM"
    )

    if config:
        app.config.update(config)

    # Validate Module 04 ingestion limits strictly (reject invalid or negative overrides)
    max_upload_mb = _parse_positive_int_setting(
        app.config["PHISHTRIAGE_MAX_UPLOAD_MB"], "PHISHTRIAGE_MAX_UPLOAD_MB"
    )
    max_mbox_messages = _parse_positive_int_setting(
        app.config["PHISHTRIAGE_MAX_MBOX_MESSAGES"], "PHISHTRIAGE_MAX_MBOX_MESSAGES"
    )
    max_message_mb = _parse_positive_int_setting(
        app.config["PHISHTRIAGE_MAX_MESSAGE_MB"], "PHISHTRIAGE_MAX_MESSAGE_MB"
    )
    max_filename_length = _parse_positive_int_setting(
        app.config["PHISHTRIAGE_MAX_FILENAME_LENGTH"], "PHISHTRIAGE_MAX_FILENAME_LENGTH"
    )

    app.config["PHISHTRIAGE_MAX_UPLOAD_MB"] = max_upload_mb
    app.config["PHISHTRIAGE_MAX_MBOX_MESSAGES"] = max_mbox_messages
    app.config["PHISHTRIAGE_MAX_MESSAGE_MB"] = max_message_mb
    app.config["PHISHTRIAGE_MAX_FILENAME_LENGTH"] = max_filename_length

    # Honor explicit MAX_CONTENT_LENGTH override if provided in config
    if not config or "MAX_CONTENT_LENGTH" not in config:
        app.config["MAX_CONTENT_LENGTH"] = max_upload_mb * 1024 * 1024

    # Ensure default page size never exceeds max page size
    if app.config["PHISHTRIAGE_DEFAULT_PAGE_SIZE"] > app.config["PHISHTRIAGE_MAX_PAGE_SIZE"]:
        app.config["PHISHTRIAGE_DEFAULT_PAGE_SIZE"] = app.config["PHISHTRIAGE_MAX_PAGE_SIZE"]

    app.extensions["phishtriage_ingestion_limits"] = IngestionLimits(
        max_upload_bytes=int(app.config["MAX_CONTENT_LENGTH"]),
        max_mbox_messages=max_mbox_messages,
        max_message_bytes=max_message_mb * 1024 * 1024,
        max_filename_length=max_filename_length,
    )
    app.extensions["phishtriage_sample_library"] = SampleLibrary(
        app.config["PHISHTRIAGE_SAMPLES_DIR"]
    )
    yara_config = YaraConfig(
        rules_dir=str(app.config["PHISHTRIAGE_YARA_RULES_DIR"]),
        scan_timeout_seconds=_parse_positive_int_setting(
            app.config["PHISHTRIAGE_YARA_SCAN_TIMEOUT"], "PHISHTRIAGE_YARA_SCAN_TIMEOUT"
        ),
        max_input_bytes=_parse_positive_int_setting(
            app.config["PHISHTRIAGE_YARA_MAX_INPUT_BYTES"], "PHISHTRIAGE_YARA_MAX_INPUT_BYTES"
        ),
        max_attachments=_parse_positive_int_setting(
            app.config["PHISHTRIAGE_YARA_MAX_ATTACHMENTS"], "PHISHTRIAGE_YARA_MAX_ATTACHMENTS"
        ),
        total_budget_seconds=float(app.config["PHISHTRIAGE_YARA_TOTAL_BUDGET_SECONDS"]),
        max_evidence_bytes=_parse_positive_int_setting(
            app.config["PHISHTRIAGE_YARA_MAX_EVIDENCE_BYTES"], "PHISHTRIAGE_YARA_MAX_EVIDENCE_BYTES"
        ),
        max_strings_per_match=_parse_positive_int_setting(
            app.config["PHISHTRIAGE_YARA_MAX_STRINGS_PER_MATCH"], "PHISHTRIAGE_YARA_MAX_STRINGS_PER_MATCH"
        ),
        max_offsets_per_string=_parse_positive_int_setting(
            app.config["PHISHTRIAGE_YARA_MAX_OFFSETS_PER_STRING"], "PHISHTRIAGE_YARA_MAX_OFFSETS_PER_STRING"
        ),
    )
    app.extensions["phishtriage_yara_engine"] = YaraEngine(config=yara_config)
    rule_config = RuleConfig(
        rules_dir=str(app.config["PHISHTRIAGE_RULES_DIR"]),
        max_evaluation_seconds=float(app.config["PHISHTRIAGE_RULES_MAX_EVAL_SECONDS"]),
        max_evidence_length=_parse_positive_int_setting(
            app.config["PHISHTRIAGE_RULES_MAX_EVIDENCE_LEN"],
            "PHISHTRIAGE_RULES_MAX_EVIDENCE_LEN",
        ),
    )
    app.extensions["phishtriage_rule_engine"] = RuleEngine(config=rule_config)

    imap_config = ImapConfig(
        enabled=bool(app.config["PHISHTRIAGE_IMAP_ENABLED"]),
        host=str(app.config["PHISHTRIAGE_IMAP_HOST"]),
        port=int(app.config["PHISHTRIAGE_IMAP_PORT"]),
        username=str(app.config["PHISHTRIAGE_IMAP_USERNAME"]),
        app_password=str(app.config["PHISHTRIAGE_IMAP_APP_PASSWORD"]),
        mailbox=str(app.config["PHISHTRIAGE_IMAP_MAILBOX"]),
        search_criteria=str(app.config["PHISHTRIAGE_IMAP_SEARCH"]),
        readonly=True,
        poll_interval_seconds=int(app.config["PHISHTRIAGE_IMAP_POLL_SECONDS"]),
        max_messages_per_poll=int(app.config["PHISHTRIAGE_IMAP_MAX_MESSAGES"]),
        default_priority=str(app.config["PHISHTRIAGE_IMAP_PRIORITY"]),
        skip_duplicates=True,
    )
    imap_poller = ImapPoller(app, imap_config)
    app.extensions["phishtriage_imap_poller"] = imap_poller
    if imap_config.enabled and imap_config.is_configured and not app.config.get("TESTING"):
        imap_poller.start()

    init_storage(app)
    app.register_blueprint(cases_bp)
    app.register_blueprint(ingestion_bp)
    app.register_blueprint(samples_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(urls_bp)
    app.register_blueprint(attachments_bp)
    app.register_blueprint(yara_bp)
    app.register_blueprint(rules_bp)
    app.register_blueprint(ioc_bp)
    app.register_blueprint(scoring_bp)
    app.register_blueprint(escalation_bp)
    app.register_blueprint(reporting_bp)

    @app.errorhandler(RequestEntityTooLarge)
    def handle_payload_too_large(_exc):
        if request.path.startswith("/api/") or request.path == "/parse":
            return jsonify({"error": "Request payload exceeds the 16 MB limit."}), 413
        return render_template(
            'workbench.html',
            result=None,
            error="Uploaded payload exceeds the 16 MB limit.",
            raw_email="",
        ), 413

    @app.errorhandler(404)
    def handle_not_found(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Resource not found."}), 404
        return "Not Found", 404

    @app.errorhandler(500)
    def handle_internal_error(exc):
        logger.error("Unhandled server error: %s", type(exc).__name__)
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error."}), 500
        return "Internal Server Error", 500

    @app.route('/', methods=['GET', 'POST'])
    @app.route('/landing', methods=['GET'])
    def index():
        if request.method == 'POST':
            return workbench()
        return render_template('landing.html')

    @app.route('/workbench', methods=['GET', 'POST'])
    def workbench():
        if request.method == 'GET':
            return render_template('workbench.html', result=None, error=None, raw_email="")

        raw_email = _extract_raw_email_from_request()
        raw_text_preview = raw_email if isinstance(raw_email, str) else ""
        if raw_email is None:
            return render_template(
                'workbench.html',
                result=None,
                error="Please upload an .eml file or paste raw email content.",
                raw_email="",
            ), 400

        try:
            parsed = parse_email(raw_email)
        except EmailParseError as exc:
            logger.warning("Web form email parse failed: %s", exc)
            return render_template(
                'workbench.html',
                result=None,
                error=str(exc),
                raw_email=raw_text_preview,
            ), 400

        return render_template(
            'workbench.html',
            result=parsed.to_dict(),
            error=None,
            raw_email=raw_text_preview,
        ), 200

    @app.route('/ingestion', methods=['GET'])
    def ingestion_page():
        return render_template('ingestion.html')

    @app.route('/auth', methods=['GET'])
    def auth_page():
        return render_template('auth.html')

    @app.route('/urls', methods=['GET'])
    def urls_page():
        return render_template('urls.html')

    @app.route('/attachments', methods=['GET'])
    def attachments_page():
        return render_template('attachments.html')

    @app.route('/yara', methods=['GET'])
    def yara_page():
        return render_template('yara.html')

    @app.route('/rules', methods=['GET'])
    def rules_page():
        return render_template('rules.html')

    @app.route('/iocs', methods=['GET'])
    def iocs_page():
        return render_template('ioc.html')

    @app.route('/scoring', methods=['GET'])
    def scoring_page():
        return render_template('scoring.html')

    @app.route('/escalation', methods=['GET'])
    def escalation_page():
        return render_template('escalation.html')

    @app.route('/cases', methods=['GET'])
    def cases_page():
        return render_template('cases.html')

    @app.route('/health', methods=['GET'])
    def health_check():
        logger.info("Health check endpoint accessed successfully.")
        return jsonify({
            "status": "healthy",
            "message": "PhishTriage backend is running smoothly"
        }), 200

    @app.route('/parse', methods=['POST'])
    def parse_email_endpoint():
        raw_email = _extract_raw_email_from_request()
        if raw_email is None:
            return jsonify({
                "error": "Missing email payload. Provide 'file' upload, JSON 'raw_email', or raw RFC 5322 body."
            }), 400

        try:
            parsed = parse_email(raw_email)
        except EmailParseError as exc:
            logger.warning("Failed to parse email payload: %s", exc)
            return jsonify({"error": str(exc)}), 400

        return jsonify(parsed.to_dict()), 200

    return app
