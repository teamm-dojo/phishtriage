import os
from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge
from app.cases import cases_bp
from app.logger import logger
from app.parser import EmailParseError, parse_email
from app.storage import DEFAULT_DB_PATH, DEFAULT_DB_TIMEOUT, init_app as init_storage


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


def create_app(config: dict | None = None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB upload limit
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

    if config:
        app.config.update(config)

    # Ensure default page size never exceeds max page size
    if app.config["PHISHTRIAGE_DEFAULT_PAGE_SIZE"] > app.config["PHISHTRIAGE_MAX_PAGE_SIZE"]:
        app.config["PHISHTRIAGE_DEFAULT_PAGE_SIZE"] = app.config["PHISHTRIAGE_MAX_PAGE_SIZE"]

    init_storage(app)
    app.register_blueprint(cases_bp)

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
