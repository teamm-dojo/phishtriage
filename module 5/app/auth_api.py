"""REST API Blueprint for PhishTriage Module 05 (Email Authentication)."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, jsonify, request

from app.auth import analyze_email_auth
from app.logger import logger
from app.parser import EmailParseError, parse_email

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


def _parse_bool_flag(value: Any, *, default: bool = False) -> bool:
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
    raise ValueError("Boolean parameter 'enable_dns' must be true or false.")


@auth_bp.route("/analyze", methods=["POST"])
def analyze_auth_endpoint():
    """Analyze SPF, DKIM, DMARC, and alignment for a raw, uploaded, or parsed email."""
    default_dns = bool(current_app.config.get("PHISHTRIAGE_AUTH_ENABLE_DNS", False))
    enable_dns = default_dns

    try:
        if "file" in request.files:
            uploaded = request.files["file"]
            raw_bytes = uploaded.read() if uploaded else b""
            if not raw_bytes or not raw_bytes.strip():
                return jsonify({"error": "Uploaded email file cannot be empty."}), 400
            enable_dns = _parse_bool_flag(
                request.form.get("enable_dns"), default=default_dns
            )
            parsed = parse_email(raw_bytes)
            result = analyze_email_auth(parsed, enable_dns=enable_dns)
            return jsonify(result.to_dict()), 200

        if request.is_json:
            payload = request.get_json(silent=True)
            if payload is None or not isinstance(payload, dict):
                return jsonify({"error": "JSON request body must be an object."}), 400
            enable_dns = _parse_bool_flag(
                payload.get("enable_dns"), default=default_dns
            )
            if "parsed_email" in payload:
                parsed_obj = payload["parsed_email"]
                if not isinstance(parsed_obj, dict):
                    return jsonify({"error": "Field 'parsed_email' must be an object."}), 400
                result = analyze_email_auth(parsed_obj, enable_dns=enable_dns)
                return jsonify(result.to_dict()), 200
            if "raw_email" in payload:
                parsed = parse_email(payload["raw_email"])
                result = analyze_email_auth(parsed, enable_dns=enable_dns)
                return jsonify(result.to_dict()), 200
            return jsonify(
                {"error": "Provide 'raw_email', 'parsed_email', or multipart 'file'."}
            ), 400

        if "raw_email" in request.form:
            enable_dns = _parse_bool_flag(
                request.form.get("enable_dns"), default=default_dns
            )
            parsed = parse_email(request.form["raw_email"])
            result = analyze_email_auth(parsed, enable_dns=enable_dns)
            return jsonify(result.to_dict()), 200

        raw_data = request.get_data()
        if not raw_data or not raw_data.strip():
            return jsonify(
                {
                    "error": "Missing email payload. Provide 'file', JSON 'raw_email'/'parsed_email', or raw RFC 5322 body."
                }
            ), 400

        enable_dns = _parse_bool_flag(
            request.args.get("enable_dns"), default=default_dns
        )
        parsed = parse_email(raw_data)
        result = analyze_email_auth(parsed, enable_dns=enable_dns)
        return jsonify(result.to_dict()), 200

    except EmailParseError as exc:
        logger.warning("Email authentication analysis parse failed: %s", exc)
        return jsonify({"error": str(exc)}), 400
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
