"""REST API Blueprint for PhishTriage Module 08 (Native YARA Detection Engine).

Security guarantees:
- Offline, in-memory scanning only (no execution, no disk writes, no URL fetching).
- Read-only rule inventory — no rule uploads, arbitrary rules, or filesystem paths.
- Bounded evidence and sanitized errors without stack traces.
"""

from __future__ import annotations

import base64
import binascii

from flask import Blueprint, current_app, jsonify, request

from app.detection import (
    SCAN_TARGETS,
    YaraEngine,
    YaraValidationError,
)
from app.logger import logger
from app.parser import EmailParseError, parse_email

yara_bp = Blueprint("yara", __name__, url_prefix="/api/yara")

_FORBIDDEN_FIELDS = frozenset({"rule", "rules", "rule_source", "rules_dir", "rule_path", "include"})


def _get_engine() -> YaraEngine:
    engine = current_app.extensions.get("phishtriage_yara_engine")
    if isinstance(engine, YaraEngine):
        return engine
    return YaraEngine()


def _parse_base64_payload(encoded: str) -> bytes:
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise YaraValidationError("Field 'content_base64' must be valid base64.") from exc


@yara_bp.route("/rules", methods=["GET"])
def get_yara_rules_endpoint():
    """Return the structured inventory of compiled bundled YARA rules."""
    inventory = _get_engine().get_rule_inventory()
    return jsonify(inventory.to_dict()), 200


@yara_bp.route("/scan", methods=["POST"])
def scan_yara_endpoint():
    """Run an offline, in-memory YARA scan against an email or attachment payload."""
    engine = _get_engine()

    try:
        # Reject unsupported arbitrary rule execution / filesystem parameters
        for key in request.form.keys():
            if key in _FORBIDDEN_FIELDS:
                return jsonify({"error": f"Parameter '{key}' is not permitted."}), 400
        for key in request.args.keys():
            if key in _FORBIDDEN_FIELDS:
                return jsonify({"error": f"Parameter '{key}' is not permitted."}), 400

        if "attachment" in request.files:
            uploaded = request.files["attachment"]
            raw_bytes = uploaded.read() if uploaded else b""
            if not raw_bytes:
                return jsonify({"error": "Uploaded attachment cannot be empty."}), 400
            filename = (uploaded.filename or request.form.get("filename") or None)
            target_result = engine.scan_attachment(raw_bytes, filename=filename)
            report = engine.build_report(targets=[target_result])
            return jsonify(report.to_dict()), 200

        if "file" in request.files:
            uploaded = request.files["file"]
            raw_bytes = uploaded.read() if uploaded else b""
            if not raw_bytes:
                return jsonify({"error": "Uploaded file cannot be empty."}), 400
            filename = (uploaded.filename or "").strip()
            input_type = (request.form.get("input_type") or "").strip().lower()
            is_eml = input_type == "email" or (
                input_type != "attachment" and filename.lower().endswith(".eml")
            )
            if is_eml:
                parsed = parse_email(raw_bytes)
                report = engine.scan_email(raw_bytes, parsed_email=parsed)
                return jsonify(report.to_dict()), 200
            target_result = engine.scan_attachment(raw_bytes, filename=filename or None)
            report = engine.build_report(targets=[target_result])
            return jsonify(report.to_dict()), 200

        if request.is_json:
            payload = request.get_json(silent=True)
            if payload is None or not isinstance(payload, dict):
                return jsonify({"error": "JSON request body must be an object."}), 400

            for forbidden in _FORBIDDEN_FIELDS:
                if forbidden in payload:
                    return jsonify({"error": f"Field '{forbidden}' is not permitted."}), 400

            if "raw_email" in payload:
                raw_email = payload["raw_email"]
                if not isinstance(raw_email, str) or not raw_email.strip():
                    return jsonify({"error": "Field 'raw_email' must be a non-empty string."}), 400
                parsed = parse_email(raw_email)
                report = engine.scan_email(raw_email, parsed_email=parsed)
                return jsonify(report.to_dict()), 200

            if "content_base64" in payload:
                encoded = payload["content_base64"]
                if not isinstance(encoded, str) or not encoded.strip():
                    return jsonify({"error": "Field 'content_base64' must be a non-empty string."}), 400
                raw_bytes = _parse_base64_payload(encoded.strip())
                if not raw_bytes:
                    return jsonify({"error": "Decoded 'content_base64' payload cannot be empty."}), 400
                filename = payload.get("filename")
                if filename is not None and not isinstance(filename, str):
                    return jsonify({"error": "Field 'filename' must be a string."}), 400
                target_type = payload.get("target_type", "attachment")
                if not isinstance(target_type, str) or target_type not in SCAN_TARGETS:
                    return jsonify(
                        {"error": f"Field 'target_type' must be one of: {', '.join(SCAN_TARGETS)}."}
                    ), 400
                target_result = engine.scan_bytes(
                    raw_bytes,
                    target_type=target_type,
                    target_id="api_base64",
                    attachment_filename=filename if target_type == "attachment" else None,
                )
                report = engine.build_report(targets=[target_result])
                return jsonify(report.to_dict()), 200

            return jsonify(
                {"error": "Provide 'file', 'attachment', JSON 'raw_email', JSON 'content_base64', or raw RFC 5322 body."}
            ), 400

        if "raw_email" in request.form:
            raw_email = request.form["raw_email"]
            if not raw_email.strip():
                return jsonify({"error": "Field 'raw_email' cannot be empty."}), 400
            parsed = parse_email(raw_email)
            report = engine.scan_email(raw_email, parsed_email=parsed)
            return jsonify(report.to_dict()), 200

        raw_data = request.get_data()
        if not raw_data or not raw_data.strip():
            return jsonify({"error": "Missing email or attachment payload."}), 400
        parsed = parse_email(raw_data)
        report = engine.scan_email(raw_data, parsed_email=parsed)
        return jsonify(report.to_dict()), 200

    except EmailParseError as exc:
        logger.warning("YARA scan email parse failed: %s", exc)
        return jsonify({"error": str(exc)}), 400
    except YaraValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logger.error("Unexpected YARA API error: %s", type(exc).__name__)
        return jsonify({"error": "YARA scan failed due to an internal error."}), 500
