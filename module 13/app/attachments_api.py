"""REST API Blueprint for PhishTriage Module 07 (Static In-Memory Attachment Inspection)."""

from __future__ import annotations

import base64
import binascii

from flask import Blueprint, jsonify, request

from app.attachments import (
    AttachmentInspector,
    calculate_shannon_entropy,
    detect_magic_type,
    extract_extension_info,
    is_declared_mime_mismatch,
    is_magic_mismatch,
)
from app.logger import logger
from app.parser import EmailParseError, parse_email

attachments_bp = Blueprint("attachments", __name__, url_prefix="/api/attachments")


def _parse_base64_payload(encoded: str) -> bytes:
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError("Field 'content_base64' must be valid base64.") from exc


@attachments_bp.route("/inspect", methods=["POST"])
def inspect_attachments_endpoint():
    """Inspect attachments statically in memory (never executed or written to disk)."""
    inspector = AttachmentInspector()

    try:
        if "attachment" in request.files:
            uploaded = request.files["attachment"]
            raw_bytes = uploaded.read() if uploaded else b""
            if not raw_bytes:
                return jsonify({"error": "Uploaded attachment cannot be empty."}), 400
            filename = uploaded.filename or request.form.get("filename")
            ctype = uploaded.content_type or "application/octet-stream"
            result = inspector.inspect_bytes(
                raw_bytes,
                filename=filename,
                declared_content_type=ctype,
            )
            return jsonify(result.to_dict()), 200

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
                # Validate as RFC 5322 email first via Module 02
                parse_email(raw_bytes)
                return jsonify(inspector.inspect_raw_email(raw_bytes).to_dict()), 200
            return jsonify(
                inspector.inspect_bytes(
                    raw_bytes,
                    filename=filename or None,
                    declared_content_type=uploaded.content_type or "application/octet-stream",
                ).to_dict()
            ), 200

        if request.is_json:
            payload = request.get_json(silent=True)
            if payload is None or not isinstance(payload, dict):
                return jsonify({"error": "JSON request body must be an object."}), 400

            if "raw_email" in payload:
                raw_email = payload["raw_email"]
                parse_email(raw_email)
                return jsonify(inspector.inspect_raw_email(raw_email).to_dict()), 200

            if "parsed_email" in payload:
                parsed_obj = payload["parsed_email"]
                if not isinstance(parsed_obj, dict):
                    return jsonify({"error": "Field 'parsed_email' must be an object."}), 400
                return jsonify(inspector.inspect_parsed_metadata(parsed_obj).to_dict()), 200

            if "content_base64" in payload:
                encoded = payload["content_base64"]
                if not isinstance(encoded, str) or not encoded.strip():
                    return jsonify({"error": "Field 'content_base64' must be a non-empty string."}), 400
                raw_bytes = _parse_base64_payload(encoded.strip())
                filename = payload.get("filename")
                ctype = payload.get("content_type") or "application/octet-stream"
                if filename is not None and not isinstance(filename, str):
                    return jsonify({"error": "Field 'filename' must be a string."}), 400
                if not isinstance(ctype, str):
                    return jsonify({"error": "Field 'content_type' must be a string."}), 400
                return jsonify(
                    inspector.inspect_bytes(
                        raw_bytes,
                        filename=filename,
                        declared_content_type=ctype,
                    ).to_dict()
                ), 200

            return jsonify(
                {"error": "Provide 'attachment', 'file', 'raw_email', 'parsed_email', or 'content_base64'."}
            ), 400

        if "raw_email" in request.form:
            raw_email = request.form["raw_email"]
            parse_email(raw_email)
            return jsonify(inspector.inspect_raw_email(raw_email).to_dict()), 200

        raw_data = request.get_data()
        if not raw_data or not raw_data.strip():
            return jsonify(
                {"error": "Missing attachment or email payload."}
            ), 400

        parse_email(raw_data)
        return jsonify(inspector.inspect_raw_email(raw_data).to_dict()), 200

    except EmailParseError as exc:
        logger.warning("Attachment inspection email parse failed: %s", exc)
        return jsonify({"error": str(exc)}), 400
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@attachments_bp.route("/magic-check", methods=["POST"])
def magic_check_endpoint():
    """Run a quick in-memory magic-byte vs declared extension/MIME check."""
    raw_bytes: bytes = b""
    filename: str | None = None
    content_type = "application/octet-stream"

    try:
        if "attachment" in request.files or "file" in request.files:
            uploaded = request.files.get("attachment") or request.files.get("file")
            raw_bytes = uploaded.read() if uploaded else b""
            filename = (uploaded.filename if uploaded else None) or request.form.get("filename")
            content_type = (
                request.form.get("content_type")
                or (uploaded.content_type if uploaded else None)
                or "application/octet-stream"
            )
        elif request.is_json:
            payload = request.get_json(silent=True)
            if not isinstance(payload, dict) or not isinstance(payload.get("content_base64"), str):
                return jsonify({"error": "Provide multipart file or JSON 'content_base64'."}), 400
            raw_bytes = _parse_base64_payload(payload["content_base64"].strip())
            filename = payload.get("filename")
            content_type = payload.get("content_type") or "application/octet-stream"
        else:
            return jsonify({"error": "Provide multipart file or JSON 'content_base64'."}), 400
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    if not raw_bytes:
        return jsonify({"error": "Attachment payload cannot be empty."}), 400

    ext, chain, has_double, has_rtl = extract_extension_info(filename)
    magic_type, expected_exts = detect_magic_type(raw_bytes)
    magic_mismatch = is_magic_mismatch(detected_magic=magic_type, declared_extension=ext)
    mime_mismatch = is_declared_mime_mismatch(
        declared_content_type=content_type,
        declared_extension=ext,
    )

    return jsonify(
        {
            "filename": filename,
            "size": len(raw_bytes),
            "declared_content_type": content_type,
            "declared_extension": ext,
            "extension_chain": chain,
            "has_double_extension": has_double,
            "has_rtl_override": has_rtl,
            "detected_magic_type": magic_type,
            "expected_extensions": expected_exts,
            "magic_vs_extension_mismatch": magic_mismatch,
            "declared_mime_mismatch": mime_mismatch,
            "entropy": calculate_shannon_entropy(raw_bytes),
            "executed": False,
            "written_to_disk": False,
        }
    ), 200
