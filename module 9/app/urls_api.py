"""REST API Blueprint for PhishTriage Module 06 (URL Analysis)."""

from __future__ import annotations

from flask import Blueprint, jsonify, request

from app.logger import logger
from app.parser import EmailParseError, parse_email
from app.urls import UrlAnalyzer, analyze_email_urls, defang_text, defang_url, unwrap_url_chain

urls_bp = Blueprint("urls", __name__, url_prefix="/api/urls")


@urls_bp.route("/analyze", methods=["POST"])
def analyze_urls_endpoint():
    """Extract, defang, unwrap, and score URLs offline without making network calls."""
    analyzer = UrlAnalyzer()

    try:
        if "file" in request.files:
            uploaded = request.files["file"]
            raw_bytes = uploaded.read() if uploaded else b""
            if not raw_bytes or not raw_bytes.strip():
                return jsonify({"error": "Uploaded email file cannot be empty."}), 400
            parsed = parse_email(raw_bytes)
            return jsonify(analyzer.analyze_parsed_email(parsed).to_dict()), 200

        if request.is_json:
            payload = request.get_json(silent=True)
            if payload is None or not isinstance(payload, dict):
                return jsonify({"error": "JSON request body must be an object."}), 400

            if "parsed_email" in payload:
                parsed_obj = payload["parsed_email"]
                if not isinstance(parsed_obj, dict):
                    return jsonify({"error": "Field 'parsed_email' must be an object."}), 400
                return jsonify(analyzer.analyze_parsed_email(parsed_obj).to_dict()), 200

            if "raw_email" in payload:
                parsed = parse_email(payload["raw_email"])
                return jsonify(analyzer.analyze_parsed_email(parsed).to_dict()), 200

            has_direct = any(k in payload for k in ("urls", "text", "html"))
            if has_direct:
                raw_urls = payload.get("urls") or []
                if not isinstance(raw_urls, list) or not all(
                    isinstance(u, str) for u in raw_urls
                ):
                    return jsonify({"error": "Field 'urls' must be a list of strings."}), 400
                text_val = payload.get("text")
                html_val = payload.get("html")
                sender_dom = payload.get("sender_domain")
                if text_val is not None and not isinstance(text_val, str):
                    return jsonify({"error": "Field 'text' must be a string."}), 400
                if html_val is not None and not isinstance(html_val, str):
                    return jsonify({"error": "Field 'html' must be a string."}), 400
                if sender_dom is not None and not isinstance(sender_dom, str):
                    return jsonify({"error": "Field 'sender_domain' must be a string."}), 400
                if not raw_urls and not (text_val and text_val.strip()) and not (
                    html_val and html_val.strip()
                ):
                    return jsonify({"error": "Provide at least one non-empty url, text, or html input."}), 400
                result = analyzer.analyze_inputs(
                    plain_text=text_val,
                    html_content=html_val,
                    urls=raw_urls,
                    sender_domain=sender_dom,
                )
                return jsonify(result.to_dict()), 200

            return jsonify(
                {"error": "Provide 'raw_email', 'parsed_email', 'urls', 'text', 'html', or 'file'."}
            ), 400

        if "raw_email" in request.form:
            parsed = parse_email(request.form["raw_email"])
            return jsonify(analyze_email_urls(parsed).to_dict()), 200

        raw_data = request.get_data()
        if not raw_data or not raw_data.strip():
            return jsonify(
                {
                    "error": "Missing email or URL payload. Provide 'file', JSON 'raw_email'/'parsed_email'/'urls', or raw RFC 5322 body."
                }
            ), 400

        parsed = parse_email(raw_data)
        return jsonify(analyze_email_urls(parsed).to_dict()), 200

    except EmailParseError as exc:
        logger.warning("URL analysis parse failed: %s", exc)
        return jsonify({"error": str(exc)}), 400


@urls_bp.route("/defang", methods=["POST"])
def defang_urls_endpoint():
    """Defang one URL, a list of URLs, or inline URLs inside text offline."""
    if not request.is_json:
        return jsonify({"error": "Request Content-Type must be application/json."}), 400
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "JSON request body must be an object."}), 400

    if "url" in payload:
        if not isinstance(payload["url"], str) or not payload["url"].strip():
            return jsonify({"error": "Field 'url' must be a non-empty string."}), 400
        return jsonify({"defanged_url": defang_url(payload["url"])}), 200

    if "urls" in payload:
        urls = payload["urls"]
        if not isinstance(urls, list) or not all(isinstance(u, str) for u in urls):
            return jsonify({"error": "Field 'urls' must be a list of strings."}), 400
        return jsonify({"defanged_urls": [defang_url(u) for u in urls]}), 200

    if "text" in payload:
        if not isinstance(payload["text"], str):
            return jsonify({"error": "Field 'text' must be a string."}), 400
        return jsonify({"defanged_text": defang_text(payload["text"])}), 200

    return jsonify({"error": "Provide 'url', 'urls', or 'text'."}), 400


@urls_bp.route("/unwrap", methods=["POST"])
def unwrap_urls_endpoint():
    """Unwrap SafeLinks/Proofpoint/Google/redirect URLs statically and return defanged output."""
    if not request.is_json:
        return jsonify({"error": "Request Content-Type must be application/json."}), 400
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "JSON request body must be an object."}), 400

    def _unwrap_item(raw: str) -> dict:
        final_url, chain, reasons = unwrap_url_chain(raw)
        return {
            "original_defanged_url": defang_url(raw),
            "defanged_url": defang_url(final_url),
            "was_unwrapped": len(reasons) > 0,
            "unwrap_reasons": reasons,
            "unwrapped_chain": [defang_url(item) for item in chain],
        }

    if "url" in payload:
        if not isinstance(payload["url"], str) or not payload["url"].strip():
            return jsonify({"error": "Field 'url' must be a non-empty string."}), 400
        return jsonify(_unwrap_item(payload["url"])), 200

    if "urls" in payload:
        urls = payload["urls"]
        if not isinstance(urls, list) or not all(isinstance(u, str) for u in urls):
            return jsonify({"error": "Field 'urls' must be a list of strings."}), 400
        return jsonify({"items": [_unwrap_item(u) for u in urls]}), 200

    return jsonify({"error": "Provide 'url' or 'urls'."}), 400
