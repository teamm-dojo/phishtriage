"""Dashboard and multi-format case reporting blueprint (Module 13)."""

from __future__ import annotations

import sqlite3

from flask import Blueprint, Response, current_app, jsonify, render_template, request

from app.logger import logger
from app.reporting import (
    REPORT_DOMAINS,
    SUPPORTED_REPORT_FORMATS,
    ReportBuilder,
    ReportError,
    ReportNotFoundError,
    ReportValidationError,
    render_html_report,
    render_json_report,
    render_markdown_report,
)
from app.storage import CASE_PRIORITIES, CASE_STATUSES, StorageError, get_app_db

reporting_bp = Blueprint("reporting", __name__)


def _parse_case_id(raw_case_id: str) -> int:
    if not raw_case_id.isdigit():
        raise ReportValidationError("Invalid case identifier. Must be a positive integer.")
    parsed = int(raw_case_id)
    if parsed <= 0:
        raise ReportValidationError("Invalid case identifier. Must be a positive integer.")
    return parsed


def _parse_bool_arg(name: str, default: bool = False) -> bool:
    raw = request.args.get(name)
    if raw is None or raw.strip() == "":
        return default
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ReportValidationError(f"Query parameter '{name}' must be a boolean.")


def _normalize_format(raw_format: str | None) -> str:
    if raw_format is None or raw_format.strip() == "":
        return "json"
    fmt = raw_format.strip().lower()
    if fmt == "md":
        return "markdown"
    if fmt not in SUPPORTED_REPORT_FORMATS:
        raise ReportValidationError(
            f"Unsupported report format '{raw_format}'. Supported: json, markdown, html."
        )
    return fmt


def _build_report_for_request(case_id: int):
    include_notes = _parse_bool_arg("include_notes", True)
    include_activity = _parse_bool_arg("include_activity", True)
    builder = ReportBuilder(
        get_app_db(),
        yara_engine=current_app.extensions.get("phishtriage_yara_engine"),
        rule_engine=current_app.extensions.get("phishtriage_rule_engine"),
        enable_dns=bool(current_app.config.get("PHISHTRIAGE_AUTH_ENABLE_DNS", False)),
    )
    return builder.build_case_report(
        case_id,
        include_notes=include_notes,
        include_activity=include_activity,
    )


def _format_response(case_id: int, fmt: str) -> Response:
    download = _parse_bool_arg("download", False)
    report = _build_report_for_request(case_id)

    if fmt == "markdown":
        body = render_markdown_report(report)
        mimetype = "text/markdown; charset=utf-8"
        ext = "md"
    elif fmt == "html":
        body = render_html_report(report)
        mimetype = "text/html; charset=utf-8"
        ext = "html"
    else:
        body = render_json_report(report)
        mimetype = "application/json; charset=utf-8"
        ext = "json"

    resp = Response(body, status=200, mimetype=mimetype)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    if download:
        resp.headers["Content-Disposition"] = (
            f'attachment; filename="phishtriage-case-{case_id}-report.{ext}"'
        )
    return resp


@reporting_bp.errorhandler(ReportValidationError)
def _handle_validation_error(exc: ReportValidationError):
    return jsonify({"error": str(exc)}), 400


@reporting_bp.errorhandler(ReportNotFoundError)
def _handle_not_found_error(exc: ReportNotFoundError):
    return jsonify({"error": str(exc)}), 404


@reporting_bp.errorhandler(ReportError)
@reporting_bp.errorhandler(StorageError)
def _handle_report_storage_error(exc: Exception):
    logger.error("Reporting API error: %s", type(exc).__name__)
    return jsonify({"error": "Failed to generate report."}), 500


@reporting_bp.route("/dashboard", methods=["GET"])
def dashboard_page():
    """Render the Module 13 multi-panel analyst dashboard workbench."""
    return render_template("dashboard.html")


@reporting_bp.route("/api/dashboard/overview", methods=["GET"])
def dashboard_overview():
    """Return workbench queue counts, score/tier distribution, and domain catalog."""
    conn = get_app_db()
    by_status: dict[str, int] = {status: 0 for status in CASE_STATUSES}
    by_priority: dict[str, int] = {prio: 0 for prio in CASE_PRIORITIES}
    risk_bands: dict[str, int] = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Benign": 0,
        "Unscored": 0,
    }
    escalation_tiers: dict[str, int] = {
        "TIER_1_CLOSE": 0,
        "TIER_1_MONITOR": 0,
        "TIER_2_IR": 0,
        "TIER_3_CSIRT": 0,
    }

    total_cases = 0
    active_cases = 0
    archived_cases = 0

    try:
        rows = conn.execute(
            "SELECT id, status, priority, risk_score, archived_at FROM cases"
        ).fetchall()
        for row in rows:
            total_cases += 1
            if row["archived_at"] is None:
                active_cases += 1
            else:
                archived_cases += 1
            st = str(row["status"])
            pr = str(row["priority"])
            by_status[st] = by_status.get(st, 0) + 1
            by_priority[pr] = by_priority.get(pr, 0) + 1

        # Risk band distribution from persisted assessments (if table exists)
        scored_case_ids: set[int] = set()
        score_table = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='case_risk_assessments'"
        ).fetchone()
        if score_table is not None:
            score_rows = conn.execute(
                "SELECT case_id, risk_band FROM case_risk_assessments"
            ).fetchall()
            for srow in score_rows:
                scored_case_ids.add(int(srow["case_id"]))
                band = str(srow["risk_band"] or "Unscored")
                risk_bands[band] = risk_bands.get(band, 0) + 1
        risk_bands["Unscored"] = max(0, total_cases - len(scored_case_ids))

        # Escalation tier distribution
        esc_table = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='case_escalations'"
        ).fetchone()
        if esc_table is not None:
            esc_rows = conn.execute(
                "SELECT soc_tier FROM case_escalations"
            ).fetchall()
            for erow in esc_rows:
                tier = str(erow["soc_tier"] or "")
                if tier:
                    escalation_tiers[tier] = escalation_tiers.get(tier, 0) + 1
    except sqlite3.Error as exc:
        raise StorageError("Database error while aggregating dashboard overview.") from exc

    sample_lib = current_app.extensions.get("phishtriage_sample_library")
    samples_count = 0
    if sample_lib is not None:
        try:
            samples_count = len(sample_lib.list_samples())
        except Exception:
            samples_count = 0

    return jsonify(
        {
            "total_cases": total_cases,
            "active_cases": active_cases,
            "archived_cases": archived_cases,
            "by_status": by_status,
            "by_priority": by_priority,
            "risk_bands": risk_bands,
            "escalation_tiers": escalation_tiers,
            "samples_count": samples_count,
            "domains": list(REPORT_DOMAINS),
            "supported_formats": list(SUPPORTED_REPORT_FORMATS),
        }
    ), 200


@reporting_bp.route("/api/cases/<case_id>/report", methods=["GET"])
def get_case_report(case_id: str):
    """Return 10-domain report for a case in JSON (default), Markdown, or printable HTML."""
    parsed_id = _parse_case_id(case_id)
    fmt = _normalize_format(request.args.get("format"))
    return _format_response(parsed_id, fmt)


@reporting_bp.route("/api/cases/<case_id>/report/json", methods=["GET"])
def get_case_report_json(case_id: str):
    """Download or view the structured JSON report for a case."""
    parsed_id = _parse_case_id(case_id)
    return _format_response(parsed_id, "json")


@reporting_bp.route("/api/cases/<case_id>/report/markdown", methods=["GET"])
def get_case_report_markdown(case_id: str):
    """Download or view the escaped, defanged Markdown report for a case."""
    parsed_id = _parse_case_id(case_id)
    return _format_response(parsed_id, "markdown")


@reporting_bp.route("/api/cases/<case_id>/report/html", methods=["GET"])
def get_case_report_html(case_id: str):
    """Download or view the escaped, defanged printable HTML report for a case."""
    parsed_id = _parse_case_id(case_id)
    return _format_response(parsed_id, "html")
