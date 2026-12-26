"""Public exports for PhishTriage Module 13 reporting engine."""

from app.reporting.builder import ReportBuilder, build_case_report
from app.reporting.exceptions import (
    ReportError,
    ReportNotFoundError,
    ReportValidationError,
)
from app.reporting.models import (
    REPORT_DOMAIN_KEYS,
    REPORT_DOMAINS,
    SUPPORTED_REPORT_FORMATS,
    CaseReport,
)
from app.reporting.renderers import (
    render_html_report,
    render_json_report,
    render_markdown_report,
)

__all__ = [
    "CaseReport",
    "REPORT_DOMAINS",
    "REPORT_DOMAIN_KEYS",
    "ReportBuilder",
    "ReportError",
    "ReportNotFoundError",
    "ReportValidationError",
    "SUPPORTED_REPORT_FORMATS",
    "build_case_report",
    "render_html_report",
    "render_json_report",
    "render_markdown_report",
]
