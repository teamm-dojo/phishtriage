"""Exceptions for PhishTriage Module 13 reporting and dashboard services."""

from __future__ import annotations


class ReportError(Exception):
    """Base exception for PhishTriage reporting failures."""


class ReportValidationError(ReportError):
    """Raised when report parameters, format, or inputs are invalid."""


class ReportNotFoundError(ReportError):
    """Raised when the target case or report resource does not exist."""
