"""Typed exceptions for PhishTriage Module 11 (Risk Scoring Engine)."""

from __future__ import annotations


class ScoringError(Exception):
    """Base exception for all Module 11 risk scoring failures."""


class ScoringValidationError(ScoringError):
    """Raised when scoring inputs, configurations, or query parameters are invalid."""


class CaseAssessmentNotFoundError(ScoringError):
    """Raised when a requested case risk assessment does not exist."""
