"""Typed exceptions for PhishTriage Module 12 (SOC Escalation Advisor)."""

from __future__ import annotations


class EscalationError(Exception):
    """Base exception for all Module 12 SOC escalation failures."""


class EscalationValidationError(EscalationError):
    """Raised when escalation inputs or query parameters are invalid."""


class EscalationNotFoundError(EscalationError):
    """Raised when a requested case escalation plan does not exist."""
