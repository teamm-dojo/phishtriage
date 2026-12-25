"""Custom exceptions for the PhishTriage IOC Extraction and Correlation Engine (Module 10)."""

from __future__ import annotations


class IOCError(Exception):
    """Base exception for Module 10 IOC engine errors."""


class IOCValidationError(IOCError):
    """Raised when an indicator type, value, or query parameter fails validation."""


class IOCNotFoundError(IOCError):
    """Raised when a requested IOC record does not exist."""


class FeedValidationError(IOCError):
    """Raised when a threat intelligence feed fails schema or content validation."""


class FeedSecurityError(IOCError):
    """Raised when a threat feed import violates path, symlink, or resource security controls."""


class FeedNotFoundError(IOCError):
    """Raised when a requested threat intelligence feed or bundled sample feed does not exist."""
