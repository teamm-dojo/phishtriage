"""Custom exceptions for the PhishTriage persistence layer (Module 03)."""

from __future__ import annotations


class StorageError(Exception):
    """Base exception for database and case-management storage errors."""


class DatabasePathError(StorageError):
    """Raised when a configured database path fails security validation."""


class CaseNotFoundError(StorageError):
    """Raised when a requested investigation case does not exist."""


class ValidationError(StorageError):
    """Raised when caller-supplied case data fails validation rules."""


class InvalidStatusTransitionError(StorageError):
    """Raised when a case status change violates the allowed workflow."""


class ConflictError(StorageError):
    """Raised when an operation conflicts with the current resource state."""
