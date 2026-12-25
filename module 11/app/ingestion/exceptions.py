"""Exceptions for the PhishTriage ingestion and sample library subsystem (Module 04)."""

from __future__ import annotations


class IngestionError(Exception):
    """Base exception for email ingestion and sample library errors."""


class ValidationError(IngestionError):
    """Raised when uploaded data, filenames, parameters, or paths fail validation."""


class UnsupportedMediaError(IngestionError):
    """Raised when an uploaded file uses an unsupported extension or archive format."""


class PayloadTooLargeError(IngestionError):
    """Raised when an upload or individual message exceeds configured size limits."""


class MailboxReadError(IngestionError):
    """Raised when an MBOX file cannot be read as a valid mailbox."""


class SampleNotFoundError(IngestionError):
    """Raised when a requested sample ID is not present in the trusted manifest."""


class SampleLibraryError(IngestionError):
    """Raised when the server-side sample manifest or sample directory is invalid."""
