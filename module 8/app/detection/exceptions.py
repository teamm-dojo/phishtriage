"""Custom exceptions for PhishTriage Module 08 (YARA Detection Engine)."""

from __future__ import annotations


class YaraDetectionError(Exception):
    """Base exception for YARA detection engine errors."""


class YaraUnavailableError(YaraDetectionError):
    """Raised when the native yara-python dependency is not installed."""


class YaraRuleError(YaraDetectionError):
    """Raised when a YARA rule file fails validation, containment, or compilation."""

    def __init__(
        self,
        message: str,
        *,
        filename: str | None = None,
        line_number: int | None = None,
        detail: str | None = None,
    ) -> None:
        super().__init__(message)
        self.filename = filename
        self.line_number = line_number
        self.detail = detail or message

    def to_dict(self) -> dict[str, object]:
        return {
            "error": str(self),
            "filename": self.filename,
            "line_number": self.line_number,
            "detail": self.detail,
        }


class YaraPathError(YaraRuleError):
    """Raised when a rule path escapes approved directories or uses a symlink."""


class YaraCompileError(YaraRuleError):
    """Raised when YARA rules fail syntax validation, duplicate checks, or compilation."""


class YaraScanTimeoutError(YaraDetectionError):
    """Raised internally when a native YARA scan exceeds its timeout."""


class YaraValidationError(YaraDetectionError):
    """Raised when API or engine scan inputs fail validation."""
