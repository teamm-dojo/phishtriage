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


class RuleEngineError(Exception):
    """Base exception for Module 09 explainable YAML detection rule engine errors."""


class RuleLoadError(RuleEngineError):
    """Raised when a YAML detection rule file cannot be safely loaded or parsed."""

    def __init__(
        self,
        message: str,
        *,
        filename: str | None = None,
        rule_id: str | None = None,
        line_number: int | None = None,
        detail: str | None = None,
    ) -> None:
        super().__init__(message)
        self.filename = filename
        self.rule_id = rule_id
        self.line_number = line_number
        self.detail = detail or message

    def to_dict(self) -> dict[str, object]:
        return {
            "error": str(self),
            "filename": self.filename,
            "rule_id": self.rule_id,
            "line_number": self.line_number,
            "detail": self.detail,
        }


class RulePathError(RuleLoadError):
    """Raised when a detection rule path escapes approved directories or uses symlinks."""


class RuleSchemaError(RuleLoadError):
    """Raised when a detection rule fails schema, operator, field, or limit validation."""


class RuleEvaluationError(RuleEngineError):
    """Raised when rule evaluation input validation or execution fails."""

