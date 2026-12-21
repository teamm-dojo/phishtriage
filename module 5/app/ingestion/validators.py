"""Centralized upload, filename, size, and path-traversal validators (Module 04)."""

from __future__ import annotations

import re
import urllib.parse
from pathlib import Path

from app.ingestion.exceptions import (
    PayloadTooLargeError,
    UnsupportedMediaError,
    ValidationError,
)
from app.ingestion.models import ARCHIVE_EXTENSIONS

_SAMPLE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_SAFE_DISPLAY_RE = re.compile(r"[^A-Za-z0-9._ -]+")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _check_no_traversal_or_control(raw: str, *, field_name: str) -> None:
    if "\x00" in raw:
        raise ValidationError(f"{field_name} contains invalid null byte.")

    # Check both raw and URL-decoded variants (handles double-encoding once)
    variants = [raw, urllib.parse.unquote(raw), urllib.parse.unquote(urllib.parse.unquote(raw))]
    for variant in variants:
        if "\x00" in variant:
            raise ValidationError(f"{field_name} contains encoded null byte.")
        if variant.startswith("/") or variant.startswith("\\") or _WINDOWS_DRIVE_RE.match(variant):
            raise ValidationError(f"{field_name} must not be an absolute path.")
        if ".." in variant.replace("\\", "/").split("/"):
            raise ValidationError(f"{field_name} contains invalid path traversal sequence.")
        if "\\" in variant:
            raise ValidationError(f"{field_name} must not contain Windows path separators.")


def sanitize_display_filename(raw_name: str, *, max_length: int = 255) -> str:
    """Return a display-safe basename for logs and API responses only.

    Never use the returned string as a filesystem storage path.
    """
    stripped = raw_name.strip().replace("\\", "/")
    basename = stripped.rsplit("/", 1)[-1]
    cleaned = _SAFE_DISPLAY_RE.sub("_", basename).strip(" .")
    if not cleaned:
        cleaned = "upload"
    if len(cleaned) > max_length:
        stem, dot, ext = cleaned.rpartition(".")
        if dot and len(ext) < 16:
            cleaned = stem[: max_length - len(ext) - 1] + "." + ext
        else:
            cleaned = cleaned[:max_length]
    return cleaned


def validate_upload_filename(
    raw_name: str | None,
    *,
    allowed_extensions: frozenset[str],
    max_length: int = 255,
) -> str:
    """Validate an uploaded filename and return its sanitized display basename."""
    if raw_name is None or not isinstance(raw_name, str) or not raw_name.strip():
        raise ValidationError("Filename cannot be empty.")

    if len(raw_name) > max_length:
        raise ValidationError(f"Filename exceeds maximum length of {max_length} characters.")

    _check_no_traversal_or_control(raw_name.strip(), field_name="filename")

    if "/" in raw_name:
        raise ValidationError("Filename must not contain directory separators.")

    sanitized = sanitize_display_filename(raw_name, max_length=max_length)
    ext = Path(raw_name.strip()).suffix.lower()

    if ext in ARCHIVE_EXTENSIONS:
        raise UnsupportedMediaError(
            f"Archive format '{ext}' is not supported. Upload uncompressed .eml or .mbox files."
        )
    if ext not in allowed_extensions:
        allowed_str = ", ".join(sorted(allowed_extensions))
        raise UnsupportedMediaError(
            f"Unsupported file extension '{ext or '(none)'}'. Allowed: {allowed_str}."
        )

    return sanitized


def validate_raw_size(
    size_bytes: int,
    *,
    max_bytes: int,
    label: str = "upload",
    allow_empty: bool = False,
) -> None:
    """Enforce non-empty and maximum byte size limits."""
    if not allow_empty and size_bytes <= 0:
        raise ValidationError(f"{label} content cannot be empty.")
    if size_bytes > max_bytes:
        raise PayloadTooLargeError(
            f"{label} exceeds maximum allowed size of {max_bytes} bytes."
        )


def validate_sample_id(sample_id: str | None) -> str:
    """Strictly validate a synthetic sample identifier slug."""
    if not isinstance(sample_id, str):
        raise ValidationError("Sample ID must be a string.")
    cleaned = sample_id.strip()
    if "\x00" in cleaned:
        raise ValidationError("Sample ID contains invalid null byte.")
    if not _SAMPLE_ID_RE.match(cleaned):
        raise ValidationError("Invalid sample ID format.")
    return cleaned


def resolve_safe_child_path(base_dir: Path, relative_path: str) -> Path:
    """Resolve a manifest-relative path strictly inside ``base_dir``.

    Rejects absolute paths, traversal sequences, null bytes, Windows separators,
    and any symbolic link along the resolved path components.
    """
    if not isinstance(relative_path, str) or not relative_path.strip():
        raise ValidationError("Relative path cannot be empty.")

    rel_clean = relative_path.strip()
    _check_no_traversal_or_control(rel_clean, field_name="sample path")

    base_resolved = base_dir.resolve(strict=True)
    current = base_resolved
    parts = [p for p in rel_clean.split("/") if p]
    if not parts:
        raise ValidationError("Relative path cannot be empty.")

    for part in parts:
        current = current / part
        if current.is_symlink():
            raise ValidationError("Symbolic links are not permitted in sample paths.")

    resolved = current.resolve(strict=False)
    try:
        resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise ValidationError("Resolved path escapes the approved sample directory.") from exc

    return resolved
