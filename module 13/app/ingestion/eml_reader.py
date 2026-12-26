"""EML single-message ingestion reader (Module 04)."""

from __future__ import annotations

from app.ingestion.exceptions import ValidationError
from app.ingestion.models import EML_EXTENSIONS, IngestionLimits
from app.ingestion.validators import validate_raw_size, validate_upload_filename


def read_eml_bytes(
    raw_bytes: bytes,
    *,
    limits: IngestionLimits,
    filename: str | None = None,
) -> tuple[bytes, str]:
    """Validate and return raw `.eml` bytes alongside a display-safe filename.

    Browser-provided MIME types are intentionally ignored as untrusted metadata.
    Original bytes are preserved unmodified so SHA-256 fingerprints are exact.
    """
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise ValidationError("EML payload must be raw bytes.")
    data = bytes(raw_bytes)

    if filename is not None:
        display_name = validate_upload_filename(
            filename,
            allowed_extensions=EML_EXTENSIONS,
            max_length=limits.max_filename_length,
        )
    else:
        display_name = "upload.eml"

    validate_raw_size(len(data), max_bytes=limits.max_upload_bytes, label="EML upload")
    validate_raw_size(len(data), max_bytes=limits.max_message_bytes, label="EML message")

    if not data.strip():
        raise ValidationError("EML content cannot be empty.")

    return data, display_name
