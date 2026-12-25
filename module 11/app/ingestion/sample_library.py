"""Allowlisted server-side synthetic sample library backed by manifest.json (Module 04)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.ingestion.exceptions import (
    SampleLibraryError,
    SampleNotFoundError,
    ValidationError,
)
from app.ingestion.models import (
    SAMPLE_CATEGORIES,
    SOURCE_EML_FILE,
    SOURCE_MBOX_FILE,
    SampleDescriptor,
)
from app.ingestion.validators import resolve_safe_child_path, validate_sample_id

_ALLOWED_SAMPLE_SOURCE_TYPES = frozenset({SOURCE_EML_FILE, SOURCE_MBOX_FILE})


def default_samples_dir() -> Path:
    """Return the repository's default ``samples/`` directory."""
    return Path(__file__).resolve().parent.parent.parent / "samples"


class SampleLibrary:
    """Validated, read-only loader for synthetic demonstration and test email samples."""

    def __init__(self, samples_dir: Path | str | None = None) -> None:
        self._samples_dir = Path(samples_dir) if samples_dir is not None else default_samples_dir()
        self._manifest_path = self._samples_dir / "manifest.json"
        self._samples: dict[str, SampleDescriptor] = {}
        self._loaded = False

    @property
    def samples_dir(self) -> Path:
        return self._samples_dir

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self.reload()

    def reload(self) -> None:
        """Load and strictly validate ``manifest.json`` and every referenced sample path."""
        if not self._samples_dir.is_dir():
            raise SampleLibraryError("Sample library directory does not exist.")
        if self._manifest_path.is_symlink() or not self._manifest_path.is_file():
            raise SampleLibraryError("Sample manifest file is missing or invalid.")

        try:
            raw = json.loads(self._manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SampleLibraryError("Sample manifest could not be parsed as JSON.") from exc

        if not isinstance(raw, dict) or not isinstance(raw.get("samples"), list):
            raise SampleLibraryError("Sample manifest must be an object with a 'samples' list.")

        loaded: dict[str, SampleDescriptor] = {}
        for entry in raw["samples"]:
            descriptor = self._validate_entry(entry)
            if descriptor.id in loaded:
                raise SampleLibraryError(f"Duplicate sample ID in manifest: {descriptor.id}")
            loaded[descriptor.id] = descriptor

        self._samples = loaded
        self._loaded = True

    def _validate_entry(self, entry: Any) -> SampleDescriptor:
        if not isinstance(entry, dict):
            raise SampleLibraryError("Manifest sample entry must be an object.")

        try:
            sample_id = validate_sample_id(entry.get("id"))
        except ValidationError as exc:
            raise SampleLibraryError(f"Invalid sample ID in manifest: {exc}") from exc

        name = entry.get("name")
        category = entry.get("category")
        description = entry.get("description")
        filename = entry.get("filename")
        source_type = entry.get("source_type")
        expected = entry.get("expected_observations", [])
        level = entry.get("level", "basic")
        synthetic = entry.get("synthetic")

        if not isinstance(name, str) or not name.strip():
            raise SampleLibraryError(f"Sample '{sample_id}' missing valid name.")
        if category not in SAMPLE_CATEGORIES:
            raise SampleLibraryError(f"Sample '{sample_id}' has unsupported category '{category}'.")
        if not isinstance(description, str) or not description.strip():
            raise SampleLibraryError(f"Sample '{sample_id}' missing valid description.")
        if not isinstance(filename, str) or not filename.strip():
            raise SampleLibraryError(f"Sample '{sample_id}' missing valid filename.")
        if source_type not in _ALLOWED_SAMPLE_SOURCE_TYPES:
            raise SampleLibraryError(f"Sample '{sample_id}' has unsupported source_type.")
        if not isinstance(expected, list) or not all(isinstance(x, str) for x in expected):
            raise SampleLibraryError(f"Sample '{sample_id}' has invalid expected_observations.")
        if not isinstance(level, str) or not level.strip():
            raise SampleLibraryError(f"Sample '{sample_id}' has invalid level.")
        if synthetic is not True:
            raise SampleLibraryError(f"Sample '{sample_id}' must explicitly set synthetic=true.")

        # Validate path stays inside samples_dir and has no symlink escape
        try:
            resolve_safe_child_path(self._samples_dir, filename)
        except ValidationError as exc:
            raise SampleLibraryError(f"Unsafe path in manifest for '{sample_id}': {exc}") from exc

        return SampleDescriptor(
            id=sample_id,
            name=name.strip(),
            category=category,
            description=description.strip(),
            filename=filename.strip(),
            source_type=source_type,
            expected_observations=tuple(expected),
            level=level.strip(),
            synthetic=True,
        )

    def list_samples(self, *, category: str | None = None) -> list[SampleDescriptor]:
        """Return allowlisted synthetic samples, optionally filtered by category."""
        self._ensure_loaded()
        if category is not None and category.strip() != "":
            cat = category.strip().lower()
            if cat not in SAMPLE_CATEGORIES:
                raise ValidationError(
                    f"Invalid sample category '{cat}'. Allowed: {', '.join(SAMPLE_CATEGORIES)}."
                )
            return [s for s in self._samples.values() if s.category == cat]
        return list(self._samples.values())

    def get_sample(self, sample_id: str) -> SampleDescriptor:
        """Return metadata for a single allowlisted sample ID."""
        valid_id = validate_sample_id(sample_id)
        self._ensure_loaded()
        descriptor = self._samples.get(valid_id)
        if descriptor is None:
            raise SampleNotFoundError(f"Synthetic sample '{valid_id}' not found.")
        return descriptor

    def load_sample_bytes(self, sample_id: str) -> tuple[SampleDescriptor, bytes]:
        """Re-validate path containment and read raw bytes for an allowlisted sample."""
        descriptor = self.get_sample(sample_id)
        try:
            resolved = resolve_safe_child_path(self._samples_dir, descriptor.filename)
        except ValidationError as exc:
            raise SampleLibraryError(f"Sample '{descriptor.id}' path failed safety check.") from exc

        if not resolved.is_file():
            raise SampleNotFoundError(f"Sample file for '{descriptor.id}' is missing.")

        try:
            data = resolved.read_bytes()
        except OSError as exc:
            raise SampleLibraryError(f"Unable to read sample '{descriptor.id}'.") from exc

        return descriptor, data
