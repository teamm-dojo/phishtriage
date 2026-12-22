"""Secure offline JSON and CSV threat intelligence feed loader (Module 10)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.ioc.exceptions import FeedNotFoundError, FeedSecurityError, FeedValidationError, IOCValidationError
from app.ioc.models import (
    DEFAULT_MAX_DESCRIPTION_LENGTH,
    DEFAULT_MAX_FEED_FILE_BYTES,
    DEFAULT_MAX_FEED_NAME_LENGTH,
    DEFAULT_MAX_FEED_RECORDS,
    DEFAULT_MAX_FEED_VERSION_LENGTH,
    DEFAULT_MAX_JSON_DEPTH,
    FeedImportSummary,
    default_feeds_dir,
)
from app.ioc.normalizer import IOCNormalizer
from app.ioc.repository import IOCRepository
from app.ioc.validator import (
    check_json_depth,
    has_control_chars,
    validate_classification,
    validate_confidence,
    validate_feed_path,
    validate_iso_timestamp,
    validate_tags,
)

_ALLOWED_CSV_COLUMNS = frozenset({"type", "value", "classification", "confidence", "tags", "expires_at", "description"})
_REQUIRED_CSV_COLUMNS = frozenset({"type", "value"})
_FEED_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{1,120}$")


def _build_feed_key(name: str, version: str) -> str:
    canonical = f"{name.strip().lower()}::{version.strip().lower()}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def _validate_feed_metadata(name: Any, version: Any, description: Any = None) -> tuple[str, str, str | None]:
    if not isinstance(name, str) or not name.strip() or has_control_chars(name):
        raise FeedValidationError("Feed 'name' must be a non-empty string.")
    clean_name = name.strip()
    if len(clean_name) > DEFAULT_MAX_FEED_NAME_LENGTH:
        raise FeedValidationError(f"Feed name exceeds {DEFAULT_MAX_FEED_NAME_LENGTH} characters.")

    if not isinstance(version, str) or not version.strip() or has_control_chars(version):
        raise FeedValidationError("Feed 'version' must be a non-empty string.")
    clean_ver = version.strip()
    if len(clean_ver) > DEFAULT_MAX_FEED_VERSION_LENGTH:
        raise FeedValidationError(f"Feed version exceeds {DEFAULT_MAX_FEED_VERSION_LENGTH} characters.")

    clean_desc: str | None = None
    if description is not None:
        if not isinstance(description, str) or has_control_chars(description):
            raise FeedValidationError("Feed 'description' must be a string without control characters.")
        stripped = description.strip()
        if len(stripped) > DEFAULT_MAX_DESCRIPTION_LENGTH:
            raise FeedValidationError(
                f"Feed description exceeds {DEFAULT_MAX_DESCRIPTION_LENGTH} characters."
            )
        clean_desc = stripped or None
    return clean_name, clean_ver, clean_desc


class ThreatFeedLoader:
    """Offline, strictly bounded JSON and CSV threat intelligence feed importer.

    Security controls:
    - Zero network calls; rejects remote URLs.
    - Bounded file size, record count, and JSON nesting depth.
    - Rejects path traversal and symlink escapes for file imports.
    - Explicit ``import_mode``: ``strict`` (rollback entire import if any invalid record)
      or ``partial`` (import valid rows transactionally and report invalid rows).
    - Preserves separate source attribution across multiple feeds.
    """

    def __init__(
        self,
        *,
        repository: IOCRepository,
        normalizer: IOCNormalizer | None = None,
        feeds_dir: Path | str | None = None,
        max_file_bytes: int = DEFAULT_MAX_FEED_FILE_BYTES,
        max_records: int = DEFAULT_MAX_FEED_RECORDS,
        max_json_depth: int = DEFAULT_MAX_JSON_DEPTH,
    ) -> None:
        self._repo = repository
        self._normalizer = normalizer or IOCNormalizer()
        self._feeds_dir = Path(feeds_dir) if feeds_dir else default_feeds_dir()
        self._max_file_bytes = max_file_bytes
        self._max_records = max_records
        self._max_json_depth = max_json_depth

    def list_bundled_feeds(self) -> list[dict[str, Any]]:
        """List harmless synthetic offline feed files bundled under feeds/samples."""
        base = self._feeds_dir.resolve(strict=False)
        if not base.exists() or not base.is_dir():
            return []
        items: list[dict[str, Any]] = []
        for entry in sorted(base.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                continue
            if entry.suffix.lower() not in {".json", ".csv"}:
                continue
            items.append(
                {
                    "feed_file": entry.name,
                    "format": entry.suffix.lower().lstrip("."),
                    "size_bytes": entry.stat().st_size,
                }
            )
        return items

    def import_bundled_feed(
        self,
        feed_file: str,
        *,
        feed_name: str | None = None,
        feed_version: str | None = None,
        import_mode: str = "strict",
    ) -> FeedImportSummary:
        """Import an allowlisted bundled synthetic feed file by filename."""
        if not isinstance(feed_file, str) or not _FEED_ID_RE.match(feed_file.strip()):
            raise FeedSecurityError("Invalid bundled feed filename.")
        name = feed_file.strip()
        if "/" in name or "\\" in name or ".." in name:
            raise FeedSecurityError("Path separators are not permitted in bundled feed name.")
        candidate = self._feeds_dir / name
        if not candidate.exists():
            raise FeedNotFoundError(f"Bundled feed '{name}' not found.")
        return self.import_file(
            candidate,
            allowed_dir=self._feeds_dir,
            feed_name=feed_name,
            feed_version=feed_version,
            import_mode=import_mode,
        )

    def import_file(
        self,
        file_path: str | Path,
        *,
        allowed_dir: Path | None = None,
        feed_name: str | None = None,
        feed_version: str | None = None,
        description: str | None = None,
        import_mode: str = "strict",
    ) -> FeedImportSummary:
        """Validate path safety and import a local JSON or CSV feed file."""
        base_dir = allowed_dir or self._feeds_dir
        safe_path = validate_feed_path(
            file_path,
            allowed_dir=base_dir,
            max_bytes=self._max_file_bytes,
        )
        raw_bytes = safe_path.read_bytes()
        fmt = safe_path.suffix.lower().lstrip(".")
        return self.import_bytes(
            raw_bytes,
            source_type=fmt,
            source_name=safe_path.name,
            feed_name=feed_name,
            feed_version=feed_version,
            description=description,
            import_mode=import_mode,
        )

    def import_bytes(
        self,
        raw_bytes: bytes,
        *,
        source_type: str,
        source_name: str,
        feed_name: str | None = None,
        feed_version: str | None = None,
        description: str | None = None,
        import_mode: str = "strict",
    ) -> FeedImportSummary:
        """Parse, validate, normalize, and transactionally persist raw JSON or CSV feed bytes."""
        mode = import_mode.strip().lower() if isinstance(import_mode, str) else ""
        if mode not in {"strict", "partial"}:
            raise FeedValidationError("import_mode must be 'strict' or 'partial'.")
        if not isinstance(raw_bytes, (bytes, bytearray)):
            raise FeedValidationError("Feed content must be bytes.")
        if len(raw_bytes) == 0:
            raise FeedValidationError("Feed content cannot be empty.")
        if len(raw_bytes) > self._max_file_bytes:
            raise FeedSecurityError(
                f"Feed payload exceeds maximum allowed size of {self._max_file_bytes} bytes."
            )

        try:
            text = bytes(raw_bytes).decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise FeedValidationError("Feed file must be valid UTF-8 text.") from exc

        fmt = source_type.strip().lower().lstrip(".")
        if fmt == "json":
            return self._import_json_text(
                text,
                source_name=source_name,
                feed_name=feed_name,
                feed_version=feed_version,
                description=description,
                import_mode=mode,
            )
        if fmt == "csv":
            return self._import_csv_text(
                text,
                source_name=source_name,
                feed_name=feed_name or Path(source_name).stem.replace("_", " ").title(),
                feed_version=feed_version or "1.0",
                description=description,
                import_mode=mode,
            )
        raise FeedValidationError("Unsupported feed format. Only 'json' and 'csv' are allowed.")

    def _import_json_text(
        self,
        text: str,
        *,
        source_name: str,
        feed_name: str | None,
        feed_version: str | None,
        description: str | None,
        import_mode: str,
    ) -> FeedImportSummary:
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise FeedValidationError(f"Malformed JSON feed: {exc.msg}.") from exc

        check_json_depth(payload, self._max_json_depth)
        if not isinstance(payload, dict):
            raise FeedValidationError("JSON feed root must be an object.")

        resolved_name, resolved_ver, resolved_desc = _validate_feed_metadata(
            feed_name or payload.get("name"),
            feed_version or payload.get("version"),
            description if description is not None else payload.get("description"),
        )
        raw_indicators = payload.get("indicators")
        if not isinstance(raw_indicators, list):
            raise FeedValidationError("JSON feed must contain an 'indicators' array.")
        if len(raw_indicators) > self._max_records:
            raise FeedSecurityError(
                f"Feed record count ({len(raw_indicators)}) exceeds maximum limit of {self._max_records}."
            )

        return self._process_records(
            raw_indicators,
            source_type="json",
            source_name=source_name,
            feed_name=resolved_name,
            feed_version=resolved_ver,
            description=resolved_desc,
            import_mode=import_mode,
        )

    def _import_csv_text(
        self,
        text: str,
        *,
        source_name: str,
        feed_name: str,
        feed_version: str,
        description: str | None,
        import_mode: str,
    ) -> FeedImportSummary:
        resolved_name, resolved_ver, resolved_desc = _validate_feed_metadata(
            feed_name, feed_version, description
        )
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            raise FeedValidationError("CSV feed is missing header columns.")
        headers = [h.strip().lower() for h in reader.fieldnames if h is not None]
        if not _REQUIRED_CSV_COLUMNS.issubset(set(headers)):
            raise FeedValidationError(
                "CSV feed must include required columns: 'type' and 'value'."
            )
        unknown = [h for h in headers if h and h not in _ALLOWED_CSV_COLUMNS]
        if unknown:
            raise FeedValidationError(
                f"CSV feed contains unsupported column(s): {', '.join(unknown[:5])}."
            )

        records: list[dict[str, Any]] = []
        for idx, row in enumerate(reader, start=1):
            if idx > self._max_records:
                raise FeedSecurityError(
                    f"CSV feed exceeds maximum record count of {self._max_records}."
                )
            normalized_row = {
                (k.strip().lower() if isinstance(k, str) else ""): (
                    v.strip() if isinstance(v, str) else v
                )
                for k, v in row.items()
                if k is not None
            }
            records.append(normalized_row)

        return self._process_records(
            records,
            source_type="csv",
            source_name=source_name,
            feed_name=resolved_name,
            feed_version=resolved_ver,
            description=resolved_desc,
            import_mode=import_mode,
        )

    def _process_records(
        self,
        raw_records: list[Any],
        *,
        source_type: str,
        source_name: str,
        feed_name: str,
        feed_version: str,
        description: str | None,
        import_mode: str,
    ) -> FeedImportSummary:
        now = datetime.now(timezone.utc)
        valid_items: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str]] = set()
        errors: list[dict[str, Any]] = []
        warnings: list[str] = []
        duplicate_records = 0
        expired_records = 0

        for idx, entry in enumerate(raw_records, start=1):
            if not isinstance(entry, dict):
                errors.append({"row": idx, "error": "Record must be an object."})
                continue
            raw_type = entry.get("type")
            raw_value = entry.get("value")
            if raw_type is None or raw_value is None:
                errors.append({"row": idx, "error": "Missing required 'type' or 'value' field."})
                continue

            try:
                norm = self._normalizer.normalize(str(raw_type), str(raw_value))
                classification = validate_classification(
                    entry.get("classification"), default="feed_listed"
                )
                confidence = validate_confidence(entry.get("confidence"))
                tags = validate_tags(entry.get("tags"))
                expires_at = validate_iso_timestamp(entry.get("expires_at"), field_name="expires_at")
                raw_desc = entry.get("description")
                item_desc: str | None = None
                if raw_desc is not None:
                    if not isinstance(raw_desc, str) or has_control_chars(raw_desc):
                        raise IOCValidationError("Indicator description must be a safe string.")
                    stripped = raw_desc.strip()
                    if len(stripped) > DEFAULT_MAX_DESCRIPTION_LENGTH:
                        raise IOCValidationError("Indicator description exceeds maximum length.")
                    item_desc = stripped or None
            except IOCValidationError as exc:
                errors.append({"row": idx, "error": str(exc)})
                continue

            dedupe_key = (norm.indicator_type, norm.canonical_value)
            if dedupe_key in seen_keys:
                duplicate_records += 1
                continue
            seen_keys.add(dedupe_key)

            if expires_at is not None:
                exp_dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
                if exp_dt < now:
                    expired_records += 1

            valid_items.append(
                {
                    "ioc_id": norm.ioc_id,
                    "indicator_type": norm.indicator_type,
                    "canonical_value": norm.canonical_value,
                    "display_value": norm.display_value,
                    "classification": classification,
                    "confidence": confidence,
                    "tags": tags,
                    "expires_at": expires_at,
                    "description": item_desc,
                }
            )

        if duplicate_records > 0:
            warnings.append(f"Skipped {duplicate_records} duplicate record(s) within feed payload.")
        if expired_records > 0:
            warnings.append(
                f"{expired_records} indicator(s) are already expired and will be flagged as expired_match."
            )
        if errors and import_mode == "strict":
            warnings.append(
                f"Import rolled back because {len(errors)} invalid record(s) were found in strict mode."
            )
        elif errors and import_mode == "partial":
            warnings.append(
                f"Partial import completed with {len(errors)} invalid record(s) skipped."
            )

        feed_key = _build_feed_key(feed_name, feed_version)
        return self._repo.persist_feed_import(
            feed_key=feed_key,
            feed_name=feed_name,
            feed_version=feed_version,
            source_type=source_type,
            source_name=source_name,
            description=description,
            import_mode=import_mode,
            indicators=valid_items,
            records_received=len(raw_records),
            invalid_records=len(errors),
            duplicate_records=duplicate_records,
            expired_records=expired_records,
            warnings=warnings,
            errors=errors[:50],
            rollback_on_invalid=(import_mode == "strict"),
        )
