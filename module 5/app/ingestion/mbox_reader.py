"""Thunderbird-compatible incremental MBOX reader using stdlib mailbox (Module 04)."""

from __future__ import annotations

import mailbox
import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import BinaryIO

from app.ingestion.exceptions import MailboxReadError, PayloadTooLargeError, ValidationError
from app.ingestion.models import IngestionLimits, MBOX_EXTENSIONS
from app.ingestion.validators import validate_raw_size, validate_upload_filename

_CHUNK_SIZE = 65536


@dataclass(slots=True)
class MboxEntry:
    """Single message slot read incrementally from an MBOX mailbox."""

    index: int
    raw_bytes: bytes | None
    byte_length: int
    skipped_reason: str | None = None


@dataclass(slots=True)
class MboxSession:
    """Tracks metadata and cleanup state for a temporary MBOX reading session."""

    display_name: str
    temp_path: str
    total_discovered: int
    truncated: bool = False

    def iter_messages(self) -> Iterator[MboxEntry]:
        raise NotImplementedError  # Replaced in context manager instance


def _write_temp_mbox_from_bytes(data: bytes, *, max_bytes: int) -> str:
    validate_raw_size(len(data), max_bytes=max_bytes, label="MBOX upload")
    if not data.strip():
        raise ValidationError("MBOX content cannot be empty.")

    fd, tmp_path = tempfile.mkstemp(prefix="phishtriage_", suffix=".mbox")
    try:
        if os.name == "posix":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, "wb") as handle:
            for offset in range(0, len(data), _CHUNK_SIZE):
                handle.write(data[offset : offset + _CHUNK_SIZE])
    except Exception:
        _safe_unlink(tmp_path)
        raise
    return tmp_path


def _write_temp_mbox_from_stream(stream: BinaryIO, *, max_bytes: int) -> str:
    fd, tmp_path = tempfile.mkstemp(prefix="phishtriage_", suffix=".mbox")
    total_written = 0
    non_whitespace_seen = False
    try:
        if os.name == "posix":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, "wb") as handle:
            while True:
                chunk = stream.read(_CHUNK_SIZE)
                if not chunk:
                    break
                total_written += len(chunk)
                if total_written > max_bytes:
                    raise PayloadTooLargeError(
                        f"MBOX upload exceeds maximum allowed size of {max_bytes} bytes."
                    )
                if not non_whitespace_seen and chunk.strip():
                    non_whitespace_seen = True
                handle.write(chunk)
    except Exception:
        _safe_unlink(tmp_path)
        raise

    if total_written == 0 or not non_whitespace_seen:
        _safe_unlink(tmp_path)
        raise ValidationError("MBOX content cannot be empty.")

    return tmp_path


def _safe_unlink(path: str | None) -> None:
    if not path:
        return
    try:
        if os.path.exists(path):
            os.unlink(path)
    except OSError:
        pass


def _has_envelope_from_line(tmp_path: str) -> bool:
    """Confirm the file begins with or contains an RFC-style MBOX 'From ' separator."""
    with open(tmp_path, "rb") as handle:
        for _ in range(16):
            line = handle.readline(4096)
            if not line:
                break
            if line.startswith(b"From "):
                return True
            if line.strip():
                return False
    return False


@contextmanager
def open_mbox_entries(
    source: bytes | BinaryIO,
    *,
    limits: IngestionLimits,
    filename: str | None = None,
    max_messages: int | None = None,
) -> Iterator[tuple[str, int, int, Iterator[MboxEntry]]]:
    """Securely stage an MBOX upload into a temp file and yield messages incrementally.

    Yields ``(display_name, total_discovered, effective_limit, entry_iterator)``.
    The temporary file and mailbox handle are always closed and removed on exit.

    Compatibility notes:
    - Uses Python's ``mailbox.mbox`` which honors envelope ``From `` lines,
      preserves message order, handles LF/CRLF line endings, and unescapes
      ``>From `` lines according to mboxo/mboxrd rules compatible with
      Thunderbird mail folders.
    - Does not extract attachments to disk.
    """
    if filename is not None:
        display_name = validate_upload_filename(
            filename,
            allowed_extensions=MBOX_EXTENSIONS,
            max_length=limits.max_filename_length,
        )
    else:
        display_name = "upload.mbox"

    effective_limit = limits.max_mbox_messages
    if max_messages is not None:
        if isinstance(max_messages, bool) or not isinstance(max_messages, int) or max_messages <= 0:
            raise ValidationError("max_messages must be a positive integer.")
        effective_limit = min(max_messages, limits.max_mbox_messages)

    if isinstance(source, (bytes, bytearray)):
        tmp_path = _write_temp_mbox_from_bytes(bytes(source), max_bytes=limits.max_upload_bytes)
    elif hasattr(source, "read"):
        tmp_path = _write_temp_mbox_from_stream(source, max_bytes=limits.max_upload_bytes)
    else:
        raise ValidationError("MBOX source must be bytes or a readable binary stream.")

    mbox: mailbox.mbox | None = None
    try:
        if not _has_envelope_from_line(tmp_path):
            raise MailboxReadError(
                "Invalid MBOX format: missing envelope 'From ' message separator line."
            )

        try:
            mbox = mailbox.mbox(tmp_path, create=False)
            keys = list(mbox.keys())
        except Exception as exc:
            raise MailboxReadError("Unable to read MBOX mailbox structure.") from exc

        total_discovered = len(keys)
        if total_discovered == 0:
            raise MailboxReadError("No messages could be discovered in the MBOX file.")

        def _generator() -> Iterator[MboxEntry]:
            assert mbox is not None
            toc = getattr(mbox, "_toc", None)
            for idx, key in enumerate(keys[:effective_limit], start=1):
                estimated_size: int | None = None
                if isinstance(toc, dict) and key in toc:
                    start_off, stop_off = toc[key]
                    estimated_size = max(0, int(stop_off) - int(start_off))
                    if estimated_size > limits.max_message_bytes:
                        yield MboxEntry(
                            index=idx,
                            raw_bytes=None,
                            byte_length=estimated_size,
                            skipped_reason=(
                                f"Message exceeds maximum individual size of "
                                f"{limits.max_message_bytes} bytes."
                            ),
                        )
                        continue

                try:
                    raw_msg = mbox.get_bytes(key)
                except Exception:
                    yield MboxEntry(
                        index=idx,
                        raw_bytes=None,
                        byte_length=estimated_size or 0,
                        skipped_reason="Failed to extract message bytes from mailbox.",
                    )
                    continue

                if len(raw_msg) > limits.max_message_bytes:
                    yield MboxEntry(
                        index=idx,
                        raw_bytes=None,
                        byte_length=len(raw_msg),
                        skipped_reason=(
                            f"Message exceeds maximum individual size of "
                            f"{limits.max_message_bytes} bytes."
                        ),
                    )
                    continue

                if not raw_msg or not raw_msg.strip():
                    yield MboxEntry(
                        index=idx,
                        raw_bytes=None,
                        byte_length=len(raw_msg),
                        skipped_reason="Message entry in mailbox is empty.",
                    )
                    continue

                yield MboxEntry(index=idx, raw_bytes=raw_msg, byte_length=len(raw_msg))

        yield display_name, total_discovered, effective_limit, _generator()
    finally:
        if mbox is not None:
            try:
                mbox.close()
            except Exception:
                pass
        _safe_unlink(tmp_path)
