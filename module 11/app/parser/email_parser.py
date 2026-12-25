"""Core email parsing pipeline combining headers, MIME, and Received hops."""

from __future__ import annotations

import email.parser
import email.policy
import hashlib
from pathlib import Path

from app.logger import logger
from app.parser.headers import extract_headers
from app.parser.mime import extract_mime_content
from app.parser.models import EmailParseError, ParsedEmail
from app.parser.received import analyze_received_hops


class EmailParser:
    """Parse raw RFC 5322 / MIME emails into structured PhishTriage models."""

    def parse(self, raw_email: bytes | str) -> ParsedEmail:
        """Parse raw email bytes or text into a ``ParsedEmail`` instance."""
        raw_bytes = self._normalize_input(raw_email)

        msg = email.parser.BytesParser(policy=email.policy.compat32).parsebytes(
            raw_bytes
        )

        headers = extract_headers(raw_bytes, msg)
        body, attachments = extract_mime_content(msg)

        received_headers = next(
            (
                vals
                for key, vals in headers.unfolded_headers.items()
                if key.lower() == "received"
            ),
            [],
        )
        delivery_path = analyze_received_hops(received_headers)

        raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()

        parsed = ParsedEmail(
            headers=headers,
            body=body,
            attachments=attachments,
            delivery_path=delivery_path,
            raw_size_bytes=len(raw_bytes),
            is_multipart=msg.is_multipart(),
            content_type=msg.get_content_type(),
            raw_sha256=raw_sha256,
        )

        logger.info(
            "Parsed email message_id=%s hops=%d attachments=%d",
            headers.message_id,
            delivery_path.hop_count,
            len(attachments),
        )
        return parsed

    def parse_file(self, path: str | Path) -> ParsedEmail:
        """Read and parse an ``.eml`` file from disk."""
        file_path = Path(path)
        if not file_path.is_file():
            raise EmailParseError(f"Email file not found: {file_path}")
        return self.parse(file_path.read_bytes())

    @staticmethod
    def _normalize_input(raw_email: bytes | str) -> bytes:
        if isinstance(raw_email, bytes):
            raw_bytes = raw_email
        elif isinstance(raw_email, str):
            raw_bytes = raw_email.encode("utf-8", errors="replace")
        else:
            raise EmailParseError(
                f"Expected bytes or str for raw_email, got {type(raw_email).__name__}"
            )

        if not raw_bytes or not raw_bytes.strip():
            raise EmailParseError("Email content cannot be empty.")
        return raw_bytes


def parse_email(raw_email: bytes | str) -> ParsedEmail:
    """Convenience function to parse a raw email using ``EmailParser``."""
    return EmailParser().parse(raw_email)
