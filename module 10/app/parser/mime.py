"""MIME tree traversal for extracting body parts and attachments."""

from __future__ import annotations

import codecs
import hashlib
from email.message import Message

from app.parser.headers import decode_mime_header
from app.parser.models import BodyPart, EmailAttachment, EmailBody


def _decode_text_bytes(payload: bytes, charset: str | None) -> str:
    """Decode text payload bytes with safe charset fallback."""
    candidates: list[str] = []
    if charset:
        try:
            codecs.lookup(charset)
            candidates.append(charset)
        except LookupError:
            pass
    for fallback in ("utf-8", "latin-1", "cp1252"):
        if fallback not in candidates:
            candidates.append(fallback)

    for encoding in candidates[:-1]:
        try:
            return payload.decode(encoding)
        except UnicodeDecodeError:
            continue
    return payload.decode(candidates[-1], errors="replace")


def _extract_raw_payload(part: Message) -> bytes:
    """Return decoded payload bytes for a leaf or nested MIME part."""
    payload = part.get_payload(decode=True)
    if isinstance(payload, bytes):
        return payload

    raw_payload = part.get_payload()
    if isinstance(raw_payload, str):
        return raw_payload.encode("utf-8", errors="replace")
    if isinstance(raw_payload, list):
        # Nested message/rfc822 parts store a list containing the inner Message.
        return b"\n".join(item.as_bytes() for item in raw_payload if isinstance(item, Message))
    return b""


def _build_attachment(
    part: Message,
    payload: bytes,
    filename: str | None,
    disposition: str,
    is_nested_message: bool = False,
) -> EmailAttachment:
    """Construct an EmailAttachment with cryptographic hashes."""
    content_id = decode_mime_header(part.get("Content-ID"))
    if content_id:
        content_id = content_id.strip("<> ") or None

    return EmailAttachment(
        filename=filename,
        content_type=part.get_content_type(),
        content_disposition=disposition or ("attachment" if filename else "inline"),
        size=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        md5=hashlib.md5(payload).hexdigest(),
        content_id=content_id,
        is_inline=disposition == "inline",
        is_nested_message=is_nested_message,
    )


def _walk_mime_part(
    part: Message,
    body_parts: list[BodyPart],
    attachments: list[EmailAttachment],
) -> None:
    """Recursively traverse MIME nodes, separating body parts from attachments."""
    maintype = part.get_content_maintype()
    content_type = part.get_content_type()

    if maintype == "multipart":
        subparts = part.get_payload()
        if isinstance(subparts, list):
            for subpart in subparts:
                if isinstance(subpart, Message):
                    _walk_mime_part(subpart, body_parts, attachments)
        return

    disposition = (part.get_content_disposition() or "").lower()
    filename = decode_mime_header(part.get_filename()) or None

    # Do not merge attached .eml (message/rfc822) content into the outer body.
    if content_type == "message/rfc822":
        payload = _extract_raw_payload(part)
        attachments.append(
            _build_attachment(
                part,
                payload,
                filename or "attached_message.eml",
                disposition or "attachment",
                is_nested_message=True,
            )
        )
        return

    payload = _extract_raw_payload(part)
    is_text_body = (
        content_type in ("text/plain", "text/html")
        and disposition != "attachment"
        and filename is None
    )

    if is_text_body:
        charset = part.get_content_charset()
        text = _decode_text_bytes(payload, charset)
        content_id = decode_mime_header(part.get("Content-ID"))
        if content_id:
            content_id = content_id.strip("<> ") or None
        body_parts.append(
            BodyPart(
                content_type=content_type,
                charset=charset,
                size=len(payload),
                content=text,
                content_id=content_id,
            )
        )
        return

    attachments.append(
        _build_attachment(
            part,
            payload,
            filename,
            disposition,
            is_nested_message=False,
        )
    )


def extract_mime_content(msg: Message) -> tuple[EmailBody, list[EmailAttachment]]:
    """Walk the MIME structure of a message and return its body and attachments."""
    body_parts: list[BodyPart] = []
    attachments: list[EmailAttachment] = []

    _walk_mime_part(msg, body_parts, attachments)

    plain_segments = [p.content for p in body_parts if p.content_type == "text/plain"]
    html_segments = [p.content for p in body_parts if p.content_type == "text/html"]

    body = EmailBody(
        plain_text="\n".join(plain_segments) if plain_segments else None,
        html="\n".join(html_segments) if html_segments else None,
        parts=body_parts,
    )
    return body, attachments
