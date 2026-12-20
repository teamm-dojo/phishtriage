"""Email parser package for PhishTriage (Module 02)."""

from app.parser.email_parser import EmailParser, parse_email
from app.parser.headers import decode_mime_header, extract_headers, unfold_raw_headers
from app.parser.mime import extract_mime_content
from app.parser.models import (
    BodyPart,
    DeliveryPath,
    EmailAddress,
    EmailAttachment,
    EmailBody,
    EmailHeaders,
    EmailParseError,
    ParsedEmail,
    ReceivedHop,
)
from app.parser.received import analyze_received_hops, parse_received_header

__all__ = [
    "BodyPart",
    "DeliveryPath",
    "EmailAddress",
    "EmailAttachment",
    "EmailBody",
    "EmailHeaders",
    "EmailParseError",
    "EmailParser",
    "ParsedEmail",
    "ReceivedHop",
    "analyze_received_hops",
    "decode_mime_header",
    "extract_headers",
    "extract_mime_content",
    "parse_email",
    "parse_received_header",
    "unfold_raw_headers",
]
