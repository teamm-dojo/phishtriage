"""Module 07 Attachment Inspector — static in-memory inspection (never executes or writes to disk)."""

from __future__ import annotations

import email.parser
import email.policy
import hashlib
from email.message import Message
from typing import Any

from app.attachments.deep_inspect import (
    inspect_html_attachment_in_memory,
    inspect_macros_in_memory,
    inspect_pdf_in_memory,
    inspect_zip_in_memory,
)
from app.attachments.magic import (
    calculate_shannon_entropy,
    detect_magic_type,
    extract_extension_info,
    is_declared_mime_mismatch,
    is_magic_mismatch,
)
from app.attachments.models import (
    AttachmentFindingSignal,
    AttachmentInspectionResult,
    DEFAULT_ZIP_MAX_DEPTH,
    DEFAULT_ZIP_MAX_ENTRIES,
    DEFAULT_ZIP_MAX_RATIO,
    DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES,
    EXECUTABLE_EXTENSIONS,
    HtmlAttachmentReport,
    InspectedAttachment,
    MACRO_ENABLED_EXTENSIONS,
    MacroInspectionReport,
    PdfInspectionReport,
    RISKY_EXTENSIONS,
    ZipBombGuardReport,
)
from app.parser.headers import decode_mime_header
from app.parser.mime import _extract_raw_payload
from app.parser.models import EmailAttachment, ParsedEmail


def _walk_attachments_with_bytes(
    part: Message,
    out: list[tuple[EmailAttachment, bytes]],
) -> None:
    """Walk MIME tree in memory and return (EmailAttachment, payload_bytes) pairs."""
    maintype = part.get_content_maintype()
    content_type = part.get_content_type()

    if maintype == "multipart":
        subparts = part.get_payload()
        if isinstance(subparts, list):
            for subpart in subparts:
                if isinstance(subpart, Message):
                    _walk_attachments_with_bytes(subpart, out)
        return

    disposition = (part.get_content_disposition() or "").lower()
    filename = decode_mime_header(part.get_filename()) or None

    if content_type == "message/rfc822":
        payload = _extract_raw_payload(part)
        content_id = decode_mime_header(part.get("Content-ID"))
        if content_id:
            content_id = content_id.strip("<> ") or None
        att = EmailAttachment(
            filename=filename or "attached_message.eml",
            content_type=content_type,
            content_disposition=disposition or "attachment",
            size=len(payload),
            sha256=hashlib.sha256(payload).hexdigest(),
            md5=hashlib.md5(payload).hexdigest(),
            content_id=content_id,
            is_inline=disposition == "inline",
            is_nested_message=True,
        )
        out.append((att, payload))
        return

    is_text_body = (
        content_type in ("text/plain", "text/html")
        and disposition != "attachment"
        and filename is None
    )
    if is_text_body:
        return

    payload = _extract_raw_payload(part)
    content_id = decode_mime_header(part.get("Content-ID"))
    if content_id:
        content_id = content_id.strip("<> ") or None
    att = EmailAttachment(
        filename=filename,
        content_type=content_type,
        content_disposition=disposition or ("attachment" if filename else "inline"),
        size=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        md5=hashlib.md5(payload).hexdigest(),
        content_id=content_id,
        is_inline=disposition == "inline",
        is_nested_message=False,
    )
    out.append((att, payload))


def extract_raw_attachments_from_email(
    raw_email: bytes | str,
) -> list[tuple[EmailAttachment, bytes]]:
    """Extract attachments and their raw bytes strictly in memory from raw RFC 5322 email."""
    if isinstance(raw_email, str):
        raw_bytes = raw_email.encode("utf-8", errors="replace")
    elif isinstance(raw_email, bytes):
        raw_bytes = raw_email
    else:
        raise TypeError("raw_email must be bytes or str.")

    msg = email.parser.BytesParser(policy=email.policy.compat32).parsebytes(raw_bytes)
    pairs: list[tuple[EmailAttachment, bytes]] = []
    _walk_attachments_with_bytes(msg, pairs)
    return pairs


class AttachmentInspector:
    """Static in-memory attachment analyzer for PhishTriage (Module 07)."""

    def __init__(
        self,
        *,
        zip_max_entries: int = DEFAULT_ZIP_MAX_ENTRIES,
        zip_max_uncompressed_bytes: int = DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES,
        zip_max_ratio: float = DEFAULT_ZIP_MAX_RATIO,
        zip_max_depth: int = DEFAULT_ZIP_MAX_DEPTH,
    ) -> None:
        self._zip_max_entries = zip_max_entries
        self._zip_max_uncompressed_bytes = zip_max_uncompressed_bytes
        self._zip_max_ratio = zip_max_ratio
        self._zip_max_depth = zip_max_depth

    def inspect_bytes(
        self,
        payload: bytes,
        *,
        filename: str | None = None,
        declared_content_type: str = "application/octet-stream",
    ) -> AttachmentInspectionResult:
        """Inspect a single raw attachment payload in memory."""
        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError("payload must be bytes.")
        raw = bytes(payload)
        meta = EmailAttachment(
            filename=filename,
            content_type=declared_content_type,
            content_disposition="attachment",
            size=len(raw),
            sha256=hashlib.sha256(raw).hexdigest(),
            md5=hashlib.md5(raw).hexdigest(),
        )
        inspected = self._inspect_single_with_bytes(index=1, meta=meta, payload=raw)
        return self._finalize([inspected])

    def inspect_raw_email(self, raw_email: bytes | str) -> AttachmentInspectionResult:
        """Extract and inspect all attachments from a raw email purely in memory."""
        pairs = extract_raw_attachments_from_email(raw_email)
        items = [
            self._inspect_single_with_bytes(index=idx, meta=att, payload=payload)
            for idx, (att, payload) in enumerate(pairs, start=1)
        ]
        return self._finalize(items)

    def inspect_parsed_metadata(
        self, parsed_email: ParsedEmail | dict[str, Any]
    ) -> AttachmentInspectionResult:
        """Metadata-only attachment check when raw attachment bytes are unavailable."""
        if isinstance(parsed_email, ParsedEmail):
            attachments_list = [att.to_dict() for att in parsed_email.attachments]
        elif isinstance(parsed_email, dict):
            attachments_list = list(parsed_email.get("attachments") or [])
        else:
            raise TypeError("parsed_email must be a ParsedEmail or dict.")

        items: list[InspectedAttachment] = []
        for idx, att in enumerate(attachments_list, start=1):
            if not isinstance(att, dict):
                continue
            filename = att.get("filename")
            ctype = str(att.get("content_type") or "application/octet-stream")
            ext, chain, has_double, has_rtl = extract_extension_info(filename)
            is_risky = bool(ext and ext in RISKY_EXTENSIONS)
            mime_mismatch = is_declared_mime_mismatch(
                declared_content_type=ctype,
                declared_extension=ext,
            )
            flags: list[str] = ["metadata_only_no_bytes"]
            if has_double:
                flags.append("double_extension")
            if has_rtl:
                flags.append("rtl_override_filename")
            if is_risky:
                flags.append(f"risky_extension:{ext}")
            if mime_mismatch:
                flags.append("declared_mime_mismatch")

            risk_level = self._compute_risk_level(
                flags=flags,
                is_executable_ext=bool(ext and ext in EXECUTABLE_EXTENSIONS),
            )
            items.append(
                InspectedAttachment(
                    index=idx,
                    filename=filename,
                    declared_content_type=ctype,
                    declared_extension=ext,
                    extension_chain=chain,
                    has_double_extension=has_double,
                    has_rtl_override=has_rtl,
                    is_risky_extension=is_risky,
                    detected_magic_type="not_inspected_metadata_only",
                    detected_extensions=[],
                    magic_vs_extension_mismatch=False,
                    declared_mime_mismatch=mime_mismatch,
                    size=int(att.get("size") or 0),
                    sha256=str(att.get("sha256") or ""),
                    md5=str(att.get("md5") or ""),
                    entropy=0.0,
                    is_inline=bool(att.get("is_inline")),
                    is_nested_message=bool(att.get("is_nested_message")),
                    inspected_from_bytes=False,
                    risk_flags=flags,
                    risk_level=risk_level,
                )
            )

        return self._finalize(items)

    def _inspect_single_with_bytes(
        self,
        *,
        index: int,
        meta: EmailAttachment,
        payload: bytes,
    ) -> InspectedAttachment:
        ext, chain, has_double, has_rtl = extract_extension_info(meta.filename)
        detected_magic, expected_exts = detect_magic_type(payload)
        entropy = calculate_shannon_entropy(payload)

        magic_mismatch = is_magic_mismatch(
            detected_magic=detected_magic,
            declared_extension=ext,
            is_nested_message=meta.is_nested_message,
        )
        mime_mismatch = is_declared_mime_mismatch(
            declared_content_type=meta.content_type,
            declared_extension=ext,
        )
        is_risky = bool(ext and ext in RISKY_EXTENSIONS)

        zip_report: ZipBombGuardReport | None = None
        macro_report: MacroInspectionReport | None = None
        pdf_report: PdfInspectionReport | None = None
        html_report: HtmlAttachmentReport | None = None

        if detected_magic in {"zip_archive", "ooxml_docx", "ooxml_xlsx", "ooxml_pptx"}:
            zip_report = inspect_zip_in_memory(
                payload,
                max_entries=self._zip_max_entries,
                max_uncompressed_bytes=self._zip_max_uncompressed_bytes,
                max_ratio=self._zip_max_ratio,
                max_depth=self._zip_max_depth,
            )

        should_check_macros = (
            detected_magic in {"ole2_compound", "ooxml_docx", "ooxml_xlsx", "ooxml_pptx", "rtf_document"}
            or (ext in MACRO_ENABLED_EXTENSIONS if ext else False)
        )
        if should_check_macros:
            macro_report = inspect_macros_in_memory(
                payload,
                filename=meta.filename,
                detected_magic=detected_magic,
            )

        if detected_magic == "pdf" or ext == ".pdf":
            if payload.startswith(b"%PDF-"):
                pdf_report = inspect_pdf_in_memory(payload)

        if detected_magic in {"html_document", "svg_image"} or ext in {".html", ".htm", ".hta", ".svg"}:
            if detected_magic in {"html_document", "svg_image", "xml_document", "text_plain"}:
                html_report = inspect_html_attachment_in_memory(payload)

        flags: list[str] = []
        if has_double:
            flags.append("double_extension")
        if has_rtl:
            flags.append("rtl_override_filename")
        if is_risky:
            flags.append(f"risky_extension:{ext}")
        if magic_mismatch:
            flags.append(f"magic_extension_mismatch:{detected_magic}")
        if mime_mismatch:
            flags.append("declared_mime_mismatch")
        if detected_magic in {"pe_executable", "elf_executable", "macho_executable", "lnk_shortcut"}:
            flags.append(f"executable_magic:{detected_magic}")
        if entropy >= 7.5 and len(payload) >= 512 and detected_magic not in {"png_image", "jpeg_image", "zip_archive", "ooxml_docx", "ooxml_xlsx", "ooxml_pptx", "gzip_archive"}:
            flags.append("high_entropy_payload")

        if zip_report:
            if zip_report.bomb_detected:
                flags.append("zip_bomb_guard_triggered")
            if zip_report.encrypted_entries:
                flags.append("encrypted_zip_entries")
            if zip_report.risky_inner_files:
                flags.append("zip_contains_risky_files")

        if macro_report:
            if macro_report.has_macros:
                flags.append("office_macros_detected")
            if macro_report.auto_exec_triggers:
                flags.append("macro_auto_exec_trigger")
            if macro_report.dde_detected:
                flags.append("office_dde_detected")

        if pdf_report:
            if pdf_report.has_javascript:
                flags.append("pdf_javascript")
            if pdf_report.has_launch_action:
                flags.append("pdf_launch_action")
            if pdf_report.has_open_action:
                flags.append("pdf_open_action")
            if pdf_report.has_embedded_files:
                flags.append("pdf_embedded_files")

        if html_report:
            if html_report.has_script:
                flags.append("html_attachment_script")
            if html_report.has_form:
                flags.append("html_attachment_form")
            if html_report.has_obfuscation:
                flags.append("html_attachment_obfuscation")
            if html_report.has_meta_refresh:
                flags.append("html_attachment_meta_refresh")

        risk_level = self._compute_risk_level(
            flags=flags,
            is_executable_ext=bool(ext and ext in EXECUTABLE_EXTENSIONS),
        )

        return InspectedAttachment(
            index=index,
            filename=meta.filename,
            declared_content_type=meta.content_type,
            declared_extension=ext,
            extension_chain=chain,
            has_double_extension=has_double,
            has_rtl_override=has_rtl,
            is_risky_extension=is_risky,
            detected_magic_type=detected_magic,
            detected_extensions=expected_exts,
            magic_vs_extension_mismatch=magic_mismatch,
            declared_mime_mismatch=mime_mismatch,
            size=meta.size,
            sha256=meta.sha256,
            md5=meta.md5,
            entropy=entropy,
            is_inline=meta.is_inline,
            is_nested_message=meta.is_nested_message,
            inspected_from_bytes=True,
            zip_report=zip_report,
            macro_report=macro_report,
            pdf_report=pdf_report,
            html_report=html_report,
            risk_flags=flags,
            risk_level=risk_level,
        )

    @staticmethod
    def _compute_risk_level(*, flags: list[str], is_executable_ext: bool) -> str:
        critical_or_high = {
            "zip_bomb_guard_triggered",
            "double_extension",
            "rtl_override_filename",
            "macro_auto_exec_trigger",
            "office_dde_detected",
            "pdf_launch_action",
            "pdf_javascript",
            "html_attachment_obfuscation",
            "zip_contains_risky_files",
        }
        if (
            is_executable_ext
            or any(f in critical_or_high for f in flags)
            or any(f.startswith(("executable_magic:", "magic_extension_mismatch:")) for f in flags)
        ):
            return "HIGH"

        medium_flags = {
            "declared_mime_mismatch",
            "office_macros_detected",
            "encrypted_zip_entries",
            "pdf_open_action",
            "pdf_embedded_files",
            "html_attachment_script",
            "html_attachment_form",
            "html_attachment_meta_refresh",
            "high_entropy_payload",
        }
        if any(f in medium_flags for f in flags) or any(
            f.startswith("risky_extension:") for f in flags
        ):
            return "MEDIUM"
        return "INFO"

    @staticmethod
    def _build_findings(items: list[InspectedAttachment]) -> list[AttachmentFindingSignal]:
        findings: list[AttachmentFindingSignal] = []

        for att in items:
            label = att.filename or f"attachment #{att.index}"

            if att.has_double_extension or att.has_rtl_override:
                findings.append(
                    AttachmentFindingSignal(
                        finding_type="attachment_double_extension",
                        title=f"Suspicious filename masquerading on '{label}'",
                        description=(
                            f"Attachment '{label}' uses double-extension or RTL override naming "
                            f"(chain: {' -> '.join(att.extension_chain)})."
                        ),
                        severity="HIGH",
                        evidence={
                            "filename": att.filename,
                            "extension_chain": att.extension_chain,
                            "has_rtl_override": att.has_rtl_override,
                            "sha256": att.sha256,
                        },
                    )
                )

            if att.magic_vs_extension_mismatch or att.declared_mime_mismatch:
                findings.append(
                    AttachmentFindingSignal(
                        finding_type="attachment_type_spoofing",
                        title=f"Magic/MIME type mismatch on '{label}'",
                        description=(
                            f"Attachment '{label}' declares extension '{att.declared_extension}' / "
                            f"MIME '{att.declared_content_type}', but magic inspection detected "
                            f"'{att.detected_magic_type}'."
                        ),
                        severity="HIGH" if att.magic_vs_extension_mismatch else "MEDIUM",
                        evidence={
                            "filename": att.filename,
                            "declared_extension": att.declared_extension,
                            "declared_content_type": att.declared_content_type,
                            "detected_magic_type": att.detected_magic_type,
                            "sha256": att.sha256,
                        },
                    )
                )

            if att.is_risky_extension or att.detected_magic_type in {
                "pe_executable",
                "elf_executable",
                "macho_executable",
                "lnk_shortcut",
            }:
                findings.append(
                    AttachmentFindingSignal(
                        finding_type="risky_executable_attachment",
                        title=f"Risky executable or script attachment '{label}'",
                        description=(
                            f"Attachment '{label}' has risky type ({att.detected_magic_type}, "
                            f"ext={att.declared_extension})."
                        ),
                        severity="HIGH",
                        evidence={
                            "filename": att.filename,
                            "declared_extension": att.declared_extension,
                            "detected_magic_type": att.detected_magic_type,
                            "sha256": att.sha256,
                        },
                    )
                )

            if att.zip_report and (
                att.zip_report.bomb_detected
                or att.zip_report.risky_inner_files
                or att.zip_report.encrypted_entries
            ):
                sev = "HIGH" if (att.zip_report.bomb_detected or att.zip_report.risky_inner_files) else "MEDIUM"
                findings.append(
                    AttachmentFindingSignal(
                        finding_type="zip_archive_risk",
                        title=f"Suspicious ZIP archive '{label}'",
                        description=(
                            f"In-memory ZIP guard inspected {att.zip_report.entry_count} entries "
                            f"(ratio={att.zip_report.compression_ratio}x, bomb={att.zip_report.bomb_detected})."
                        ),
                        severity=sev,
                        evidence={
                            "filename": att.filename,
                            "bomb_detected": att.zip_report.bomb_detected,
                            "bomb_reasons": att.zip_report.bomb_reasons,
                            "encrypted_entries": att.zip_report.encrypted_entries,
                            "risky_inner_files": att.zip_report.risky_inner_files,
                            "sha256": att.sha256,
                        },
                    )
                )

            if att.macro_report and (att.macro_report.has_macros or att.macro_report.dde_detected):
                sev = (
                    "HIGH"
                    if (att.macro_report.auto_exec_triggers or att.macro_report.dde_detected or att.macro_report.suspicious_keywords)
                    else "MEDIUM"
                )
                findings.append(
                    AttachmentFindingSignal(
                        finding_type="office_macro_detected",
                        title=f"Office macro or DDE detected in '{label}'",
                        description=(
                            f"Static {att.macro_report.backend} scan found macros/DDE "
                            f"(auto_exec={att.macro_report.auto_exec_triggers}, "
                            f"keywords={att.macro_report.suspicious_keywords})."
                        ),
                        severity=sev,
                        evidence={
                            "filename": att.filename,
                            "backend": att.macro_report.backend,
                            "vba_streams": att.macro_report.vba_streams,
                            "auto_exec_triggers": att.macro_report.auto_exec_triggers,
                            "suspicious_keywords": att.macro_report.suspicious_keywords,
                            "dde_detected": att.macro_report.dde_detected,
                            "sha256": att.sha256,
                        },
                    )
                )

            if att.pdf_report and (
                att.pdf_report.has_javascript
                or att.pdf_report.has_launch_action
                or att.pdf_report.has_open_action
                or att.pdf_report.has_embedded_files
            ):
                sev = "HIGH" if (att.pdf_report.has_javascript or att.pdf_report.has_launch_action) else "MEDIUM"
                findings.append(
                    AttachmentFindingSignal(
                        finding_type="pdf_active_content",
                        title=f"PDF active content tokens in '{label}'",
                        description=(
                            f"Static PDF scan detected: {', '.join(att.pdf_report.suspicious_tokens)}."
                        ),
                        severity=sev,
                        evidence={
                            "filename": att.filename,
                            "suspicious_tokens": att.pdf_report.suspicious_tokens,
                            "sha256": att.sha256,
                        },
                    )
                )

            if att.html_report and (
                att.html_report.has_script
                or att.html_report.has_form
                or att.html_report.has_obfuscation
                or att.html_report.has_meta_refresh
            ):
                sev = "HIGH" if att.html_report.has_obfuscation else "MEDIUM"
                findings.append(
                    AttachmentFindingSignal(
                        finding_type="html_attachment_active_content",
                        title=f"HTML/SVG attachment active content in '{label}'",
                        description=(
                            f"Static HTML/SVG scan detected: {', '.join(att.html_report.suspicious_tokens)}."
                        ),
                        severity=sev,
                        evidence={
                            "filename": att.filename,
                            "suspicious_tokens": att.html_report.suspicious_tokens,
                            "defanged_urls": att.html_report.defanged_urls,
                            "sha256": att.sha256,
                        },
                    )
                )

        return findings

    @classmethod
    def _finalize(cls, items: list[InspectedAttachment]) -> AttachmentInspectionResult:
        findings = cls._build_findings(items)
        suspicious_count = sum(1 for a in items if a.risk_level in {"HIGH", "MEDIUM"})
        mismatch_count = sum(
            1 for a in items if a.magic_vs_extension_mismatch or a.declared_mime_mismatch
        )
        double_ext_count = sum(1 for a in items if a.has_double_extension)
        macro_count = sum(
            1 for a in items if a.macro_report and (a.macro_report.has_macros or a.macro_report.dde_detected)
        )
        zip_bomb_count = sum(
            1 for a in items if a.zip_report and a.zip_report.bomb_detected
        )

        summary = (
            f"Inspected {len(items)} attachment(s) in memory: "
            f"{suspicious_count} suspicious, {mismatch_count} mismatch(es), "
            f"{double_ext_count} double extension(s), {macro_count} macro(s), "
            f"{zip_bomb_count} ZIP bomb(s); executed=False, written_to_disk=False."
        )

        return AttachmentInspectionResult(
            analysis_mode="offline",
            executed=False,
            written_to_disk=False,
            attachment_count=len(items),
            suspicious_count=suspicious_count,
            mismatch_count=mismatch_count,
            double_extension_count=double_ext_count,
            macro_count=macro_count,
            zip_bomb_count=zip_bomb_count,
            attachments=items,
            findings=findings,
            summary=summary,
        )


def inspect_email_attachments(raw_email: bytes | str) -> AttachmentInspectionResult:
    """Convenience helper to inspect all attachments in a raw email in memory."""
    return AttachmentInspector().inspect_raw_email(raw_email)


def inspect_attachment_bytes(
    payload: bytes,
    *,
    filename: str | None = None,
    declared_content_type: str = "application/octet-stream",
) -> AttachmentInspectionResult:
    """Convenience helper to inspect a single attachment payload in memory."""
    return AttachmentInspector().inspect_bytes(
        payload,
        filename=filename,
        declared_content_type=declared_content_type,
    )
