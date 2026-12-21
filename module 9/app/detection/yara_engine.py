"""Native YARA Detection Engine for PhishTriage (Module 08).

All scanning is strictly offline and in memory. Never executes attachments,
writes decoded attachment bytes to disk, sends emails, or fetches URLs.
"""

from __future__ import annotations

import math
import time
from pathlib import Path
from typing import Any

from app.attachments.inspector import extract_raw_attachments_from_email
from app.detection.exceptions import (
    YaraRuleError,
    YaraUnavailableError,
    YaraValidationError,
)
from app.detection.yara_loader import (
    CompiledYaraBundle,
    compile_rule_sources,
    get_yara_module,
    get_yara_version,
    is_yara_available,
    load_and_compile_rules,
)
from app.detection.yara_models import (
    BACKEND_NATIVE_YARA,
    BACKEND_UNAVAILABLE,
    SCAN_TARGETS,
    YaraConfig,
    YaraEvidenceSnippet,
    YaraMatchResult,
    YaraRuleInventory,
    YaraRuleMetadata,
    YaraScanReport,
    YaraTargetScanResult,
    default_rules_dir,
)
from app.logger import logger
from app.parser import EmailParseError, parse_email
from app.parser.models import EmailBody, EmailHeaders, ParsedEmail


def _format_safe_evidence(
    raw_match: bytes,
    *,
    max_bytes: int,
) -> tuple[str, bool]:
    """Convert matched bytes into a bounded, safe printable ASCII preview."""
    truncated = len(raw_match) > max_bytes
    window = raw_match[:max_bytes]
    parts: list[str] = []
    for byte in window:
        if 32 <= byte <= 126:
            parts.append(chr(byte))
        else:
            parts.append(f"\\x{byte:02x}")
    preview = "".join(parts)
    if truncated:
        preview += "..."
    return preview, truncated


def _serialize_headers_for_scan(headers: EmailHeaders | dict[str, Any] | str | bytes) -> bytes:
    """Reconstruct a deterministic RFC 5322 header block in memory for YARA scanning."""
    if isinstance(headers, bytes):
        return headers
    if isinstance(headers, str):
        return headers.encode("utf-8", errors="replace")

    if isinstance(headers, EmailHeaders):
        header_dict = headers.to_dict()
    elif isinstance(headers, dict):
        header_dict = headers
    else:
        raise YaraValidationError("headers must be EmailHeaders, dict, str, bytes, or None.")

    unfolded = header_dict.get("unfolded_headers")
    lines: list[str] = []
    if isinstance(unfolded, dict) and unfolded:
        for name in sorted(unfolded.keys()):
            values = unfolded[name]
            if isinstance(values, list):
                for val in values:
                    lines.append(f"{name}: {val}")
            elif values is not None:
                lines.append(f"{name}: {values}")
        return "\r\n".join(lines).encode("utf-8", errors="replace")

    # Fallback reconstruction if unfolded_headers is absent
    if header_dict.get("subject"):
        lines.append(f"Subject: {header_dict['subject']}")
    sender = header_dict.get("sender")
    if isinstance(sender, dict) and sender.get("address"):
        dn = sender.get("display_name")
        addr = sender["address"]
        lines.append(f"From: {dn} <{addr}>" if dn else f"From: {addr}")
    reply_to = header_dict.get("reply_to") or []
    if isinstance(reply_to, list) and reply_to:
        rt_addrs = [
            f"{a['display_name']} <{a['address']}>" if a.get("display_name") else str(a["address"])
            for a in reply_to
            if isinstance(a, dict) and a.get("address")
        ]
        if rt_addrs:
            lines.append(f"Reply-To: {', '.join(rt_addrs)}")
    if header_dict.get("x_mailer"):
        lines.append(f"X-Mailer: {header_dict['x_mailer']}")
    for ar in header_dict.get("authentication_results") or []:
        lines.append(f"Authentication-Results: {ar}")
    return "\r\n".join(lines).encode("utf-8", errors="replace")


def _extract_body_text(body: EmailBody | dict[str, Any] | str | bytes, body_type: str) -> bytes | None:
    if isinstance(body, bytes):
        return body
    if isinstance(body, str):
        return body.encode("utf-8", errors="replace")

    if isinstance(body, EmailBody):
        body_dict = body.to_dict()
    elif isinstance(body, dict):
        body_dict = body
    else:
        raise YaraValidationError("body must be EmailBody, dict, str, bytes, or None.")

    field_name = "html" if body_type == "body_html" else "plain_text"
    value = body_dict.get(field_name)
    if value is None:
        return None
    if isinstance(value, bytes):
        return value
    return str(value).encode("utf-8", errors="replace")


class YaraEngine:
    """Reusable, in-memory, timeout-bounded native YARA detection engine."""

    def __init__(
        self,
        *,
        config: YaraConfig | None = None,
        bundle: CompiledYaraBundle | None = None,
        approved_base: Path | None = None,
        auto_load: bool = True,
    ) -> None:
        self._config = config or YaraConfig()
        self._approved_base = Path(approved_base) if approved_base is not None else default_rules_dir()
        if bundle is not None:
            self._bundle = bundle
        elif auto_load:
            self._bundle = self._load_initial_bundle()
        else:
            self._bundle = CompiledYaraBundle(
                yara_available=is_yara_available(),
                backend=BACKEND_NATIVE_YARA if is_yara_available() else BACKEND_UNAVAILABLE,
                yara_version=get_yara_version(),
                rules_dir=str(self._config.rules_dir or self._approved_base),
            )

    @property
    def config(self) -> YaraConfig:
        return self._config

    def _load_initial_bundle(self) -> CompiledYaraBundle:
        rules_dir = self._config.rules_dir or self._approved_base
        try:
            bundle = load_and_compile_rules(
                rules_dir,
                approved_base=self._approved_base,
                require_full_meta=True,
            )
            logger.info(
                "YARA engine initialized: available=%s backend=%s rules=%d targets=%s",
                bundle.yara_available,
                bundle.backend,
                bundle.inventory.rule_count,
                bundle.inventory.namespaces,
            )
            return bundle
        except YaraRuleError as exc:
            logger.error("YARA rule compilation failed during initialization: %s", exc)
            raise

    def is_available(self) -> bool:
        """Return True if native yara-python is loaded and ready."""
        return bool(self._bundle.yara_available and is_yara_available())

    def get_rule_inventory(self) -> YaraRuleInventory:
        """Return structured metadata inventory for compiled rules."""
        return self._bundle.inventory

    def validate_rules(
        self,
        *,
        rules_dir: Path | str | None = None,
        sources: dict[str, str] | None = None,
        require_full_meta: bool = True,
    ) -> YaraRuleInventory:
        """Validate and compile rules without replacing the active engine bundle."""
        if sources is not None:
            bundle = compile_rule_sources(
                sources,
                require_full_meta=require_full_meta,
                rules_dir_label="<validation>",
            )
            return bundle.inventory

        target_dir = rules_dir or self._config.rules_dir or self._approved_base
        if not is_yara_available():
            raise YaraUnavailableError("Native yara-python library is not available.")
        bundle = load_and_compile_rules(
            target_dir,
            approved_base=self._approved_base,
            require_full_meta=require_full_meta,
        )
        return bundle.inventory

    def _effective_timeout(
        self,
        *,
        requested_timeout: int | None,
        deadline: float | None,
    ) -> tuple[int, bool]:
        """Compute native integer timeout capped by config and overall deadline."""
        timeout = self._config.scan_timeout_seconds
        if requested_timeout is not None:
            if isinstance(requested_timeout, bool) or not isinstance(requested_timeout, int) or requested_timeout <= 0:
                raise YaraValidationError("timeout must be a positive integer.")
            timeout = min(timeout, requested_timeout)
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return 0, True
            timeout = min(timeout, max(1, math.ceil(remaining)))
        return timeout, False

    def _build_matches(
        self,
        *,
        raw_matches: list[Any],
        target_type: str,
        target_id: str,
        attachment_filename: str | None,
        attachment_sha256: str | None,
        duration_ms: float,
    ) -> list[YaraMatchResult]:
        results: list[YaraMatchResult] = []
        max_strings = self._config.max_strings_per_match
        max_offsets = self._config.max_offsets_per_string
        max_ev = self._config.max_evidence_bytes

        for match in raw_matches:
            rule_id = str(getattr(match, "rule", "unknown"))
            namespace = str(getattr(match, "namespace", target_type))
            meta_obj: YaraRuleMetadata | None = self._bundle.rule_metadata_by_key.get(
                (namespace, rule_id)
            ) or self._bundle.rule_metadata_by_key.get((target_type, rule_id))
            raw_meta = getattr(match, "meta", {}) or {}
            tags = [str(t) for t in (getattr(match, "tags", []) or [])]

            severity = (
                meta_obj.severity
                if meta_obj
                else str(raw_meta.get("severity", "INFO")).upper()
            )
            description = (
                meta_obj.description
                if meta_obj
                else str(raw_meta.get("description", ""))
            )
            explanation = (
                meta_obj.explanation
                if meta_obj
                else str(raw_meta.get("explanation", ""))
            )
            rule_version = (
                meta_obj.version
                if meta_obj
                else str(raw_meta.get("version", ""))
            )

            matched_string_ids: list[str] = []
            match_offsets: list[dict[str, Any]] = []
            evidence: list[YaraEvidenceSnippet] = []
            warnings: list[str] = []

            raw_strings = list(getattr(match, "strings", []) or [])
            if len(raw_strings) > max_strings:
                warnings.append(
                    f"Matched string identifiers truncated to {max_strings} of {len(raw_strings)}."
                )

            for sm in raw_strings[:max_strings]:
                # yara-python >=4.3 returns StringMatch objects with .identifier & .instances
                if hasattr(sm, "identifier") and hasattr(sm, "instances"):
                    ident = str(sm.identifier)
                    matched_string_ids.append(ident)
                    instances = list(sm.instances)
                    if len(instances) > max_offsets:
                        warnings.append(
                            f"Offsets for {ident} truncated to {max_offsets} of {len(instances)}."
                        )
                    for inst in instances[:max_offsets]:
                        offset = int(getattr(inst, "offset", 0))
                        matched_bytes = bytes(getattr(inst, "matched_data", b""))
                        preview, truncated = _format_safe_evidence(matched_bytes, max_bytes=max_ev)
                        match_offsets.append({"identifier": ident, "offset": offset})
                        evidence.append(
                            YaraEvidenceSnippet(
                                identifier=ident,
                                offset=offset,
                                preview=preview,
                                truncated=truncated,
                            )
                        )
                elif isinstance(sm, tuple) and len(sm) >= 3:
                    # Legacy tuple format fallback: (offset, identifier, data)
                    offset, ident_raw, data_raw = sm[0], sm[1], sm[2]
                    ident = str(ident_raw)
                    if ident not in matched_string_ids:
                        matched_string_ids.append(ident)
                    matched_bytes = data_raw if isinstance(data_raw, (bytes, bytearray)) else str(data_raw).encode("utf-8", errors="replace")
                    preview, truncated = _format_safe_evidence(bytes(matched_bytes), max_bytes=max_ev)
                    match_offsets.append({"identifier": ident, "offset": int(offset)})
                    evidence.append(
                        YaraEvidenceSnippet(
                            identifier=ident,
                            offset=int(offset),
                            preview=preview,
                            truncated=truncated,
                        )
                    )

            results.append(
                YaraMatchResult(
                    status="MATCHED",
                    backend=self._bundle.backend,
                    target_type=target_type,
                    target_id=target_id,
                    rule_id=rule_id,
                    rule_namespace=target_type if namespace == "default" else namespace,
                    severity=severity,
                    description=description,
                    explanation=explanation,
                    rule_version=rule_version,
                    rule_tags=tags,
                    attachment_filename=attachment_filename,
                    attachment_sha256=attachment_sha256,
                    matched_strings=matched_string_ids,
                    match_offsets=match_offsets,
                    evidence=evidence,
                    scan_duration_ms=round(duration_ms, 2),
                    warnings=warnings,
                    errors=[],
                )
            )
        return results

    def scan_bytes(
        self,
        data: bytes | bytearray | None,
        *,
        target_type: str = "raw_email",
        target_id: str = "bytes",
        attachment_filename: str | None = None,
        attachment_sha256: str | None = None,
        timeout: int | None = None,
        deadline: float | None = None,
        rules_override: Any = None,
    ) -> YaraTargetScanResult:
        """Scan an in-memory bytes buffer against compiled rules for target_type."""
        if target_type not in SCAN_TARGETS:
            raise YaraValidationError(
                f"Invalid target_type '{target_type}'. Allowed: {', '.join(SCAN_TARGETS)}."
            )

        if not self.is_available():
            return YaraTargetScanResult(
                status="UNAVAILABLE",
                backend=BACKEND_UNAVAILABLE,
                target_type=target_type,
                target_id=target_id,
                attachment_filename=attachment_filename,
                attachment_sha256=attachment_sha256,
                warnings=["Native yara-python library is unavailable."],
            )

        if data is None:
            return YaraTargetScanResult(
                status="SKIPPED",
                backend=self._bundle.backend,
                target_type=target_type,
                target_id=target_id,
                attachment_filename=attachment_filename,
                attachment_sha256=attachment_sha256,
                warnings=["Target bytes are unavailable; scan skipped."],
            )

        if not isinstance(data, (bytes, bytearray)):
            raise YaraValidationError("Scan payload must be bytes or bytearray.")

        raw = bytes(data)
        size = len(raw)
        if size == 0:
            return YaraTargetScanResult(
                status="SKIPPED",
                backend=self._bundle.backend,
                target_type=target_type,
                target_id=target_id,
                attachment_filename=attachment_filename,
                attachment_sha256=attachment_sha256,
                input_size_bytes=0,
                warnings=["Empty target buffer; scan skipped."],
            )

        if size > self._config.max_input_bytes:
            return YaraTargetScanResult(
                status="SKIPPED",
                backend=self._bundle.backend,
                target_type=target_type,
                target_id=target_id,
                attachment_filename=attachment_filename,
                attachment_sha256=attachment_sha256,
                input_size_bytes=size,
                warnings=[
                    f"Target size ({size} bytes) exceeds maximum scan limit ({self._config.max_input_bytes} bytes)."
                ],
            )

        compiled = rules_override if rules_override is not None else self._bundle.compiled_by_target.get(target_type)
        if compiled is None:
            return YaraTargetScanResult(
                status="SKIPPED",
                backend=self._bundle.backend,
                target_type=target_type,
                target_id=target_id,
                attachment_filename=attachment_filename,
                attachment_sha256=attachment_sha256,
                input_size_bytes=size,
                warnings=[f"No compiled YARA rules available for target '{target_type}'."],
            )

        effective_timeout, budget_exhausted = self._effective_timeout(
            requested_timeout=timeout,
            deadline=deadline,
        )
        if budget_exhausted:
            return YaraTargetScanResult(
                status="TIMEOUT",
                backend=self._bundle.backend,
                target_type=target_type,
                target_id=target_id,
                attachment_filename=attachment_filename,
                attachment_sha256=attachment_sha256,
                input_size_bytes=size,
                warnings=["Overall YARA analysis time budget exhausted before scanning target."],
            )

        yara_mod = get_yara_module()
        timeout_exc_cls = getattr(yara_mod, "TimeoutError", TimeoutError) if yara_mod else TimeoutError
        yara_err_cls = getattr(yara_mod, "Error", Exception) if yara_mod else Exception

        t0 = time.perf_counter()
        try:
            raw_matches = compiled.match(data=raw, timeout=effective_timeout)
            duration_ms = (time.perf_counter() - t0) * 1000.0
        except timeout_exc_cls:
            duration_ms = (time.perf_counter() - t0) * 1000.0
            logger.warning(
                "YARA scan timed out: target=%s id=%s timeout=%ds duration_ms=%.1f",
                target_type,
                target_id,
                effective_timeout,
                duration_ms,
            )
            return YaraTargetScanResult(
                status="TIMEOUT",
                backend=self._bundle.backend,
                target_type=target_type,
                target_id=target_id,
                attachment_filename=attachment_filename,
                attachment_sha256=attachment_sha256,
                input_size_bytes=size,
                scan_duration_ms=round(duration_ms, 2),
                warnings=[f"YARA scan exceeded {effective_timeout}s timeout limit."],
            )
        except yara_err_cls as exc:
            duration_ms = (time.perf_counter() - t0) * 1000.0
            logger.warning(
                "YARA engine error: target=%s id=%s error=%s",
                target_type,
                target_id,
                type(exc).__name__,
            )
            return YaraTargetScanResult(
                status="ERROR",
                backend=self._bundle.backend,
                target_type=target_type,
                target_id=target_id,
                attachment_filename=attachment_filename,
                attachment_sha256=attachment_sha256,
                input_size_bytes=size,
                scan_duration_ms=round(duration_ms, 2),
                errors=[f"YARA scan failed: {type(exc).__name__}."],
            )
        except Exception as exc:
            duration_ms = (time.perf_counter() - t0) * 1000.0
            logger.error(
                "Unexpected YARA scan error: target=%s id=%s error=%s",
                target_type,
                target_id,
                type(exc).__name__,
            )
            return YaraTargetScanResult(
                status="ERROR",
                backend=self._bundle.backend,
                target_type=target_type,
                target_id=target_id,
                attachment_filename=attachment_filename,
                attachment_sha256=attachment_sha256,
                input_size_bytes=size,
                scan_duration_ms=round(duration_ms, 2),
                errors=["Unexpected error during YARA scan."],
            )

        if not raw_matches:
            return YaraTargetScanResult(
                status="NO_MATCH",
                backend=self._bundle.backend,
                target_type=target_type,
                target_id=target_id,
                attachment_filename=attachment_filename,
                attachment_sha256=attachment_sha256,
                input_size_bytes=size,
                scan_duration_ms=round(duration_ms, 2),
            )

        matches = self._build_matches(
            raw_matches=raw_matches,
            target_type=target_type,
            target_id=target_id,
            attachment_filename=attachment_filename,
            attachment_sha256=attachment_sha256,
            duration_ms=duration_ms,
        )
        return YaraTargetScanResult(
            status="MATCHED",
            backend=self._bundle.backend,
            target_type=target_type,
            target_id=target_id,
            attachment_filename=attachment_filename,
            attachment_sha256=attachment_sha256,
            input_size_bytes=size,
            scan_duration_ms=round(duration_ms, 2),
            matches=matches,
        )

    def scan_headers(
        self,
        headers: EmailHeaders | dict[str, Any] | str | bytes | None,
        *,
        target_id: str = "headers",
        timeout: int | None = None,
        deadline: float | None = None,
    ) -> YaraTargetScanResult:
        """Scan normalized or raw email headers in memory."""
        if headers is None:
            return self.scan_bytes(None, target_type="headers", target_id=target_id)
        data = _serialize_headers_for_scan(headers)
        return self.scan_bytes(
            data,
            target_type="headers",
            target_id=target_id,
            timeout=timeout,
            deadline=deadline,
        )

    def scan_body(
        self,
        body: EmailBody | dict[str, Any] | str | bytes | None,
        *,
        body_type: str = "body_text",
        target_id: str | None = None,
        timeout: int | None = None,
        deadline: float | None = None,
    ) -> YaraTargetScanResult:
        """Scan plain-text or HTML email body content in memory."""
        if body_type not in {"body_text", "body_html"}:
            raise YaraValidationError("body_type must be 'body_text' or 'body_html'.")
        resolved_id = target_id or body_type
        if body is None:
            return self.scan_bytes(None, target_type=body_type, target_id=resolved_id)
        data = _extract_body_text(body, body_type)
        return self.scan_bytes(
            data,
            target_type=body_type,
            target_id=resolved_id,
            timeout=timeout,
            deadline=deadline,
        )

    def scan_attachment(
        self,
        payload: bytes | bytearray | None,
        *,
        filename: str | None = None,
        sha256: str | None = None,
        index: int = 1,
        timeout: int | None = None,
        deadline: float | None = None,
    ) -> YaraTargetScanResult:
        """Scan decoded attachment bytes directly in memory (never written to disk)."""
        target_id = f"attachment:{index}"
        return self.scan_bytes(
            payload,
            target_type="attachment",
            target_id=target_id,
            attachment_filename=filename,
            attachment_sha256=sha256,
            timeout=timeout,
            deadline=deadline,
        )

    def scan_email(
        self,
        raw_email: bytes | str | None = None,
        *,
        parsed_email: ParsedEmail | dict[str, Any] | None = None,
        include_raw: bool = True,
        timeout: int | None = None,
    ) -> YaraScanReport:
        """Run a full offline, in-memory YARA scan across email sections and attachments."""
        t_start = time.perf_counter()
        deadline = time.monotonic() + self._config.total_budget_seconds

        if not self.is_available():
            return YaraScanReport(
                yara_available=False,
                backend=BACKEND_UNAVAILABLE,
                yara_version=None,
                status="UNAVAILABLE",
                rules_loaded=0,
                warnings=["Native yara-python library is unavailable; no scans were performed."],
                summary="YARA engine UNAVAILABLE (native yara-python not installed).",
            )

        raw_bytes: bytes | None = None
        if raw_email is not None:
            if isinstance(raw_email, bytes):
                raw_bytes = raw_email
            elif isinstance(raw_email, str):
                raw_bytes = raw_email.encode("utf-8", errors="replace")
            else:
                raise YaraValidationError("raw_email must be bytes, str, or None.")

        parsed_dict: dict[str, Any] | None = None
        warnings: list[str] = []
        errors: list[str] = []

        if isinstance(parsed_email, ParsedEmail):
            parsed_dict = parsed_email.to_dict()
        elif isinstance(parsed_email, dict):
            parsed_dict = parsed_email
        elif parsed_email is not None:
            raise YaraValidationError("parsed_email must be ParsedEmail, dict, or None.")

        if parsed_dict is None and raw_bytes is not None:
            try:
                parsed_dict = parse_email(raw_bytes).to_dict()
            except EmailParseError as exc:
                warnings.append(f"Email parser could not fully decode message: {exc}")

        if raw_bytes is None and parsed_dict is None:
            raise YaraValidationError("Provide raw_email or parsed_email to scan.")

        targets: list[YaraTargetScanResult] = []

        # 1. Raw email bytes (optional / when available)
        if include_raw and raw_bytes is not None:
            targets.append(
                self.scan_bytes(
                    raw_bytes,
                    target_type="raw_email",
                    target_id="raw_email",
                    timeout=timeout,
                    deadline=deadline,
                )
            )
        elif include_raw and raw_bytes is None:
            targets.append(
                YaraTargetScanResult(
                    status="SKIPPED",
                    backend=self._bundle.backend,
                    target_type="raw_email",
                    target_id="raw_email",
                    warnings=["Raw email bytes unavailable (metadata-only stored case)."],
                )
            )

        # 2. Headers, plain-text body, HTML body
        if parsed_dict is not None:
            targets.append(
                self.scan_headers(
                    parsed_dict.get("headers"),
                    target_id="headers",
                    timeout=timeout,
                    deadline=deadline,
                )
            )
            body_dict = parsed_dict.get("body") or {}
            targets.append(
                self.scan_body(
                    body_dict,
                    body_type="body_text",
                    target_id="body_text",
                    timeout=timeout,
                    deadline=deadline,
                )
            )
            targets.append(
                self.scan_body(
                    body_dict,
                    body_type="body_html",
                    target_id="body_html",
                    timeout=timeout,
                    deadline=deadline,
                )
            )

        # 3. Decoded attachment bytes via Module 07 (in memory, never written to disk)
        if raw_bytes is not None:
            try:
                att_pairs = extract_raw_attachments_from_email(raw_bytes)
            except Exception as exc:
                att_pairs = []
                errors.append(f"Attachment extraction failed: {type(exc).__name__}.")
                targets.append(
                    YaraTargetScanResult(
                        status="ERROR",
                        backend=self._bundle.backend,
                        target_type="attachment",
                        target_id="attachment:extraction",
                        errors=[f"In-memory attachment extraction failed: {type(exc).__name__}."],
                    )
                )

            for idx, (att_meta, payload) in enumerate(att_pairs, start=1):
                if idx > self._config.max_attachments:
                    targets.append(
                        YaraTargetScanResult(
                            status="SKIPPED",
                            backend=self._bundle.backend,
                            target_type="attachment",
                            target_id=f"attachment:{idx}",
                            attachment_filename=att_meta.filename,
                            attachment_sha256=att_meta.sha256,
                            input_size_bytes=len(payload),
                            warnings=[
                                f"Attachment limit ({self._config.max_attachments}) reached; scan skipped."
                            ],
                        )
                    )
                    continue
                targets.append(
                    self.scan_attachment(
                        payload,
                        filename=att_meta.filename,
                        sha256=att_meta.sha256,
                        index=idx,
                        timeout=timeout,
                        deadline=deadline,
                    )
                )
        elif parsed_dict is not None:
            # Metadata-only case: raw attachment bytes are not stored in SQLite
            for idx, att in enumerate(parsed_dict.get("attachments") or [], start=1):
                if not isinstance(att, dict):
                    continue
                targets.append(
                    YaraTargetScanResult(
                        status="SKIPPED",
                        backend=self._bundle.backend,
                        target_type="attachment",
                        target_id=f"attachment:{idx}",
                        attachment_filename=att.get("filename"),
                        attachment_sha256=att.get("sha256") or None,
                        input_size_bytes=int(att.get("size") or 0),
                        warnings=["Decoded attachment bytes unavailable for stored case; scan skipped."],
                    )
                )

        return self.build_report(targets=targets, start_time=t_start, warnings=warnings, errors=errors)

    def build_report(
        self,
        *,
        targets: list[YaraTargetScanResult],
        start_time: float | None = None,
        warnings: list[str] | None = None,
        errors: list[str] | None = None,
    ) -> YaraScanReport:
        """Aggregate per-target results into a typed YaraScanReport."""
        all_matches: list[YaraMatchResult] = []
        agg_warnings = list(warnings or [])
        agg_errors = list(errors or [])

        targets_scanned = 0
        targets_skipped = 0
        targets_timed_out = 0
        targets_errored = 0

        for t in targets:
            if t.status in {"MATCHED", "NO_MATCH"}:
                targets_scanned += 1
            elif t.status == "SKIPPED":
                targets_skipped += 1
            elif t.status == "TIMEOUT":
                targets_timed_out += 1
            elif t.status == "ERROR":
                targets_errored += 1
            all_matches.extend(t.matches)
            for w in t.warnings:
                if w not in agg_warnings:
                    agg_warnings.append(w)
            for e in t.errors:
                if e not in agg_errors:
                    agg_errors.append(e)

        matched_rule_ids = {m.rule_id for m in all_matches}

        if not self.is_available():
            overall_status = "UNAVAILABLE"
        elif all_matches:
            overall_status = "MATCHED"
        elif targets_timed_out > 0:
            overall_status = "TIMEOUT"
        elif targets_errored > 0:
            overall_status = "ERROR"
        elif targets_scanned > 0:
            overall_status = "NO_MATCH"
        else:
            overall_status = "SKIPPED"

        duration_ms = ((time.perf_counter() - start_time) * 1000.0) if start_time is not None else sum(
            t.scan_duration_ms for t in targets
        )

        summary = (
            f"YARA ({self._bundle.backend} {self._bundle.yara_version or 'unknown'}): "
            f"status={overall_status}, targets_scanned={targets_scanned}, "
            f"matched_rules={len(matched_rule_ids)}, matches={len(all_matches)}, "
            f"skipped={targets_skipped}, timeouts={targets_timed_out}, errors={targets_errored}."
        )

        return YaraScanReport(
            yara_available=self.is_available(),
            backend=self._bundle.backend,
            yara_version=self._bundle.yara_version,
            status=overall_status,
            analysis_mode="offline",
            executed=False,
            written_to_disk=False,
            rules_loaded=self._bundle.inventory.rule_count,
            targets_scanned=targets_scanned,
            targets_skipped=targets_skipped,
            targets_timed_out=targets_timed_out,
            targets_errored=targets_errored,
            matched_rule_count=len(matched_rule_ids),
            match_count=len(all_matches),
            total_duration_ms=round(duration_ms, 2),
            matches=all_matches,
            targets=targets,
            warnings=agg_warnings,
            errors=agg_errors,
            summary=summary,
        )
