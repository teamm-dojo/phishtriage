"""Central ingestion service orchestrating validation, parsing, dedupe, and persistence."""

from __future__ import annotations

import hashlib
import secrets
import time
from typing import Any, BinaryIO

from app.attachments import inspect_email_attachments
from app.auth import analyze_email_auth
from app.detection import RuleEngine, YaraEngine
from app.escalation import EscalationAdvisor, EscalationService
from app.ioc import IOCExtractor, IOCRepository
from app.scoring import RiskScoringEngine, ScoringService
from app.ingestion.eml_reader import read_eml_bytes
from app.urls import analyze_email_urls
from app.ingestion.exceptions import IngestionError, ValidationError
from app.ingestion.mbox_reader import open_mbox_entries
from app.ingestion.models import (
    DuplicateInfo,
    IngestedMessageResult,
    IngestionBatchResult,
    IngestionLimits,
    SOURCE_EML_FILE,
    SOURCE_IMAP,
    SOURCE_MBOX_FILE,
    SOURCE_RAW_EMAIL,
    SOURCE_SYNTHETIC_SAMPLE,
)
from app.ingestion.sample_library import SampleLibrary
from app.ingestion.validators import validate_raw_size
from app.logger import logger
from app.parser import EmailParseError, parse_email
from app.storage import CaseRepository, StorageError
from app.storage.exceptions import ValidationError as StorageValidationError


def _new_batch_id() -> str:
    return f"ING-{secrets.token_hex(4).upper()}"


class IngestionService:
    """Unified offline email ingestion entrypoint for PhishTriage (Module 04).

    Reuses Module 02 (``parse_email``) for all RFC 5322/MIME parsing and
    Module 03 (``CaseRepository``) for optional case persistence.
    """

    def __init__(
        self,
        *,
        repository: CaseRepository | None = None,
        sample_library: SampleLibrary | None = None,
        limits: IngestionLimits | None = None,
        yara_engine: YaraEngine | None = None,
        rule_engine: RuleEngine | None = None,
    ) -> None:
        self._repo = repository
        self._sample_library = sample_library
        self._limits = limits or IngestionLimits()
        self._yara_engine = yara_engine
        self._rule_engine = rule_engine

    @property
    def limits(self) -> IngestionLimits:
        return self._limits

    # ------------------------------------------------------------------
    # Duplicate detection helper
    # ------------------------------------------------------------------

    def _check_duplicate(self, raw_sha256: str, seen_in_batch: set[str]) -> DuplicateInfo:
        in_batch = raw_sha256 in seen_in_batch
        existing_refs: list[str] = []
        if self._repo is not None:
            try:
                existing_refs = self._repo.find_case_references_by_sha256(raw_sha256)
            except Exception:
                existing_refs = []
        seen_in_batch.add(raw_sha256)
        return DuplicateInfo(in_batch=in_batch, existing_case_references=existing_refs)

    # ------------------------------------------------------------------
    # Single-message processing helper
    # ------------------------------------------------------------------

    def _process_single_message(
        self,
        *,
        index: int,
        raw_bytes: bytes,
        seen_in_batch: set[str],
        save_as_case: bool,
        include_parsed_email: bool,
        title: str | None = None,
        priority: str = "MEDIUM",
        actor: str | None = None,
        skip_duplicates: bool = False,
    ) -> IngestedMessageResult:
        raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        duplicate = self._check_duplicate(raw_sha256, seen_in_batch)
        warnings: list[str] = []

        if duplicate.in_batch:
            warnings.append("Duplicate message fingerprint detected within the same batch.")
        if duplicate.existing_case_references:
            warnings.append(
                f"Matching case(s) already exist: {', '.join(duplicate.existing_case_references[:5])}."
            )

        if skip_duplicates and duplicate.is_duplicate:
            warnings.append("Skipped message because skip_duplicates was enabled.")
            return IngestedMessageResult(
                index=index,
                status="SKIPPED",
                raw_sha256=raw_sha256,
                raw_size_bytes=len(raw_bytes),
                duplicate=duplicate,
                warnings=warnings,
            )

        try:
            parsed = parse_email(raw_bytes)
        except EmailParseError as exc:
            return IngestedMessageResult(
                index=index,
                status="FAILED",
                raw_sha256=raw_sha256,
                raw_size_bytes=len(raw_bytes),
                duplicate=duplicate,
                warnings=warnings,
                error=str(exc),
            )
        except Exception as exc:
            logger.warning("Unexpected parser error during ingestion item=%d: %s", index, type(exc).__name__)
            return IngestedMessageResult(
                index=index,
                status="FAILED",
                raw_sha256=raw_sha256,
                raw_size_bytes=len(raw_bytes),
                duplicate=duplicate,
                warnings=warnings,
                error="Email could not be parsed due to malformed structure.",
            )

        sender_addr = parsed.headers.sender.address if parsed.headers.sender else None
        auth_obj = analyze_email_auth(parsed, enable_dns=False)
        auth_dict = auth_obj.to_dict()
        url_obj = analyze_email_urls(parsed)
        url_dict = url_obj.to_dict()
        att_obj = inspect_email_attachments(raw_bytes)
        att_dict = att_obj.to_dict()
        yara_engine = self._yara_engine if self._yara_engine is not None else YaraEngine()
        yara_report = yara_engine.scan_email(raw_bytes, parsed_email=parsed)
        yara_dict = yara_report.to_dict()
        rule_engine = self._rule_engine if self._rule_engine is not None else RuleEngine()
        rule_report = rule_engine.evaluate_email(
            parsed_email=parsed,
            auth_result=auth_obj,
            url_result=url_obj,
            attachment_result=att_obj,
            yara_report=yara_report,
        )
        rule_dict = rule_report.to_dict()
        ioc_report = IOCExtractor().extract_from_email(
            parsed_email=parsed,
            auth_result=auth_obj,
            url_result=url_obj,
            attachment_result=att_obj,
            yara_report=yara_report,
            rule_report=rule_report,
            provenance="live_extraction",
        )
        ioc_dict = ioc_report.to_dict()
        feed_matches_map: dict[str, Any] | None = None
        if self._repo is not None:
            try:
                ioc_repo = IOCRepository(self._repo._conn)  # noqa: SLF001
                raw_fm = ioc_repo.match_iocs_against_feeds(
                    [ind.ioc_id for ind in ioc_report.indicators]
                )
                feed_matches_map = {
                    iid: {
                        "status": st,
                        "matches": [m.to_dict() for m in entries],
                    }
                    for iid, (st, entries) in raw_fm.items()
                }
            except Exception:
                feed_matches_map = None

        risk_obj = RiskScoringEngine().score_from_reports(
            rule_report=rule_report,
            ioc_report=ioc_report,
            feed_matches=feed_matches_map,
            parsed_email=parsed,
            auth_result=auth_obj,
            url_result=url_obj,
            attachment_result=att_obj,
            yara_report=yara_report,
        )
        risk_dict = risk_obj.to_dict()
        ioc_with_feeds = dict(ioc_dict)
        if feed_matches_map is not None:
            ioc_with_feeds["feed_matches"] = feed_matches_map
        recipient_addr = parsed.headers.to[0].address if parsed.headers.to else None
        escalation_obj = EscalationAdvisor().advise(
            assessment=risk_obj,
            ioc_report=ioc_with_feeds,
            subject=parsed.headers.subject,
            sender=sender_addr,
            recipient=recipient_addr,
        )
        escalation_dict = escalation_obj.to_dict()
        parsed_payload = parsed.to_dict() if include_parsed_email else None
        if parsed_payload is not None:
            parsed_payload["email_auth"] = auth_dict
            parsed_payload["url_analysis"] = url_dict
            parsed_payload["attachment_inspection"] = att_dict
            parsed_payload["yara_scan"] = yara_dict
            parsed_payload["rule_evaluation"] = rule_dict
            parsed_payload["ioc_extraction"] = ioc_dict
            parsed_payload["risk_assessment"] = risk_dict
            parsed_payload["escalation_plan"] = escalation_dict

        result = IngestedMessageResult(
            index=index,
            status="PARSED",
            raw_sha256=parsed.raw_sha256 or raw_sha256,
            raw_size_bytes=parsed.raw_size_bytes,
            subject=parsed.headers.subject,
            sender=sender_addr,
            message_id=parsed.headers.message_id,
            attachment_count=len(parsed.attachments),
            hop_count=parsed.delivery_path.hop_count,
            sender_mismatch=parsed.headers.sender_mismatch,
            email_auth=auth_dict,
            url_analysis=url_dict,
            attachment_inspection=att_dict,
            yara_scan=yara_dict,
            rule_evaluation=rule_dict,
            ioc_extraction=ioc_dict,
            risk_assessment=risk_dict,
            escalation_plan=escalation_dict,
            parsed_email=parsed_payload,
            duplicate=duplicate,
            warnings=warnings,
        )

        if parsed.headers.sender_mismatch:
            result.warnings.append("Sender header mismatch detected during parsing.")
        if parsed.delivery_path.anomalies:
            result.warnings.append(
                f"Delivery path anomalies detected ({len(parsed.delivery_path.anomalies)})."
            )
        if auth_dict.get("domain_alignment") == "mismatch":
            result.warnings.append("Email authentication domain alignment mismatch detected.")
        if any(
            (auth_dict.get(m) or {}).get("reported_result") in {"fail", "softfail"}
            for m in ("spf", "dkim", "dmarc")
        ):
            result.warnings.append("Reported email authentication failure(s) present.")
        if url_dict.get("anchor_mismatch_count", 0) > 0:
            result.warnings.append("Misleading anchor text vs destination URL mismatch detected.")
        if url_dict.get("suspicious_url_count", 0) > 0:
            result.warnings.append(
                f"Suspicious defanged URLs detected ({url_dict['suspicious_url_count']})."
            )
        if att_dict.get("suspicious_count", 0) > 0:
            result.warnings.append(
                f"Suspicious attachment(s) flagged ({att_dict['suspicious_count']})."
            )
        if att_dict.get("macro_count", 0) > 0:
            result.warnings.append("Office macro or DDE detected in attachment.")
        if att_dict.get("zip_bomb_count", 0) > 0:
            result.warnings.append("ZIP bomb guard triggered on archive attachment.")
        if yara_dict.get("matched_rule_count", 0) > 0:
            result.warnings.append(
                f"YARA rule match(es) detected ({yara_dict['matched_rule_count']} rule(s))."
            )
        if yara_dict.get("targets_timed_out", 0) > 0:
            result.warnings.append("One or more YARA scans timed out.")
        if not yara_dict.get("yara_available", True):
            result.warnings.append("YARA engine unavailable during ingestion.")

        if rule_dict.get("rules_matched", 0) > 0:
            result.warnings.append(
                f"Detection rule(s) matched ({rule_dict['rules_matched']} rule(s))."
            )

        if save_as_case:
            if self._repo is None:
                result.warnings.append("Case repository unavailable; message was parsed only.")
            else:
                try:
                    record = self._repo.create_case(
                        parsed,
                        raw_sha256=result.raw_sha256,
                        title=title,
                        priority=priority,
                        actor=actor,
                        raw_email=raw_bytes,
                        yara_engine=yara_engine,
                        rule_engine=rule_engine,
                        precomputed_analysis={
                            "auth_result": auth_obj,
                            "url_result": url_obj,
                            "attachment_result": att_obj,
                            "yara_report": yara_report,
                            "rule_report": rule_report,
                        },
                    )
                    result.persisted = True
                    result.case_id = record.id
                    result.case_reference = record.case_reference
                    try:
                        persisted_assessment = ScoringService(self._repo._conn).get_case_assessment(  # noqa: SLF001
                            record.id
                        )
                        result.risk_assessment = persisted_assessment.to_dict()
                    except Exception:
                        pass
                    try:
                        persisted_esc = EscalationService(self._repo._conn).get_case_escalation(  # noqa: SLF001
                            record.id
                        )
                        result.escalation_plan = persisted_esc.to_dict()
                    except Exception:
                        pass
                except (StorageValidationError, StorageError) as exc:
                    logger.warning(
                        "Failed to persist ingested message index=%d: %s",
                        index,
                        type(exc).__name__,
                    )
                    result.warnings.append("Message parsed successfully, but persistence failed.")
                    result.error = (
                        str(exc)
                        if isinstance(exc, StorageValidationError)
                        else "Database error while saving case."
                    )

        return result

    @staticmethod
    def _build_batch_result(
        *,
        batch_id: str,
        source_type: str,
        source_name: str,
        total_discovered: int | None,
        truncated: bool,
        start_time: float,
        items: list[IngestedMessageResult],
        warnings: list[str] | None = None,
    ) -> IngestionBatchResult:
        duration_ms = (time.perf_counter() - start_time) * 1000.0
        parsed_count = sum(1 for i in items if i.status == "PARSED")
        persisted_count = sum(1 for i in items if i.persisted)
        failed_count = sum(1 for i in items if i.status == "FAILED")
        skipped_count = sum(1 for i in items if i.status == "SKIPPED")
        duplicate_count = sum(1 for i in items if i.duplicate.is_duplicate)

        batch = IngestionBatchResult(
            batch_id=batch_id,
            source_type=source_type,
            source_name=source_name,
            total_discovered=total_discovered,
            processed_count=len(items),
            parsed_count=parsed_count,
            persisted_count=persisted_count,
            failed_count=failed_count,
            skipped_count=skipped_count,
            duplicate_count=duplicate_count,
            truncated=truncated,
            duration_ms=duration_ms,
            warnings=list(warnings or []),
            items=items,
        )
        logger.info(
            "Ingestion batch=%s source=%s processed=%d parsed=%d persisted=%d failed=%d skipped=%d dupes=%d truncated=%s duration_ms=%.1f",
            batch.batch_id,
            batch.source_type,
            batch.processed_count,
            batch.parsed_count,
            batch.persisted_count,
            batch.failed_count,
            batch.skipped_count,
            batch.duplicate_count,
            batch.truncated,
            batch.duration_ms,
        )
        return batch

    # ------------------------------------------------------------------
    # Public ingestion methods
    # ------------------------------------------------------------------

    def ingest_eml(
        self,
        raw_bytes: bytes,
        *,
        filename: str | None = None,
        save_as_case: bool = False,
        title: str | None = None,
        priority: str = "MEDIUM",
        actor: str | None = None,
        skip_duplicates: bool = False,
        source_type: str = SOURCE_EML_FILE,
    ) -> IngestionBatchResult:
        """Validate, parse, and optionally persist a single ``.eml`` message."""
        start = time.perf_counter()
        batch_id = _new_batch_id()
        data, display_name = read_eml_bytes(raw_bytes, limits=self._limits, filename=filename)

        item = self._process_single_message(
            index=1,
            raw_bytes=data,
            seen_in_batch=set(),
            save_as_case=save_as_case,
            include_parsed_email=True,
            title=title,
            priority=priority,
            actor=actor,
            skip_duplicates=skip_duplicates,
        )
        return self._build_batch_result(
            batch_id=batch_id,
            source_type=source_type,
            source_name=display_name,
            total_discovered=1,
            truncated=False,
            start_time=start,
            items=[item],
        )

    def ingest_raw(
        self,
        raw_email: bytes | str,
        *,
        save_as_case: bool = False,
        title: str | None = None,
        priority: str = "MEDIUM",
        actor: str | None = None,
        skip_duplicates: bool = False,
    ) -> IngestionBatchResult:
        """Validate, parse, and optionally persist raw RFC 5322 email text or bytes."""
        start = time.perf_counter()
        batch_id = _new_batch_id()

        if isinstance(raw_email, bytes):
            raw_bytes = raw_email
        elif isinstance(raw_email, str):
            raw_bytes = raw_email.encode("utf-8", errors="replace")
        else:
            raise ValidationError("raw_email must be a string or bytes.")

        validate_raw_size(len(raw_bytes), max_bytes=self._limits.max_upload_bytes, label="Raw email")
        validate_raw_size(len(raw_bytes), max_bytes=self._limits.max_message_bytes, label="Raw email message")
        if not raw_bytes.strip():
            raise ValidationError("Email content cannot be empty.")

        item = self._process_single_message(
            index=1,
            raw_bytes=raw_bytes,
            seen_in_batch=set(),
            save_as_case=save_as_case,
            include_parsed_email=True,
            title=title,
            priority=priority,
            actor=actor,
            skip_duplicates=skip_duplicates,
        )
        return self._build_batch_result(
            batch_id=batch_id,
            source_type=SOURCE_RAW_EMAIL,
            source_name="raw_email",
            total_discovered=1,
            truncated=False,
            start_time=start,
            items=[item],
        )

    def ingest_mbox(
        self,
        source: bytes | BinaryIO,
        *,
        filename: str | None = None,
        save_as_case: bool = False,
        priority: str = "MEDIUM",
        actor: str | None = None,
        max_messages: int | None = None,
        skip_duplicates: bool = False,
        include_parsed_email: bool = False,
        source_type: str = SOURCE_MBOX_FILE,
    ) -> IngestionBatchResult:
        """Incrementally read, parse, and optionally persist a Thunderbird MBOX file."""
        start = time.perf_counter()
        batch_id = _new_batch_id()
        seen_in_batch: set[str] = set()
        items: list[IngestedMessageResult] = []
        batch_warnings: list[str] = []

        with open_mbox_entries(
            source,
            limits=self._limits,
            filename=filename,
            max_messages=max_messages,
        ) as (display_name, total_discovered, effective_limit, entries):
            truncated = total_discovered > effective_limit
            if truncated:
                batch_warnings.append(
                    f"Mailbox contains {total_discovered} messages; processing truncated to limit of {effective_limit}."
                )

            for entry in entries:
                if entry.raw_bytes is None:
                    items.append(
                        IngestedMessageResult(
                            index=entry.index,
                            status="SKIPPED",
                            raw_size_bytes=entry.byte_length,
                            warnings=[entry.skipped_reason or "Message skipped."],
                        )
                    )
                    continue

                item = self._process_single_message(
                    index=entry.index,
                    raw_bytes=entry.raw_bytes,
                    seen_in_batch=seen_in_batch,
                    save_as_case=save_as_case,
                    include_parsed_email=include_parsed_email,
                    priority=priority,
                    actor=actor,
                    skip_duplicates=skip_duplicates,
                )
                items.append(item)

        return self._build_batch_result(
            batch_id=batch_id,
            source_type=source_type,
            source_name=display_name,
            total_discovered=total_discovered,
            truncated=truncated,
            start_time=start,
            items=items,
            warnings=batch_warnings,
        )

    def ingest_sample(
        self,
        sample_id: str,
        *,
        save_as_case: bool = False,
        title: str | None = None,
        priority: str = "MEDIUM",
        actor: str | None = None,
        max_messages: int | None = None,
        skip_duplicates: bool = False,
    ) -> IngestionBatchResult:
        """Load and ingest an allowlisted synthetic sample by manifest ID."""
        if self._sample_library is None:
            raise ValidationError("Sample library is not configured.")

        descriptor, raw_bytes = self._sample_library.load_sample_bytes(sample_id)
        display_name = descriptor.filename.rsplit("/", 1)[-1]

        if descriptor.source_type == SOURCE_MBOX_FILE:
            result = self.ingest_mbox(
                raw_bytes,
                filename=display_name,
                save_as_case=save_as_case,
                priority=priority,
                actor=actor,
                max_messages=max_messages,
                skip_duplicates=skip_duplicates,
                source_type=SOURCE_SYNTHETIC_SAMPLE,
            )
        else:
            result = self.ingest_eml(
                raw_bytes,
                filename=display_name,
                save_as_case=save_as_case,
                title=title or descriptor.name,
                priority=priority,
                actor=actor,
                skip_duplicates=skip_duplicates,
                source_type=SOURCE_SYNTHETIC_SAMPLE,
            )

        result.source_name = descriptor.id
        return result

    def ingest_imap_messages(
        self,
        raw_messages: list[bytes],
        *,
        source_name: str = "imap.gmail.com/INBOX",
        total_discovered: int | None = None,
        save_as_case: bool = True,
        include_parsed_email: bool = False,
        priority: str = "MEDIUM",
        actor: str | None = "gmail-imap-poller",
        skip_duplicates: bool = True,
        extra_warnings: list[str] | None = None,
    ) -> IngestionBatchResult:
        """Ingest raw RFC 5322 messages fetched from an IMAP mailbox into PhishTriage."""
        start = time.perf_counter()
        batch_id = _new_batch_id()
        seen_in_batch: set[str] = set()
        items: list[IngestedMessageResult] = []
        batch_warnings: list[str] = list(extra_warnings or [])

        for idx, raw_bytes in enumerate(raw_messages, start=1):
            try:
                validate_raw_size(
                    len(raw_bytes),
                    max_bytes=self._limits.max_message_bytes,
                    label="IMAP message",
                )
            except IngestionError as exc:
                items.append(
                    IngestedMessageResult(
                        index=idx,
                        status="FAILED",
                        raw_size_bytes=len(raw_bytes),
                        error=str(exc),
                    )
                )
                continue

            items.append(
                self._process_single_message(
                    index=idx,
                    raw_bytes=raw_bytes,
                    seen_in_batch=seen_in_batch,
                    save_as_case=save_as_case,
                    include_parsed_email=include_parsed_email,
                    priority=priority,
                    actor=actor,
                    skip_duplicates=skip_duplicates,
                )
            )

        discovered = total_discovered if total_discovered is not None else len(raw_messages)
        return self._build_batch_result(
            batch_id=batch_id,
            source_type=SOURCE_IMAP,
            source_name=source_name,
            total_discovered=discovered,
            truncated=discovered > len(raw_messages),
            start_time=start,
            items=items,
            warnings=batch_warnings,
        )
