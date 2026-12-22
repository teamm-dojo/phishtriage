"""High-level orchestration service for PhishTriage Module 10 (IOC Engine)."""

from __future__ import annotations

import csv
import io
import sqlite3
from pathlib import Path
from typing import Any

from app.attachments import AttachmentInspector
from app.auth import analyze_email_auth
from app.ioc.correlator import IOCCorrelator
from app.ioc.extractor import IOCExtractor
from app.ioc.feed_loader import ThreatFeedLoader
from app.ioc.models import (
    DEFAULT_MAX_FEED_FILE_BYTES,
    DEFAULT_MAX_FEED_RECORDS,
    IOCExtractionReport,
)
from app.ioc.normalizer import IOCNormalizer
from app.ioc.repository import IOCRepository
from app.ioc.validator import sanitize_csv_cell
from app.storage.exceptions import CaseNotFoundError
from app.urls import analyze_email_urls


class IOCService:
    """Unified facade combining extraction, persistence, correlation, feeds, and safe export."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        feeds_dir: Path | str | None = None,
        max_feed_bytes: int = DEFAULT_MAX_FEED_FILE_BYTES,
        max_feed_records: int = DEFAULT_MAX_FEED_RECORDS,
    ) -> None:
        self.normalizer = IOCNormalizer()
        self.extractor = IOCExtractor(normalizer=self.normalizer)
        self.repository = IOCRepository(conn)
        self.correlator = IOCCorrelator(self.repository)
        self.feed_loader = ThreatFeedLoader(
            repository=self.repository,
            normalizer=self.normalizer,
            feeds_dir=feeds_dir,
            max_file_bytes=max_feed_bytes,
            max_records=max_feed_records,
        )

    def extract_and_optionally_persist(
        self,
        *,
        parsed_email: Any,
        auth_result: Any = None,
        url_result: Any = None,
        attachment_result: Any = None,
        yara_report: Any = None,
        rule_report: Any = None,
        persisted_yara_findings: list[dict[str, Any]] | None = None,
        persisted_rule_findings: list[dict[str, Any]] | None = None,
        case_id: int | None = None,
        persist: bool = False,
        provenance: str = "live_extraction",
    ) -> dict[str, Any]:
        """Extract IOCs from analyzer outputs and persist only when ``persist=True``."""
        report: IOCExtractionReport = self.extractor.extract_from_email(
            parsed_email=parsed_email,
            auth_result=auth_result,
            url_result=url_result,
            attachment_result=attachment_result,
            yara_report=yara_report,
            rule_report=rule_report,
            persisted_yara_findings=persisted_yara_findings,
            persisted_rule_findings=persisted_rule_findings,
            case_id=case_id if persist else None,
            provenance=provenance,
        )
        persistence_summary: dict[str, int] | None = None
        if persist and case_id is not None:
            persistence_summary = self.repository.record_observations(
                report.observations, case_id=case_id
            )

        # Match extracted IOCs against local offline feeds without creating case links
        ioc_ids = [ind.ioc_id for ind in report.indicators]
        feed_matches = self.repository.match_iocs_against_feeds(ioc_ids)

        payload = report.to_dict()
        payload["persisted"] = bool(persist and case_id is not None)
        payload["case_id"] = case_id if persist else None
        payload["persistence_summary"] = persistence_summary
        payload["feed_matches"] = {
            iid: {
                "status": status,
                "matches": [m.to_dict() for m in entries],
            }
            for iid, (status, entries) in feed_matches.items()
        }
        return payload

    def index_existing_case(self, case_id: int) -> dict[str, Any]:
        """Idempotently extract and index IOCs for a stored historical case.

        Reuses stored parsed email metadata and persisted Module 08/09 findings without
        rescanning attachments or claiming raw attachment bytes were re-inspected.
        """
        conn = self.repository._conn  # noqa: SLF001
        row = conn.execute(
            "SELECT id, case_reference, parsed_email_json, created_at FROM cases WHERE id = ?",
            (case_id,),
        ).fetchone()
        if row is None:
            raise CaseNotFoundError(f"Case {case_id} not found.")

        import json

        parsed_dict = json.loads(row["parsed_email_json"])
        finding_rows = conn.execute(
            "SELECT source_module, finding_type, title, description, severity, evidence_json "
            "FROM findings WHERE case_id = ? ORDER BY id ASC",
            (case_id,),
        ).fetchall()

        persisted_yara: list[dict[str, Any]] = []
        persisted_rules: list[dict[str, Any]] = []
        for fr in finding_rows:
            ev = json.loads(fr["evidence_json"]) if fr["evidence_json"] else None
            item = {
                "source_module": str(fr["source_module"]),
                "finding_type": str(fr["finding_type"]),
                "title": str(fr["title"]),
                "description": fr["description"],
                "severity": str(fr["severity"]),
                "evidence": ev,
            }
            if fr["source_module"] == "yara_engine":
                persisted_yara.append(item)
            elif fr["source_module"] == "rule_engine":
                persisted_rules.append(item)

        # Reuse stored offline metadata (no network, no attachment rescan)
        auth_obj = analyze_email_auth(parsed_dict, enable_dns=False)
        url_obj = analyze_email_urls(parsed_dict)
        att_obj = AttachmentInspector().inspect_parsed_metadata(parsed_dict)

        return self.extract_and_optionally_persist(
            parsed_email=parsed_dict,
            auth_result=auth_obj,
            url_result=url_obj,
            attachment_result=att_obj,
            yara_report=None,
            rule_report=None,
            persisted_yara_findings=persisted_yara,
            persisted_rule_findings=persisted_rules,
            case_id=int(row["id"]),
            persist=True,
            provenance="historical_case_metadata",
        )

    def index_all_cases(self, *, limit: int = 500) -> dict[str, Any]:
        """Batch-index existing stored cases idempotently."""
        bounded = max(1, min(limit, 5000))
        rows = self.repository._conn.execute(  # noqa: SLF001
            "SELECT id FROM cases ORDER BY id ASC LIMIT ?",
            (bounded,),
        ).fetchall()
        indexed = 0
        total_inserted = 0
        total_skipped = 0
        for r in rows:
            res = self.index_existing_case(int(r["id"]))
            indexed += 1
            ps = res.get("persistence_summary") or {}
            total_inserted += int(ps.get("inserted_occurrences", 0))
            total_skipped += int(ps.get("skipped_occurrences", 0))
        return {
            "cases_indexed": indexed,
            "inserted_occurrences": total_inserted,
            "skipped_duplicate_occurrences": total_skipped,
        }

    def export_iocs_csv(
        self,
        *,
        indicator_type: str | None = None,
        classification: str | None = None,
        feed_matched: bool | None = None,
        min_cases: int | None = None,
        search: str | None = None,
        max_rows: int = 500,
    ) -> str:
        """Export bounded, defanged IOC inventory to CSV with formula injection neutralization."""
        bounded = max(1, min(max_rows, 5000))
        items: list[dict[str, Any]] = []
        page = 1
        while len(items) < bounded:
            batch = self.repository.list_iocs(
                indicator_type=indicator_type,
                classification=classification,
                feed_matched=feed_matched,
                min_cases=min_cases,
                search=search,
                page=page,
                page_size=min(100, bounded - len(items)),
                max_page_size=100,
            )
            items.extend(batch.items)
            if page >= batch.total_pages or not batch.items:
                break
            page += 1

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            [
                "ioc_id",
                "type",
                "display_value",
                "classification",
                "significance",
                "distinct_case_count",
                "occurrence_count",
                "feed_match_status",
                "source_modules",
                "first_seen_at",
                "last_seen_at",
                "tags",
            ]
        )
        for item in items:
            writer.writerow(
                [
                    sanitize_csv_cell(item.get("ioc_id")),
                    sanitize_csv_cell(item.get("indicator_type")),
                    sanitize_csv_cell(item.get("display_value")),
                    sanitize_csv_cell(item.get("classification")),
                    sanitize_csv_cell(item.get("significance")),
                    item.get("distinct_case_count", 0),
                    item.get("occurrence_count", 0),
                    sanitize_csv_cell(item.get("feed_match_status")),
                    sanitize_csv_cell(",".join(item.get("source_modules") or [])),
                    sanitize_csv_cell(item.get("first_seen_at")),
                    sanitize_csv_cell(item.get("last_seen_at")),
                    sanitize_csv_cell(",".join(item.get("tags") or [])),
                ]
            )
        return output.getvalue()
