"""Parameterized SQLite repository for Module 10 IOC registry, occurrences, and feeds."""

from __future__ import annotations

import json
import math
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any

from app.ioc.exceptions import IOCNotFoundError, IOCValidationError
from app.ioc.models import (
    DEFAULT_MAX_PAGE_SIZE,
    DEFAULT_MAX_SEARCH_LENGTH,
    DEFAULT_PAGE_SIZE,
    IOC_SORT_DIRECTIONS,
    IOC_SORT_FIELD_MAP,
    FeedImportSummary,
    FeedMatchEntry,
    FeedRecord,
    IOCObservation,
    IOCOccurrenceRecord,
    IOCRecord,
    PaginatedIOCs,
)
from app.ioc.normalizer import IOCNormalizer
from app.ioc.schema import apply_ioc_migrations
from app.ioc.validator import validate_classification, validate_ioc_type
from app.logger import logger
from app.storage.exceptions import StorageError

_LOCK_RETRY_ATTEMPTS = 5
_LOCK_RETRY_BASE_SLEEP = 0.02

_CLASSIFICATION_PRIORITY: dict[str, int] = {
    "unknown": 0,
    "benign": 1,
    "observed": 2,
    "redirect": 3,
    "spam": 4,
    "suspicious": 5,
    "feed_listed": 6,
    "impersonation": 7,
    "phishing": 8,
    "credential_phishing": 9,
    "malware": 10,
    "c2": 11,
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _json_loads_safe(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


def _merge_unique_list(existing: list[str], additions: list[str]) -> list[str]:
    result = list(existing)
    seen = set(existing)
    for item in additions:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _higher_classification(current: str, candidate: str) -> str:
    if _CLASSIFICATION_PRIORITY.get(candidate, 0) > _CLASSIFICATION_PRIORITY.get(current, 0):
        return candidate
    return current


def compute_indicator_significance(
    *,
    indicator_type: str,
    distinct_case_count: int,
    is_internal_or_special: bool,
    is_common_infrastructure: bool,
    feed_match_status: str,
    classification: str,
) -> tuple[str, str]:
    """Compute contextual correlation significance label (no final numerical risk score)."""
    if is_internal_or_special:
        return (
            "informational",
            "Internal, private, loopback, or documentation IP address; low cross-environment significance.",
        )
    if is_common_infrastructure:
        return (
            "informational",
            "Common public email or infrastructure provider; shared occurrence alone is not suspicious.",
        )
    if feed_match_status == "matched":
        if indicator_type == "sha256":
            return (
                "strong",
                "Exact SHA-256 file hash matches active offline threat intelligence feed.",
            )
        return (
            "strong" if distinct_case_count >= 2 else "moderate",
            f"Matches active offline threat intelligence feed across {distinct_case_count} case(s).",
        )
    if feed_match_status == "conflicting_match":
        return (
            "moderate",
            "Multiple feeds report conflicting classifications; analyst review required.",
        )
    if indicator_type == "sha256" and distinct_case_count >= 2:
        return (
            "strong",
            f"Exact attachment SHA-256 hash shared across {distinct_case_count} distinct cases (identical file content).",
        )
    if indicator_type == "url" and distinct_case_count >= 2:
        return (
            "strong" if classification == "suspicious" else "moderate",
            f"Identical normalized URL shared across {distinct_case_count} distinct cases.",
        )
    if indicator_type in {"domain", "ipv4", "ipv6"} and distinct_case_count >= 2:
        return (
            "moderate" if classification == "suspicious" else "weak",
            f"Normalized {indicator_type} shared across {distinct_case_count} distinct cases.",
        )
    if indicator_type in {"md5", "sha1"} and distinct_case_count >= 2:
        return (
            "moderate",
            f"Shared {indicator_type.upper()} file hash across {distinct_case_count} cases (SHA-256 preferred).",
        )
    if indicator_type == "email" and distinct_case_count >= 2:
        return (
            "weak",
            f"Shared email address observed across {distinct_case_count} distinct cases.",
        )
    if classification == "suspicious":
        return (
            "weak",
            "Flagged as suspicious within a single case; not yet correlated across multiple cases.",
        )
    return (
        "informational",
        "Observable recorded without cross-case correlation or active feed match.",
    )


class IOCRepository:
    """Concurrency-safe SQLite persistence layer for Module 10 IOC intelligence."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        apply_ioc_migrations(conn)

    def _run_write(self, fn: Any) -> Any:
        """Execute a callable inside BEGIN IMMEDIATE with bounded retry on SQLite locks."""
        for attempt in range(_LOCK_RETRY_ATTEMPTS):
            already_in_tx = self._conn.in_transaction
            try:
                if not already_in_tx:
                    self._conn.execute("BEGIN IMMEDIATE")
                result = fn()
                if not already_in_tx:
                    self._conn.execute("COMMIT")
                return result
            except sqlite3.OperationalError as exc:
                if not already_in_tx and self._conn.in_transaction:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt < _LOCK_RETRY_ATTEMPTS - 1:
                    time.sleep(_LOCK_RETRY_BASE_SLEEP * (2**attempt))
                    continue
                logger.error("IOC SQLite operational error: %s", type(exc).__name__)
                raise StorageError("Database error during IOC write operation.") from exc
            except Exception:
                if not already_in_tx and self._conn.in_transaction:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise

    # ------------------------------------------------------------------
    # Observation ingestion (atomic & idempotent)
    # ------------------------------------------------------------------

    def record_observations(
        self,
        observations: list[IOCObservation],
        *,
        case_id: int | None = None,
    ) -> dict[str, int]:
        """Atomically persist IOC registry rows, case links, and deduplicated occurrences."""
        if not observations:
            return {"inserted_occurrences": 0, "skipped_occurrences": 0, "iocs_touched": 0}

        def _op() -> dict[str, int]:
            inserted_occ = 0
            skipped_occ = 0
            touched_iocs: set[str] = set()

            for obs in observations:
                eff_case_id = case_id
                obs_ts = obs.observed_at or _utc_now_iso()
                touched_iocs.add(obs.ioc_id)

                existing_ioc = self._conn.execute(
                    "SELECT classification, tags_json, warnings_json, first_seen_at, last_seen_at "
                    "FROM ioc_registry WHERE ioc_id = ?",
                    (obs.ioc_id,),
                ).fetchone()

                if existing_ioc is None:
                    self._conn.execute(
                        """
                        INSERT INTO ioc_registry (
                            ioc_id, indicator_type, canonical_value, display_value, original_value,
                            first_seen_at, last_seen_at, classification, verification_status,
                            trust_level, confidence, ip_classification, is_internal_or_special,
                            is_common_infrastructure, tags_json, warnings_json
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?)
                        """,
                        (
                            obs.ioc_id,
                            obs.indicator_type,
                            obs.canonical_value,
                            obs.display_value,
                            obs.original_value,
                            obs_ts,
                            obs_ts,
                            obs.classification,
                            obs.verification_status,
                            obs.trust_level,
                            obs.ip_classification,
                            1 if obs.is_internal_or_special else 0,
                            1 if obs.is_common_infrastructure else 0,
                            json.dumps(obs.tags),
                            json.dumps(obs.warnings),
                        ),
                    )
                else:
                    merged_tags = _merge_unique_list(
                        _json_loads_safe(existing_ioc["tags_json"], []), obs.tags
                    )
                    merged_warnings = _merge_unique_list(
                        _json_loads_safe(existing_ioc["warnings_json"], []), obs.warnings
                    )
                    new_cls = _higher_classification(
                        str(existing_ioc["classification"]), obs.classification
                    )
                    first_seen = min(str(existing_ioc["first_seen_at"]), obs_ts)
                    last_seen = max(str(existing_ioc["last_seen_at"]), obs_ts)
                    self._conn.execute(
                        """
                        UPDATE ioc_registry
                        SET first_seen_at = ?, last_seen_at = ?, classification = ?,
                            tags_json = ?, warnings_json = ?
                        WHERE ioc_id = ?
                        """,
                        (
                            first_seen,
                            last_seen,
                            new_cls,
                            json.dumps(merged_tags),
                            json.dumps(merged_warnings),
                            obs.ioc_id,
                        ),
                    )

                meta = {}
                if obs.overlap_note:
                    meta["overlap_note"] = obs.overlap_note
                if obs.tags:
                    meta["tags"] = list(obs.tags)

                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO ioc_occurrences (
                        occurrence_id, ioc_id, case_id, source_module, source_analyzer,
                        evidence_location, target_id, related_finding_id, observed_at,
                        provenance, trust_level, verification_status, metadata_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        obs.occurrence_id,
                        obs.ioc_id,
                        eff_case_id,
                        obs.source_module,
                        obs.source_analyzer,
                        obs.evidence_location,
                        obs.target_id,
                        obs.related_finding_id,
                        obs_ts,
                        obs.provenance,
                        obs.trust_level,
                        obs.verification_status,
                        json.dumps(meta),
                    ),
                )
                if cur.rowcount == 1:
                    inserted_occ += 1
                else:
                    skipped_occ += 1

                if eff_case_id is not None:
                    occ_count_row = self._conn.execute(
                        "SELECT COUNT(*) FROM ioc_occurrences WHERE case_id = ? AND ioc_id = ?",
                        (eff_case_id, obs.ioc_id),
                    ).fetchone()
                    occ_count = int(occ_count_row[0]) if occ_count_row else 1

                    existing_link = self._conn.execute(
                        "SELECT first_seen_at, last_seen_at, source_modules_json, provenance "
                        "FROM ioc_case_links WHERE case_id = ? AND ioc_id = ?",
                        (eff_case_id, obs.ioc_id),
                    ).fetchone()
                    if existing_link is None:
                        self._conn.execute(
                            """
                            INSERT INTO ioc_case_links (
                                case_id, ioc_id, first_seen_at, last_seen_at,
                                occurrence_count, source_modules_json, provenance
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                eff_case_id,
                                obs.ioc_id,
                                obs_ts,
                                obs_ts,
                                occ_count,
                                json.dumps([obs.source_module]),
                                obs.provenance,
                            ),
                        )
                    else:
                        merged_mods = _merge_unique_list(
                            _json_loads_safe(existing_link["source_modules_json"], []),
                            [obs.source_module],
                        )
                        self._conn.execute(
                            """
                            UPDATE ioc_case_links
                            SET first_seen_at = ?, last_seen_at = ?,
                                occurrence_count = ?, source_modules_json = ?
                            WHERE case_id = ? AND ioc_id = ?
                            """,
                            (
                                min(str(existing_link["first_seen_at"]), obs_ts),
                                max(str(existing_link["last_seen_at"]), obs_ts),
                                occ_count,
                                json.dumps(merged_mods),
                                eff_case_id,
                                obs.ioc_id,
                            ),
                        )

            return {
                "inserted_occurrences": inserted_occ,
                "skipped_occurrences": skipped_occ,
                "iocs_touched": len(touched_iocs),
            }

        return self._run_write(_op)

    # ------------------------------------------------------------------
    # Feed matching helper
    # ------------------------------------------------------------------

    def get_feed_count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM threat_feeds").fetchone()
        return int(row[0]) if row else 0

    def match_iocs_against_feeds(
        self,
        ioc_ids: list[str],
        *,
        now: datetime | None = None,
    ) -> dict[str, tuple[str, list[FeedMatchEntry]]]:
        """Match IOC IDs against all locally imported threat feeds.

        Distinguishes: matched, no_match, feed_unavailable, expired_match, conflicting_match.
        """
        if not ioc_ids:
            return {}
        feed_count = self.get_feed_count()
        if feed_count == 0:
            return {iid: ("feed_unavailable", []) for iid in ioc_ids}

        ref_now = now or datetime.now(timezone.utc)
        placeholders = ",".join("?" for _ in ioc_ids)
        rows = self._conn.execute(
            f"""
            SELECT
                fi.ioc_id, fi.feed_id, fi.classification, fi.confidence,
                fi.tags_json, fi.expires_at, fi.description, fi.imported_at,
                tf.name AS feed_name, tf.version AS feed_version
            FROM feed_indicators fi
            JOIN threat_feeds tf ON tf.id = fi.feed_id
            WHERE fi.ioc_id IN ({placeholders})
            ORDER BY tf.name ASC, fi.id ASC
            """,
            tuple(ioc_ids),
        ).fetchall()

        by_ioc: dict[str, list[FeedMatchEntry]] = {iid: [] for iid in ioc_ids}
        for row in rows:
            exp_dt = _parse_iso_dt(row["expires_at"])
            is_expired = exp_dt is not None and exp_dt < ref_now
            by_ioc[str(row["ioc_id"])].append(
                FeedMatchEntry(
                    feed_id=int(row["feed_id"]),
                    feed_name=str(row["feed_name"]),
                    feed_version=str(row["feed_version"]),
                    classification=str(row["classification"]),
                    confidence=int(row["confidence"]) if row["confidence"] is not None else None,
                    tags=_json_loads_safe(row["tags_json"], []),
                    imported_at=str(row["imported_at"]),
                    expires_at=row["expires_at"],
                    is_expired=is_expired,
                    description=row["description"],
                )
            )

        results: dict[str, tuple[str, list[FeedMatchEntry]]] = {}
        for iid, entries in by_ioc.items():
            if not entries:
                results[iid] = ("no_match", [])
                continue
            active = [e for e in entries if not e.is_expired]
            if not active:
                results[iid] = ("expired_match", entries)
                continue
            active_classes = {e.classification for e in active}
            if len(active_classes) > 1:
                results[iid] = ("conflicting_match", entries)
            else:
                results[iid] = ("matched", entries)
        return results

    # ------------------------------------------------------------------
    # Enrichment helper
    # ------------------------------------------------------------------

    def _hydrate_ioc_rows(self, rows: list[sqlite3.Row]) -> list[IOCRecord]:
        if not rows:
            return []
        ioc_ids = [str(r["ioc_id"]) for r in rows]
        feed_map = self.match_iocs_against_feeds(ioc_ids)

        placeholders = ",".join("?" for _ in ioc_ids)
        occ_rows = self._conn.execute(
            f"""
            SELECT ioc_id, source_module, evidence_location, related_finding_id, metadata_json
            FROM ioc_occurrences
            WHERE ioc_id IN ({placeholders})
            ORDER BY observed_at ASC
            """,
            tuple(ioc_ids),
        ).fetchall()

        mods_by_ioc: dict[str, list[str]] = {iid: [] for iid in ioc_ids}
        locs_by_ioc: dict[str, list[str]] = {iid: [] for iid in ioc_ids}
        findings_by_ioc: dict[str, list[str]] = {iid: [] for iid in ioc_ids}
        overlaps_by_ioc: dict[str, list[str]] = {iid: [] for iid in ioc_ids}

        for o in occ_rows:
            iid = str(o["ioc_id"])
            mods_by_ioc[iid] = _merge_unique_list(mods_by_ioc[iid], [str(o["source_module"])])
            locs_by_ioc[iid] = _merge_unique_list(locs_by_ioc[iid], [str(o["evidence_location"])])
            if o["related_finding_id"]:
                findings_by_ioc[iid] = _merge_unique_list(
                    findings_by_ioc[iid], [str(o["related_finding_id"])]
                )
            meta = _json_loads_safe(o["metadata_json"], {})
            if isinstance(meta, dict) and meta.get("overlap_note"):
                overlaps_by_ioc[iid] = _merge_unique_list(
                    overlaps_by_ioc[iid], [str(meta["overlap_note"])]
                )

        records: list[IOCRecord] = []
        for r in rows:
            iid = str(r["ioc_id"])
            distinct_cases = int(r["distinct_case_count"])
            occ_count = int(r["occurrence_count"])
            is_internal = bool(r["is_internal_or_special"])
            is_common = bool(r["is_common_infrastructure"])
            feed_status, feed_entries = feed_map.get(iid, ("no_match", []))
            active_entries = [e for e in feed_entries if not e.is_expired]
            confidence_vals = [e.confidence for e in active_entries if e.confidence is not None]
            top_conf = max(confidence_vals) if confidence_vals else r["confidence"]

            cls_label = str(r["classification"])
            if feed_status == "matched" and cls_label == "observed":
                cls_label = "feed_listed"

            sig, sig_reason = compute_indicator_significance(
                indicator_type=str(r["indicator_type"]),
                distinct_case_count=distinct_cases,
                is_internal_or_special=is_internal,
                is_common_infrastructure=is_common,
                feed_match_status=feed_status,
                classification=cls_label,
            )

            records.append(
                IOCRecord(
                    ioc_id=iid,
                    indicator_type=str(r["indicator_type"]),
                    canonical_value=str(r["canonical_value"]),
                    display_value=str(r["display_value"]),
                    original_value=str(r["original_value"]),
                    first_seen_at=str(r["first_seen_at"]),
                    last_seen_at=str(r["last_seen_at"]),
                    distinct_case_count=distinct_cases,
                    occurrence_count=occ_count,
                    source_modules=mods_by_ioc[iid],
                    source_locations=locs_by_ioc[iid][:25],
                    classification=cls_label,
                    verification_status=str(r["verification_status"]),
                    trust_level=str(r["trust_level"]),
                    confidence=top_conf,
                    ip_classification=r["ip_classification"],
                    is_internal_or_special=is_internal,
                    is_common_infrastructure=is_common,
                    feed_match_status=feed_status,
                    feed_matches=feed_entries,
                    significance=sig,
                    significance_reason=sig_reason,
                    tags=_json_loads_safe(r["tags_json"], []),
                    warnings=_json_loads_safe(r["warnings_json"], []),
                    related_finding_ids=findings_by_ioc[iid],
                    overlapping_evidence=overlaps_by_ioc[iid],
                    risk_score=None,
                    threat_class=None,
                )
            )
        return records

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def get_ioc(self, ioc_id: str) -> IOCRecord:
        if not isinstance(ioc_id, str) or not ioc_id.strip():
            raise IOCValidationError("IOC identifier cannot be empty.")
        row = self._conn.execute(
            """
            SELECT
                r.*,
                (SELECT COUNT(*) FROM ioc_case_links l WHERE l.ioc_id = r.ioc_id) AS distinct_case_count,
                (SELECT COUNT(*) FROM ioc_occurrences o WHERE o.ioc_id = r.ioc_id) AS occurrence_count
            FROM ioc_registry r
            WHERE r.ioc_id = ?
            """,
            (ioc_id.strip(),),
        ).fetchone()
        if row is None:
            raise IOCNotFoundError(f"IOC '{ioc_id}' not found.")
        return self._hydrate_ioc_rows([row])[0]

    def get_ioc_by_value(self, indicator_type: str, raw_value: str) -> IOCRecord | None:
        norm = IOCNormalizer().normalize(indicator_type, raw_value)
        row = self._conn.execute(
            """
            SELECT
                r.*,
                (SELECT COUNT(*) FROM ioc_case_links l WHERE l.ioc_id = r.ioc_id) AS distinct_case_count,
                (SELECT COUNT(*) FROM ioc_occurrences o WHERE o.ioc_id = r.ioc_id) AS occurrence_count
            FROM ioc_registry r
            WHERE r.ioc_id = ?
            """,
            (norm.ioc_id,),
        ).fetchone()
        if row is None:
            return None
        return self._hydrate_ioc_rows([row])[0]

    def get_ioc_occurrences(self, ioc_id: str, *, limit: int = 200) -> list[IOCOccurrenceRecord]:
        bounded_limit = max(1, min(limit, 500))
        rows = self._conn.execute(
            """
            SELECT o.*, c.case_reference
            FROM ioc_occurrences o
            LEFT JOIN cases c ON c.id = o.case_id
            WHERE o.ioc_id = ?
            ORDER BY o.observed_at DESC, o.occurrence_id ASC
            LIMIT ?
            """,
            (ioc_id, bounded_limit),
        ).fetchall()
        return [
            IOCOccurrenceRecord(
                occurrence_id=str(r["occurrence_id"]),
                ioc_id=str(r["ioc_id"]),
                case_id=int(r["case_id"]) if r["case_id"] is not None else None,
                case_reference=r["case_reference"],
                source_module=str(r["source_module"]),
                source_analyzer=str(r["source_analyzer"]),
                evidence_location=str(r["evidence_location"]),
                target_id=r["target_id"],
                related_finding_id=r["related_finding_id"],
                observed_at=str(r["observed_at"]),
                provenance=str(r["provenance"]),
                trust_level=str(r["trust_level"]),
                verification_status=str(r["verification_status"]),
                metadata=_json_loads_safe(r["metadata_json"], {}),
            )
            for r in rows
        ]

    def get_ioc_cases(
        self,
        ioc_id: str,
        *,
        include_archived: bool = True,
    ) -> list[dict[str, Any]]:
        # Ensure IOC exists
        self.get_ioc(ioc_id)
        archived_clause = "" if include_archived else "AND c.archived_at IS NULL"
        rows = self._conn.execute(
            f"""
            SELECT
                c.id AS case_id, c.case_reference, c.title, c.subject, c.sender,
                c.status, c.priority, c.archived_at, c.created_at,
                l.first_seen_at, l.last_seen_at, l.occurrence_count,
                l.source_modules_json, l.provenance
            FROM ioc_case_links l
            JOIN cases c ON c.id = l.case_id
            WHERE l.ioc_id = ? {archived_clause}
            ORDER BY l.last_seen_at DESC, c.id DESC
            """,
            (ioc_id,),
        ).fetchall()
        return [
            {
                "case_id": int(r["case_id"]),
                "case_reference": str(r["case_reference"]),
                "title": str(r["title"]),
                "subject": r["subject"],
                "sender": r["sender"],
                "status": str(r["status"]),
                "priority": str(r["priority"]),
                "is_archived": r["archived_at"] is not None,
                "archived_at": r["archived_at"],
                "case_created_at": str(r["created_at"]),
                "first_seen_at": str(r["first_seen_at"]),
                "last_seen_at": str(r["last_seen_at"]),
                "occurrence_count": int(r["occurrence_count"]),
                "source_modules": _json_loads_safe(r["source_modules_json"], []),
                "provenance": str(r["provenance"]),
            }
            for r in rows
        ]

    def get_case_iocs(self, case_id: int) -> list[IOCRecord]:
        rows = self._conn.execute(
            """
            SELECT
                r.*,
                (SELECT COUNT(*) FROM ioc_case_links l2 WHERE l2.ioc_id = r.ioc_id) AS distinct_case_count,
                (SELECT COUNT(*) FROM ioc_occurrences o2 WHERE o2.ioc_id = r.ioc_id) AS occurrence_count
            FROM ioc_case_links l
            JOIN ioc_registry r ON r.ioc_id = l.ioc_id
            WHERE l.case_id = ?
            ORDER BY distinct_case_count DESC, r.indicator_type ASC, r.canonical_value ASC
            """,
            (case_id,),
        ).fetchall()
        return self._hydrate_ioc_rows(rows)

    def list_iocs(
        self,
        *,
        indicator_type: str | None = None,
        classification: str | None = None,
        feed_matched: bool | None = None,
        min_cases: int | None = None,
        search: str | None = None,
        include_internal: bool = True,
        include_common: bool = True,
        sort_by: str = "last_seen_at",
        sort_dir: str = "desc",
        page: int = 1,
        page_size: int = DEFAULT_PAGE_SIZE,
        max_page_size: int = DEFAULT_MAX_PAGE_SIZE,
    ) -> PaginatedIOCs:
        if isinstance(page, bool) or page < 1:
            raise IOCValidationError("page must be a positive integer.")
        if isinstance(page_size, bool) or page_size < 1:
            raise IOCValidationError("page_size must be a positive integer.")
        if page_size > max_page_size:
            raise IOCValidationError(f"page_size cannot exceed {max_page_size}.")
        if sort_by not in IOC_SORT_FIELD_MAP:
            raise IOCValidationError(
                f"Invalid sort_by '{sort_by}'. Allowed: {', '.join(sorted(IOC_SORT_FIELD_MAP))}."
            )
        norm_dir = sort_dir.strip().lower() if isinstance(sort_dir, str) else ""
        if norm_dir not in IOC_SORT_DIRECTIONS:
            raise IOCValidationError("Invalid sort_dir. Allowed: asc, desc.")

        clauses: list[str] = []
        params: list[Any] = []

        if indicator_type and indicator_type.strip():
            clauses.append("r.indicator_type = ?")
            params.append(validate_ioc_type(indicator_type))

        if classification and classification.strip():
            cls_val = validate_classification(classification)
            if cls_val == "feed_listed":
                clauses.append(
                    "EXISTS (SELECT 1 FROM feed_indicators fi WHERE fi.ioc_id = r.ioc_id)"
                )
            else:
                clauses.append("r.classification = ?")
                params.append(cls_val)

        if feed_matched is True:
            clauses.append(
                "EXISTS (SELECT 1 FROM feed_indicators fi WHERE fi.ioc_id = r.ioc_id)"
            )
        elif feed_matched is False:
            clauses.append(
                "NOT EXISTS (SELECT 1 FROM feed_indicators fi WHERE fi.ioc_id = r.ioc_id)"
            )

        if not include_internal:
            clauses.append("r.is_internal_or_special = 0")

        if not include_common:
            clauses.append("r.is_common_infrastructure = 0")

        if search and search.strip():
            term = search.strip()
            if len(term) > DEFAULT_MAX_SEARCH_LENGTH:
                raise IOCValidationError(
                    f"Search query exceeds maximum length of {DEFAULT_MAX_SEARCH_LENGTH} characters."
                )
            pattern = f"%{_escape_like(term)}%"
            clauses.append(
                "("
                "r.canonical_value LIKE ? ESCAPE '\\' OR "
                "r.display_value LIKE ? ESCAPE '\\' OR "
                "r.ioc_id LIKE ? ESCAPE '\\' OR "
                "r.tags_json LIKE ? ESCAPE '\\'"
                ")"
            )
            params.extend([pattern] * 4)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        having_sql = ""
        having_params: list[Any] = []
        if min_cases is not None:
            if isinstance(min_cases, bool) or min_cases < 0:
                raise IOCValidationError("min_cases must be a non-negative integer.")
            having_sql = "WHERE base.distinct_case_count >= ?"
            having_params.append(min_cases)

        base_sql = f"""
            SELECT
                r.*,
                (SELECT COUNT(*) FROM ioc_case_links l WHERE l.ioc_id = r.ioc_id) AS distinct_case_count,
                (SELECT COUNT(*) FROM ioc_occurrences o WHERE o.ioc_id = r.ioc_id) AS occurrence_count
            FROM ioc_registry r
            {where_sql}
        """

        count_row = self._conn.execute(
            f"SELECT COUNT(*) FROM ({base_sql}) AS base {having_sql}",
            (*params, *having_params),
        ).fetchone()
        total = int(count_row[0]) if count_row else 0

        order_expr = IOC_SORT_FIELD_MAP[sort_by]
        # Map alias for outer select
        order_col = order_expr.replace("r.", "base.")
        order_dir = "ASC" if norm_dir == "asc" else "DESC"
        offset = (page - 1) * page_size

        rows = self._conn.execute(
            f"""
            SELECT * FROM ({base_sql}) AS base
            {having_sql}
            ORDER BY {order_col} {order_dir}, base.ioc_id ASC
            LIMIT ? OFFSET ?
            """,
            (*params, *having_params, page_size, offset),
        ).fetchall()

        records = self._hydrate_ioc_rows(rows)
        total_pages = math.ceil(total / page_size) if total > 0 else 0
        return PaginatedIOCs(
            items=[rec.to_dict() for rec in records],
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages,
        )

    def get_summary_stats(self) -> dict[str, Any]:
        total_row = self._conn.execute("SELECT COUNT(*) FROM ioc_registry").fetchone()
        total = int(total_row[0]) if total_row else 0

        by_type_rows = self._conn.execute(
            "SELECT indicator_type, COUNT(*) AS cnt FROM ioc_registry GROUP BY indicator_type ORDER BY indicator_type ASC"
        ).fetchall()
        by_type = {str(r["indicator_type"]): int(r["cnt"]) for r in by_type_rows}

        shared_row = self._conn.execute(
            """
            SELECT COUNT(*) FROM (
                SELECT ioc_id FROM ioc_case_links GROUP BY ioc_id HAVING COUNT(DISTINCT case_id) >= 2
            )
            """
        ).fetchone()
        shared_count = int(shared_row[0]) if shared_row else 0

        feed_listed_row = self._conn.execute(
            "SELECT COUNT(DISTINCT r.ioc_id) FROM ioc_registry r JOIN feed_indicators fi ON fi.ioc_id = r.ioc_id"
        ).fetchone()
        feed_listed = int(feed_listed_row[0]) if feed_listed_row else 0

        feed_count = self.get_feed_count()
        total_feed_indicators_row = self._conn.execute(
            "SELECT COUNT(*) FROM feed_indicators"
        ).fetchone()
        total_feed_indicators = (
            int(total_feed_indicators_row[0]) if total_feed_indicators_row else 0
        )

        occ_row = self._conn.execute("SELECT COUNT(*) FROM ioc_occurrences").fetchone()
        total_occurrences = int(occ_row[0]) if occ_row else 0

        recent_rows = self._conn.execute(
            """
            SELECT
                r.*,
                (SELECT COUNT(*) FROM ioc_case_links l WHERE l.ioc_id = r.ioc_id) AS distinct_case_count,
                (SELECT COUNT(*) FROM ioc_occurrences o WHERE o.ioc_id = r.ioc_id) AS occurrence_count
            FROM ioc_registry r
            ORDER BY r.last_seen_at DESC, r.ioc_id ASC
            LIMIT 8
            """
        ).fetchall()
        recent = [rec.to_dict() for rec in self._hydrate_ioc_rows(recent_rows)]

        return {
            "total_unique_iocs": total,
            "total_occurrences": total_occurrences,
            "shared_across_cases": shared_count,
            "feed_listed_count": feed_listed,
            "feed_count": feed_count,
            "total_feed_indicators": total_feed_indicators,
            "by_type": by_type,
            "recently_observed": recent,
            "risk_score": None,
            "threat_class": None,
        }

    # ------------------------------------------------------------------
    # Threat intelligence feeds persistence
    # ------------------------------------------------------------------

    def list_feeds(self) -> list[FeedRecord]:
        rows = self._conn.execute(
            """
            SELECT tf.*,
                   (SELECT COUNT(*) FROM feed_indicators fi WHERE fi.feed_id = tf.id) AS active_count
            FROM threat_feeds tf
            ORDER BY tf.updated_at DESC, tf.id DESC
            """
        ).fetchall()
        return [
            FeedRecord(
                id=int(r["id"]),
                feed_key=str(r["feed_key"]),
                name=str(r["name"]),
                version=str(r["version"]),
                source_type=str(r["source_type"]),
                source_name=str(r["source_name"]),
                description=r["description"],
                indicator_count=int(r["active_count"]),
                imported_at=str(r["imported_at"]),
                updated_at=str(r["updated_at"]),
            )
            for r in rows
        ]

    def list_feed_imports(self, *, limit: int = 50) -> list[dict[str, Any]]:
        bounded = max(1, min(limit, 200))
        rows = self._conn.execute(
            "SELECT * FROM feed_imports ORDER BY imported_at DESC, id DESC LIMIT ?",
            (bounded,),
        ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "feed_id": int(r["feed_id"]) if r["feed_id"] is not None else None,
                "feed_name": str(r["feed_name"]),
                "feed_version": str(r["feed_version"]),
                "source_type": str(r["source_type"]),
                "source_name": str(r["source_name"]),
                "import_mode": str(r["import_mode"]),
                "status": str(r["status"]),
                "records_received": int(r["records_received"]),
                "valid_records": int(r["valid_records"]),
                "invalid_records": int(r["invalid_records"]),
                "inserted_indicators": int(r["inserted_indicators"]),
                "updated_indicators": int(r["updated_indicators"]),
                "duplicate_records": int(r["duplicate_records"]),
                "expired_records": int(r["expired_records"]),
                "warnings": _json_loads_safe(r["warnings_json"], []),
                "errors": _json_loads_safe(r["errors_json"], []),
                "imported_at": str(r["imported_at"]),
            }
            for r in rows
        ]

    def persist_feed_import(
        self,
        *,
        feed_key: str,
        feed_name: str,
        feed_version: str,
        source_type: str,
        source_name: str,
        description: str | None,
        import_mode: str,
        indicators: list[dict[str, Any]],
        records_received: int,
        invalid_records: int,
        duplicate_records: int,
        expired_records: int,
        warnings: list[str],
        errors: list[dict[str, Any]],
        rollback_on_invalid: bool,
    ) -> FeedImportSummary:
        """Persist a validated feed and its indicators transactionally."""
        now = _utc_now_iso()

        if rollback_on_invalid and invalid_records > 0:
            summary = FeedImportSummary(
                status="ROLLED_BACK",
                feed_id=None,
                feed_name=feed_name,
                feed_version=feed_version,
                source_type=source_type,
                source_name=source_name,
                import_mode=import_mode,
                records_received=records_received,
                valid_records=len(indicators),
                invalid_records=invalid_records,
                inserted_indicators=0,
                updated_indicators=0,
                duplicate_records=duplicate_records,
                expired_records=expired_records,
                warnings=list(warnings),
                errors=list(errors),
                imported_at=now,
            )
            self._record_import_audit(summary)
            return summary

        def _op() -> FeedImportSummary:
            existing_feed = self._conn.execute(
                "SELECT id FROM threat_feeds WHERE feed_key = ?",
                (feed_key,),
            ).fetchone()
            if existing_feed is None:
                cur = self._conn.execute(
                    """
                    INSERT INTO threat_feeds (
                        feed_key, name, version, source_type, source_name,
                        description, indicator_count, imported_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (feed_key, feed_name, feed_version, source_type, source_name, description, now, now),
                )
                feed_id = int(cur.lastrowid)
            else:
                feed_id = int(existing_feed["id"])
                self._conn.execute(
                    """
                    UPDATE threat_feeds
                    SET name = ?, version = ?, source_type = ?, source_name = ?,
                        description = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (feed_name, feed_version, source_type, source_name, description, now, feed_id),
                )

            inserted = 0
            updated = 0
            for item in indicators:
                existing_ind = self._conn.execute(
                    """
                    SELECT id, classification, confidence, tags_json, expires_at, description
                    FROM feed_indicators
                    WHERE feed_id = ? AND indicator_type = ? AND canonical_value = ?
                    """,
                    (feed_id, item["indicator_type"], item["canonical_value"]),
                ).fetchone()
                if existing_ind is None:
                    self._conn.execute(
                        """
                        INSERT INTO feed_indicators (
                            feed_id, ioc_id, indicator_type, canonical_value, display_value,
                            classification, confidence, tags_json, expires_at, description, imported_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            feed_id,
                            item["ioc_id"],
                            item["indicator_type"],
                            item["canonical_value"],
                            item["display_value"],
                            item["classification"],
                            item["confidence"],
                            json.dumps(item["tags"]),
                            item["expires_at"],
                            item["description"],
                            now,
                        ),
                    )
                    inserted += 1
                else:
                    changed = (
                        existing_ind["classification"] != item["classification"]
                        or existing_ind["confidence"] != item["confidence"]
                        or existing_ind["tags_json"] != json.dumps(item["tags"])
                        or existing_ind["expires_at"] != item["expires_at"]
                        or existing_ind["description"] != item["description"]
                    )
                    if changed:
                        self._conn.execute(
                            """
                            UPDATE feed_indicators
                            SET classification = ?, confidence = ?, tags_json = ?,
                                expires_at = ?, description = ?, imported_at = ?
                            WHERE id = ?
                            """,
                            (
                                item["classification"],
                                item["confidence"],
                                json.dumps(item["tags"]),
                                item["expires_at"],
                                item["description"],
                                now,
                                int(existing_ind["id"]),
                            ),
                        )
                        updated += 1

            total_ind_row = self._conn.execute(
                "SELECT COUNT(*) FROM feed_indicators WHERE feed_id = ?",
                (feed_id,),
            ).fetchone()
            total_ind = int(total_ind_row[0]) if total_ind_row else 0
            self._conn.execute(
                "UPDATE threat_feeds SET indicator_count = ?, updated_at = ? WHERE id = ?",
                (total_ind, now, feed_id),
            )

            status = "PARTIAL" if invalid_records > 0 else "COMPLETED"
            summary = FeedImportSummary(
                status=status,
                feed_id=feed_id,
                feed_name=feed_name,
                feed_version=feed_version,
                source_type=source_type,
                source_name=source_name,
                import_mode=import_mode,
                records_received=records_received,
                valid_records=len(indicators),
                invalid_records=invalid_records,
                inserted_indicators=inserted,
                updated_indicators=updated,
                duplicate_records=duplicate_records,
                expired_records=expired_records,
                warnings=list(warnings),
                errors=list(errors),
                imported_at=now,
            )
            self._insert_import_audit_row(summary)
            return summary

        return self._run_write(_op)

    def _insert_import_audit_row(self, summary: FeedImportSummary) -> None:
        self._conn.execute(
            """
            INSERT INTO feed_imports (
                feed_id, feed_name, feed_version, source_type, source_name,
                import_mode, status, records_received, valid_records, invalid_records,
                inserted_indicators, updated_indicators, duplicate_records, expired_records,
                warnings_json, errors_json, imported_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                summary.feed_id,
                summary.feed_name,
                summary.feed_version,
                summary.source_type,
                summary.source_name,
                summary.import_mode,
                summary.status,
                summary.records_received,
                summary.valid_records,
                summary.invalid_records,
                summary.inserted_indicators,
                summary.updated_indicators,
                summary.duplicate_records,
                summary.expired_records,
                json.dumps(summary.warnings),
                json.dumps(summary.errors[:50]),
                summary.imported_at,
            ),
        )

    def _record_import_audit(self, summary: FeedImportSummary) -> None:
        self._run_write(lambda: self._insert_import_audit_row(summary))
