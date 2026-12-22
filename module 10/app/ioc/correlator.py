"""Cross-case IOC correlation engine with contextual significance (Module 10)."""

from __future__ import annotations

from typing import Any

from app.ioc.repository import IOCRepository
from app.storage.exceptions import CaseNotFoundError

_SIGNIFICANCE_RANK: dict[str, int] = {
    "informational": 0,
    "weak": 1,
    "moderate": 2,
    "strong": 3,
}


class IOCCorrelator:
    """Identifies shared canonical indicators across distinct cases without assigning risk scores.

    Important analytic framing:
    - Correlated indicators represent *shared evidence* or *potential campaign associations*.
    - This engine never claims two cases share the same attacker or confirmed campaign.
    - Private/documentation IPs and common public infrastructure providers are tagged and
      excluded from default high-significance correlation.
    """

    def __init__(self, repository: IOCRepository) -> None:
        self._repo = repository

    def correlate_case(
        self,
        case_id: int,
        *,
        include_archived: bool = True,
        include_internal: bool = False,
        include_common: bool = False,
    ) -> dict[str, Any]:
        """Find all other cases sharing canonical indicators with ``case_id``."""
        conn = self._repo._conn  # noqa: SLF001
        case_row = conn.execute(
            "SELECT id, case_reference, title, archived_at, risk_score, threat_class FROM cases WHERE id = ?",
            (case_id,),
        ).fetchone()
        if case_row is None:
            raise CaseNotFoundError(f"Case {case_id} not found.")

        case_iocs = self._repo.get_case_iocs(case_id)
        excluded_internal = 0
        excluded_common = 0
        related_by_case: dict[int, dict[str, Any]] = {}
        shared_indicator_summaries: list[dict[str, Any]] = []

        for ioc in case_iocs:
            if ioc.is_internal_or_special and not include_internal:
                excluded_internal += 1
                continue
            if ioc.is_common_infrastructure and not include_common:
                excluded_common += 1
                continue

            linked_cases = self._repo.get_ioc_cases(
                ioc.ioc_id, include_archived=include_archived
            )
            other_cases = [c for c in linked_cases if c["case_id"] != case_id]
            if not other_cases:
                continue

            shared_indicator_summaries.append(
                {
                    "ioc_id": ioc.ioc_id,
                    "indicator_type": ioc.indicator_type,
                    "display_value": ioc.display_value,
                    "distinct_case_count": ioc.distinct_case_count,
                    "related_case_count": len(other_cases),
                    "significance": ioc.significance,
                    "significance_reason": ioc.significance_reason,
                    "feed_match_status": ioc.feed_match_status,
                    "classification": ioc.classification,
                    "related_finding_ids": list(ioc.related_finding_ids),
                    "overlapping_evidence": list(ioc.overlapping_evidence),
                }
            )

            for other in other_cases:
                other_id = other["case_id"]
                bucket = related_by_case.setdefault(
                    other_id,
                    {
                        "case_id": other_id,
                        "case_reference": other["case_reference"],
                        "title": other["title"],
                        "subject": other["subject"],
                        "status": other["status"],
                        "priority": other["priority"],
                        "is_archived": other["is_archived"],
                        "shared_indicators": [],
                        "max_significance": "informational",
                        "feed_matched_shared_count": 0,
                    },
                )
                bucket["shared_indicators"].append(
                    {
                        "ioc_id": ioc.ioc_id,
                        "indicator_type": ioc.indicator_type,
                        "display_value": ioc.display_value,
                        "significance": ioc.significance,
                        "significance_reason": ioc.significance_reason,
                        "feed_match_status": ioc.feed_match_status,
                        "classification": ioc.classification,
                        "is_internal_or_special": ioc.is_internal_or_special,
                        "is_common_infrastructure": ioc.is_common_infrastructure,
                        "related_finding_ids": list(ioc.related_finding_ids),
                    }
                )
                if ioc.feed_match_status in {"matched", "conflicting_match"}:
                    bucket["feed_matched_shared_count"] += 1
                if _SIGNIFICANCE_RANK.get(ioc.significance, 0) > _SIGNIFICANCE_RANK.get(
                    bucket["max_significance"], 0
                ):
                    bucket["max_significance"] = ioc.significance

        related_cases: list[dict[str, Any]] = []
        for entry in related_by_case.values():
            shared_count = len(entry["shared_indicators"])
            type_summary = sorted({s["indicator_type"] for s in entry["shared_indicators"]})
            archived_note = " (ARCHIVED case)" if entry["is_archived"] else ""
            entry["shared_indicator_count"] = shared_count
            entry["explanation"] = (
                f"Shares {shared_count} normalized indicator(s) "
                f"({', '.join(type_summary)}) with {entry['case_reference']}{archived_note}. "
                f"Highest significance: {entry['max_significance']}. "
                "Represents shared evidence / potential association only — not confirmed attribution."
            )
            entry["association_type"] = "shared_evidence"
            related_cases.append(entry)

        related_cases.sort(
            key=lambda c: (
                -_SIGNIFICANCE_RANK.get(c["max_significance"], 0),
                -c["shared_indicator_count"],
                c["case_id"],
            )
        )
        shared_indicator_summaries.sort(
            key=lambda s: (
                -_SIGNIFICANCE_RANK.get(s["significance"], 0),
                -s["distinct_case_count"],
                s["ioc_id"],
            )
        )

        return {
            "case_id": int(case_row["id"]),
            "case_reference": str(case_row["case_reference"]),
            "title": str(case_row["title"]),
            "is_archived": case_row["archived_at"] is not None,
            "total_case_iocs": len(case_iocs),
            "shared_indicator_count": len(shared_indicator_summaries),
            "related_case_count": len(related_cases),
            "excluded_internal_count": excluded_internal,
            "excluded_common_infra_count": excluded_common,
            "include_archived": include_archived,
            "include_internal": include_internal,
            "include_common": include_common,
            "shared_indicators": shared_indicator_summaries,
            "related_cases": related_cases,
            "note": (
                "Cross-case matches indicate shared observable evidence or potential campaign "
                "associations, not confirmed attacker attribution."
            ),
            # Explicit Module 11 boundary
            "risk_score": case_row["risk_score"],
            "threat_class": case_row["threat_class"],
        }

    def correlate_by_ioc(
        self,
        ioc_id: str,
        *,
        include_archived: bool = True,
    ) -> dict[str, Any]:
        """Return full correlation context for a single canonical IOC."""
        ioc = self._repo.get_ioc(ioc_id)
        cases = self._repo.get_ioc_cases(ioc_id, include_archived=include_archived)
        return {
            "ioc": ioc.to_dict(),
            "cases": cases,
            "distinct_case_count": ioc.distinct_case_count,
            "archived_case_count": sum(1 for c in cases if c["is_archived"]),
            "note": (
                "Shared IOC linkage indicates common observable evidence across cases, "
                "not confirmed attribution."
            ),
            "risk_score": None,
            "threat_class": None,
        }

    def find_shared_indicators(
        self,
        *,
        min_cases: int = 2,
        include_internal: bool = False,
        include_common: bool = False,
        page: int = 1,
        page_size: int = 20,
    ) -> dict[str, Any]:
        """List indicators observed across at least ``min_cases`` distinct cases."""
        return self._repo.list_iocs(
            min_cases=max(2, min_cases),
            include_internal=include_internal,
            include_common=include_common,
            sort_by="distinct_case_count",
            sort_dir="desc",
            page=page,
            page_size=page_size,
        ).to_dict()
