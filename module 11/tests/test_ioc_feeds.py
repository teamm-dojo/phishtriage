"""Offline JSON and CSV threat intelligence feed import and matching tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.ioc import (
    FeedNotFoundError,
    FeedSecurityError,
    FeedValidationError,
    IOCService,
)
from app.storage import apply_migrations, connect_sqlite, validate_db_path


def _svc(tmp_path: Path, **kwargs):
    conn = connect_sqlite(validate_db_path(tmp_path / "feeds.db"))
    apply_migrations(conn)
    return conn, IOCService(conn, **kwargs)


def test_import_bundled_json_and_csv_feeds_and_idempotency(tmp_path: Path):
    conn, svc = _svc(tmp_path)
    try:
        bundled = svc.feed_loader.list_bundled_feeds()
        names = {b["feed_file"] for b in bundled}
        assert "synthetic_threat_feed.json" in names
        assert "synthetic_threat_feed.csv" in names
        assert "synthetic_secondary_feed.json" in names

        s1 = svc.feed_loader.import_bundled_feed("synthetic_threat_feed.json")
        assert s1.status == "COMPLETED"
        assert s1.inserted_indicators == 11
        assert s1.expired_records == 1

        # Repeated import of same feed creates zero duplicates
        s1_repeat = svc.feed_loader.import_bundled_feed("synthetic_threat_feed.json")
        assert s1_repeat.status == "COMPLETED"
        assert s1_repeat.inserted_indicators == 0
        assert s1_repeat.updated_indicators == 0

        # CSV feed import
        s_csv = svc.feed_loader.import_bundled_feed("synthetic_threat_feed.csv")
        assert s_csv.status == "COMPLETED"
        assert s_csv.inserted_indicators == 6
        assert s_csv.expired_records == 1

        # Secondary feed introduces conflicting classification & corroboration
        s2 = svc.feed_loader.import_bundled_feed("synthetic_secondary_feed.json")
        assert s2.status == "COMPLETED"
        assert s2.inserted_indicators == 2

        # Verify conflict, expired, active match, and no_match states
        conflict_id = svc.normalizer.normalize("domain", "conflict-source.example").ioc_id
        expired_id = svc.normalizer.normalize("domain", "expired-lure.example").ioc_id
        active_id = svc.normalizer.normalize("domain", "verify-login.invalid").ioc_id
        miss_id = svc.normalizer.normalize("domain", "never-listed.example").ioc_id

        matches = svc.repository.match_iocs_against_feeds([conflict_id, expired_id, active_id, miss_id])
        assert matches[conflict_id][0] == "conflicting_match"
        assert {e.classification for e in matches[conflict_id][1]} == {"phishing", "benign"}
        assert matches[expired_id][0] == "expired_match"
        assert matches[expired_id][1][0].is_expired is True
        assert matches[active_id][0] == "matched"
        assert len(matches[active_id][1]) == 2  # separate source attribution preserved
        assert matches[miss_id][0] == "no_match"
    finally:
        conn.close()


def test_feed_unavailable_when_no_feeds_imported(tmp_path: Path):
    conn, svc = _svc(tmp_path)
    try:
        iid = svc.normalizer.normalize("domain", "test.example").ioc_id
        matches = svc.repository.match_iocs_against_feeds([iid])
        assert matches[iid][0] == "feed_unavailable"
    finally:
        conn.close()


def test_strict_rollback_vs_partial_import_and_duplicates(tmp_path: Path):
    conn, svc = _svc(tmp_path)
    try:
        payload = json.dumps(
            {
                "name": "Mixed Feed",
                "version": "1.0",
                "indicators": [
                    {"type": "domain", "value": "good.example", "classification": "phishing", "confidence": 80},
                    {"type": "domain", "value": "GOOD.EXAMPLE.", "classification": "phishing", "confidence": 80},
                    {"type": "ipv4", "value": "999.999.999.999", "classification": "phishing"},
                ],
            }
        ).encode("utf-8")

        strict = svc.feed_loader.import_bytes(
            payload, source_type="json", source_name="mixed.json", import_mode="strict"
        )
        assert strict.status == "ROLLED_BACK"
        assert strict.invalid_records == 1
        assert strict.duplicate_records == 1
        assert strict.inserted_indicators == 0
        assert svc.repository.get_feed_count() == 0

        partial = svc.feed_loader.import_bytes(
            payload, source_type="json", source_name="mixed.json", import_mode="partial"
        )
        assert partial.status == "PARTIAL"
        assert partial.inserted_indicators == 1
        assert partial.invalid_records == 1
        assert partial.duplicate_records == 1
        assert svc.repository.get_feed_count() == 1
    finally:
        conn.close()


def test_feed_validation_errors_and_limits(tmp_path: Path):
    conn, svc = _svc(tmp_path, max_feed_bytes=1024, max_feed_records=2)
    try:
        with pytest.raises(FeedValidationError):
            svc.feed_loader.import_bytes(b"{bad json", source_type="json", source_name="bad.json")
        with pytest.raises(FeedValidationError):
            svc.feed_loader.import_bytes(b"[]", source_type="json", source_name="arr.json")
        with pytest.raises(FeedValidationError):
            svc.feed_loader.import_bytes(b"col1,col2\na,b\n", source_type="csv", source_name="bad.csv")
        with pytest.raises(FeedValidationError):
            svc.feed_loader.import_bytes(b"type,value,evil_col\ndomain,a.example,x\n", source_type="csv", source_name="x.csv")
        with pytest.raises(FeedValidationError):
            svc.feed_loader.import_bytes(b"x", source_type="yaml", source_name="x.yaml")
        with pytest.raises(FeedSecurityError):
            svc.feed_loader.import_bytes(b"a" * 2048, source_type="json", source_name="big.json")

        too_many = json.dumps(
            {
                "name": "Big",
                "version": "1",
                "indicators": [
                    {"type": "domain", "value": f"d{i}.example"} for i in range(5)
                ],
            }
        ).encode("utf-8")
        with pytest.raises(FeedSecurityError):
            svc.feed_loader.import_bytes(too_many, source_type="json", source_name="many.json")

        with pytest.raises(FeedNotFoundError):
            svc.feed_loader.import_bundled_feed("does_not_exist.json")

        # Excessive JSON nesting depth
        deep = b'{"name":"d","version":"1","indicators":[' + b'{"a":' * 10 + b'1' + b'}' * 10 + b']}'
        with pytest.raises(FeedSecurityError):
            svc.feed_loader.import_bytes(deep, source_type="json", source_name="deep.json")
    finally:
        conn.close()
