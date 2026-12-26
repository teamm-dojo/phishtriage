"""Cross-case correlation and contextual significance tests for Module 10."""

from __future__ import annotations

from pathlib import Path

from app.ioc import IOCCorrelator, IOCRepository, IOCService
from app.parser import parse_email
from app.storage import CaseRepository, apply_migrations, connect_sqlite, validate_db_path


def _make_eml(sender: str, url: str, subject: str, attachment: bytes | None = None) -> bytes:
    if attachment is None:
        return (
            f"From: {sender}\r\nTo: victim@target.example\r\nSubject: {subject}\r\n"
            f"Received: from relay-{subject.lower()}.example ([203.0.113.99]) by mx-{subject.lower()}.example ([10.9.9.9]); Tue, 15 Jan 2024 10:00:00 +0000\r\n"
            f"\r\nCheck {url}\r\n"
        ).encode("utf-8")
    import base64

    b64 = base64.b64encode(attachment).decode("ascii")
    return (
        f"From: {sender}\r\nTo: victim@target.example\r\nSubject: {subject}\r\n"
        f"Received: from relay-{subject.lower()}.example ([198.51.100.10]) by mx.target.example ([10.0.0.5]); Tue, 15 Jan 2024 10:00:00 +0000\r\n"
        f"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n"
        f"--b\r\nContent-Type: text/plain\r\n\r\nSee {url}\r\n"
        f"--b\r\nContent-Type: text/plain; name=\"doc.txt\"\r\nContent-Disposition: attachment; filename=\"doc.txt\"\r\n"
        f"Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--b--\r\n"
    ).encode("utf-8")


def test_cross_case_shared_domain_url_and_sha256_correlation(tmp_path: Path):
    conn = connect_sqlite(validate_db_path(tmp_path / "corr.db"))
    try:
        apply_migrations(conn)
        repo = CaseRepository(conn)
        c1 = repo.create_case(parse_email(_make_eml("a@shared-camp.example", "https://shared-camp.example/login?step=1", "C1", b"identical-bytes")))
        c2 = repo.create_case(parse_email(_make_eml("b@shared-camp.example", "https://shared-camp.example/login?step=1", "C2", b"identical-bytes")))
        c3 = repo.create_case(parse_email(_make_eml("c@shared-camp.example", "https://shared-camp.example/other", "C3", b"different-bytes")))
        c_unrelated = repo.create_case(parse_email(_make_eml("z@unrelated-org.example", "https://unrelated-org.example/info", "U1")))
        repo.archive_case(c3.id)

        ioc_repo = IOCRepository(conn)
        correlator = IOCCorrelator(ioc_repo)

        # Domain appears in 3 distinct cases (c1, c2, c3)
        dom = ioc_repo.get_ioc_by_value("domain", "shared-camp.example")
        assert dom is not None
        assert dom.distinct_case_count == 3

        # Different URL paths stay distinct!
        u1 = ioc_repo.get_ioc_by_value("url", "https://shared-camp.example/login?step=1")
        u3 = ioc_repo.get_ioc_by_value("url", "https://shared-camp.example/other")
        assert u1 is not None and u1.distinct_case_count == 2
        assert u3 is not None and u3.distinct_case_count == 1

        # Exact attachment SHA-256 correlates c1 and c2 with 'strong' significance
        import hashlib

        shared_sha = hashlib.sha256(b"identical-bytes").hexdigest()
        sha_ioc = ioc_repo.get_ioc_by_value("sha256", shared_sha)
        assert sha_ioc is not None
        assert sha_ioc.distinct_case_count == 2
        assert sha_ioc.significance == "strong"

        corr = correlator.correlate_case(c1.id, include_archived=True)
        assert isinstance(corr["risk_score"], (int, float))
        assert 0 <= corr["risk_score"] <= 100
        assert corr["threat_class"] in {"benign", "credential_phish", "bec", "malware", "suspicious"}
        related_ids = {rc["case_id"] for rc in corr["related_cases"]}
        assert related_ids == {c2.id, c3.id}
        assert c_unrelated.id not in related_ids
        # Private/documentation IPs excluded by default
        assert corr["excluded_internal_count"] >= 1

        # Archived flag explicitly surfaced
        c3_entry = next(rc for rc in corr["related_cases"] if rc["case_id"] == c3.id)
        assert c3_entry["is_archived"] is True
        assert "ARCHIVED" in c3_entry["explanation"]

        # Excluding archived cases omits c3
        active_only = correlator.correlate_case(c1.id, include_archived=False)
        assert {rc["case_id"] for rc in active_only["related_cases"]} == {c2.id}

        # Unrelated case has no correlations (when internal excluded)
        unrel_corr = correlator.correlate_case(c_unrelated.id)
        assert unrel_corr["related_case_count"] == 0
    finally:
        conn.close()


def test_common_infrastructure_excluded_by_default(tmp_path: Path):
    conn = connect_sqlite(validate_db_path(tmp_path / "common.db"))
    try:
        apply_migrations(conn)
        repo = CaseRepository(conn)
        c1 = repo.create_case(parse_email(b"From: alice@gmail.com\r\nTo: v@target.example\r\nSubject: Hi1\r\n\r\nHello\r\n"))
        c2 = repo.create_case(parse_email(b"From: bob@gmail.com\r\nTo: v@target.example\r\nSubject: Hi2\r\n\r\nHello\r\n"))

        ioc_repo = IOCRepository(conn)
        gmail = ioc_repo.get_ioc_by_value("domain", "gmail.com")
        assert gmail is not None
        assert gmail.is_common_infrastructure is True
        assert gmail.significance == "informational"

        correlator = IOCCorrelator(ioc_repo)
        default_corr = correlator.correlate_case(c1.id)
        assert default_corr["related_case_count"] == 0
        assert default_corr["excluded_common_infra_count"] >= 1

        with_common = correlator.correlate_case(c1.id, include_common=True)
        assert c2.id in {rc["case_id"] for rc in with_common["related_cases"]}
    finally:
        conn.close()


def test_shared_indicators_listing(tmp_path: Path):
    conn = connect_sqlite(validate_db_path(tmp_path / "shared_list.db"))
    try:
        apply_migrations(conn)
        repo = CaseRepository(conn)
        repo.create_case(parse_email(_make_eml("x@dup.example", "https://dup.example/a", "1")))
        repo.create_case(parse_email(_make_eml("y@dup.example", "https://dup.example/b", "2")))
        svc = IOCService(conn)
        shared = svc.correlator.find_shared_indicators(min_cases=2)
        assert shared["total"] >= 1
        assert any(i["canonical_value"] == "dup.example" for i in shared["items"])
    finally:
        conn.close()
