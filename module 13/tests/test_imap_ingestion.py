"""Unit, integration, API, and security tests for Gmail IMAP auto-triage connector."""

from __future__ import annotations

from pathlib import Path

import pytest

from app import create_app
from app.ingestion import (
    ImapConfig,
    ImapConnectionError,
    ImapConnector,
    IngestionLimits,
    ValidationError,
)

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


class FakeImapClient:
    """Offline mock of imaplib.IMAP4_SSL recording readonly & BODY.PEEK usage."""

    def __init__(self, messages_by_uid: dict[str, bytes], *, fail_login: bool = False):
        self.messages_by_uid = dict(messages_by_uid)
        self.fail_login = fail_login
        self.selected_mailbox = None
        self.selected_readonly = None
        self.login_args = None
        self.fetch_commands: list[tuple[str, str]] = []
        self.closed = False
        self.logged_out = False

    def login(self, user: str, password: str):
        self.login_args = (user, password)
        if self.fail_login:
            raise RuntimeError(f"Authentication failed for {user} using {password}")
        return "OK", [b"Logged in"]

    def select(self, mailbox: str = "INBOX", readonly: bool = False):
        self.selected_mailbox = mailbox
        self.selected_readonly = readonly
        return "OK", [str(len(self.messages_by_uid)).encode("ascii")]

    def uid(self, command: str, *args):
        cmd = command.upper()
        if cmd == "SEARCH":
            joined = " ".join(self.messages_by_uid.keys()).encode("ascii")
            return "OK", [joined]
        if cmd == "FETCH":
            uid = str(args[0])
            spec = str(args[1])
            self.fetch_commands.append((uid, spec))
            raw = self.messages_by_uid.get(uid)
            if raw is None:
                return "NO", []
            if "RFC822.SIZE" in spec:
                return "OK", [f"{uid} (RFC822.SIZE {len(raw)})".encode("ascii")]
            if "BODY.PEEK[]" in spec:
                return "OK", [(b"1 (BODY[] {10})", raw)]
        return "NO", []

    def close(self):
        self.closed = True
        return "OK", []

    def logout(self):
        self.logged_out = True
        return "BYE", []


def test_imap_config_validation_and_secret_scrubbing():
    cfg = ImapConfig(
        enabled=False,
        host="imap.gmail.com",
        port=993,
        username="analyst@gmail.com",
        app_password="abcd efgh ijkl mnop",
    )
    assert cfg.app_password == "abcdefghijklmnop"
    pub = cfg.to_public_dict()
    assert pub["password_configured"] is True
    assert pub["username_masked"] == "an***@gmail.com"
    assert "abcdefghijklmnop" not in repr(pub)

    with pytest.raises(ValidationError):
        ImapConfig(host="imap.gmail.com\r\nBAD")
    with pytest.raises(ValidationError):
        ImapConfig(mailbox="INBOX\nSELECT OTHER")
    with pytest.raises(ValidationError):
        ImapConfig(search_criteria="UNSEEN\r\nUID")
    with pytest.raises(ValidationError):
        ImapConfig(port=70000)

    # Error scrubbing must never echo the Gmail App Password
    fake = FakeImapClient({}, fail_login=True)
    connector = ImapConnector(cfg, client_factory=lambda: fake)
    with pytest.raises(ImapConnectionError) as exc_info:
        connector.test_connection()
    assert "abcdefghijklmnop" not in str(exc_info.value)


def test_imap_connector_readonly_peek_and_size_limit():
    small_msg = b"From: a@example.com\r\nSubject: Small\r\n\r\nHello"
    huge_msg = b"From: b@example.com\r\nSubject: Huge\r\n\r\n" + (b"A" * 5000)
    fake = FakeImapClient({"101": small_msg, "102": huge_msg})

    cfg = ImapConfig(
        username="analyst@gmail.com",
        app_password="secretapppassword",
        readonly=True,
    )
    limits = IngestionLimits(max_message_bytes=1024)
    connector = ImapConnector(cfg, limits=limits, client_factory=lambda: fake)

    fetched, total_matching, warnings = connector.fetch_messages()
    assert total_matching == 2
    assert len(fetched) == 1
    assert fetched[0].uid == "101"
    assert fake.selected_readonly is True
    assert any("exceeds limit" in w for w in warnings)
    # Must use BODY.PEEK[] so Gmail UNSEEN state stays untouched
    assert any(spec == "(BODY.PEEK[])" for _, spec in fake.fetch_commands)
    assert fake.logged_out is True


def test_imap_api_sync_runs_full_triage_and_deduplicates_on_repoll(tmp_path: Path):
    phish_bytes = (SAMPLES_DIR / "phishing" / "phish_spf_dkim_dmarc_fail.eml").read_bytes()
    fake = FakeImapClient({"501": phish_bytes})

    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "imap_api.db"),
            "PHISHTRIAGE_IMAP_USERNAME": "soc-inbox@gmail.com",
            "PHISHTRIAGE_IMAP_APP_PASSWORD": "xxxx yyyy zzzz wwww",
        }
    )
    poller = app.extensions["phishtriage_imap_poller"]
    poller._client_factory = lambda: fake

    client = app.test_client()

    # 1. Status hides secrets cleanly
    status_res = client.get("/api/ingestion/imap/status")
    assert status_res.status_code == 200
    assert status_res.json["configured"] is True
    assert status_res.json["password_configured"] is True
    assert "xxxxyyyyzzzzwwww" not in status_res.get_data(as_text=True)

    # 2. Test connection verifies readonly mailbox & count
    test_res = client.post("/api/ingestion/imap/test", json={})
    assert test_res.status_code == 200
    assert test_res.json["ok"] is True
    assert test_res.json["readonly"] is True
    assert test_res.json["matching_count"] == 1

    # 3. First sync creates persistent Case + runs Scoring, Escalation & Alerts
    sync1 = client.post("/api/ingestion/imap/sync", json={})
    assert sync1.status_code == 200
    batch1 = sync1.json["batch"]
    assert batch1["source_type"] == "IMAP_SYNC"
    assert batch1["parsed_count"] == 1
    assert batch1["persisted_count"] == 1
    case_id = batch1["items"][0]["case_id"]
    assert isinstance(case_id, int) and case_id > 0

    alerts = client.get("/api/scoring/alerts?min_score=40")
    assert alerts.status_code == 200
    assert any(a["case_id"] == case_id for a in alerts.json["alerts"])

    report = client.get(f"/api/cases/{case_id}/report")
    assert report.status_code == 200
    assert len(report.json["domains"]) == 10

    # 4. Second sync while message remains UNSEEN skips duplicate without recreating case
    sync2 = client.post("/api/ingestion/imap/sync", json={})
    assert sync2.status_code == 200
    batch2 = sync2.json["batch"]
    assert batch2["persisted_count"] == 0
    assert batch2["skipped_count"] == 1
    assert sync2.json["status"]["total_persisted"] == 1
    assert sync2.json["status"]["total_skipped_duplicates"] == 1


def test_ingestion_js_has_no_unsafe_dom_sinks():
    ing_js = (
        Path(__file__).resolve().parents[1] / "app" / "static" / "js" / "ingestion.js"
    ).read_text(encoding="utf-8")
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in ing_js
