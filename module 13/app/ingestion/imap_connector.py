"""Read-only Gmail / RFC 3501 IMAP over TLS connector and background poller."""

from __future__ import annotations

import imaplib
import re
import ssl
import threading
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Callable

from app.ingestion.exceptions import IngestionError, ValidationError
from app.ingestion.models import IngestionLimits
from app.logger import logger

DEFAULT_IMAP_HOST = "imap.gmail.com"
DEFAULT_IMAP_PORT = 993
DEFAULT_IMAP_MAILBOX = "INBOX"
DEFAULT_IMAP_SEARCH = "UNSEEN"
DEFAULT_IMAP_POLL_SECONDS = 60
DEFAULT_IMAP_MAX_MESSAGES = 10
DEFAULT_IMAP_TIMEOUT_SECONDS = 15

MIN_POLL_INTERVAL_SECONDS = 15
MAX_POLL_INTERVAL_SECONDS = 3600
MAX_IMAP_FETCH_LIMIT = 50

_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")
_CONTROL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
_RFC822_SIZE_RE = re.compile(rb"RFC822\.SIZE\s+(\d+)")
_ALLOWED_SEARCH_RE = re.compile(
    r"^(?:UNSEEN|ALL|RECENT|FLAGGED|NEW|OLD|SEEN|SINCE\s+\d{1,2}-[A-Za-z]{3}-\d{4})$",
    re.IGNORECASE,
)


class ImapConnectionError(IngestionError):
    """Raised when an IMAP TLS connection, login, or fetch operation fails."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _mask_email(address: str) -> str:
    cleaned = (address or "").strip()
    if not cleaned:
        return ""
    if "@" not in cleaned:
        return cleaned[:1] + "***"
    local, _, domain = cleaned.partition("@")
    prefix = local[:2] if len(local) > 2 else local[:1]
    return f"{prefix}***@{domain}"


def _scrub_secret(text: str, secret: str) -> str:
    if not text:
        return ""
    cleaned = text
    if secret:
        cleaned = cleaned.replace(secret, "***")
    return cleaned[:240]


def validate_imap_host(host: str) -> str:
    cleaned = (host or "").strip()
    if not cleaned or _CONTROL_RE.search(cleaned) or not _HOST_RE.match(cleaned):
        raise ValidationError("IMAP host must be a valid DNS hostname or IP literal.")
    return cleaned


def validate_imap_port(port: Any) -> int:
    if isinstance(port, bool):
        raise ValidationError("IMAP port must be an integer between 1 and 65535.")
    try:
        parsed = int(port)
    except (TypeError, ValueError) as exc:
        raise ValidationError("IMAP port must be an integer between 1 and 65535.") from exc
    if parsed < 1 or parsed > 65535:
        raise ValidationError("IMAP port must be between 1 and 65535.")
    return parsed


def validate_imap_mailbox(mailbox: str) -> str:
    cleaned = (mailbox or "").strip()
    if not cleaned or len(cleaned) > 128 or _CONTROL_RE.search(cleaned):
        raise ValidationError("IMAP mailbox name is invalid.")
    if any(ch in cleaned for ch in ('"', "\\")):
        raise ValidationError("IMAP mailbox name contains disallowed quote characters.")
    return cleaned


def validate_imap_search(criteria: str) -> str:
    cleaned = " ".join((criteria or "").strip().split())
    if not cleaned or _CONTROL_RE.search(cleaned) or not _ALLOWED_SEARCH_RE.match(cleaned):
        raise ValidationError(
            "IMAP search criteria must be one of: UNSEEN, ALL, RECENT, FLAGGED, SINCE DD-Mon-YYYY."
        )
    return cleaned.upper()


@dataclass(frozen=True, slots=True)
class ImapConfig:
    """Validated runtime configuration for the Gmail IMAP connector."""

    enabled: bool = False
    host: str = DEFAULT_IMAP_HOST
    port: int = DEFAULT_IMAP_PORT
    username: str = ""
    app_password: str = ""
    mailbox: str = DEFAULT_IMAP_MAILBOX
    search_criteria: str = DEFAULT_IMAP_SEARCH
    readonly: bool = True
    poll_interval_seconds: int = DEFAULT_IMAP_POLL_SECONDS
    max_messages_per_poll: int = DEFAULT_IMAP_MAX_MESSAGES
    timeout_seconds: int = DEFAULT_IMAP_TIMEOUT_SECONDS
    default_priority: str = "MEDIUM"
    skip_duplicates: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "host", validate_imap_host(self.host))
        object.__setattr__(self, "port", validate_imap_port(self.port))
        object.__setattr__(self, "mailbox", validate_imap_mailbox(self.mailbox))
        object.__setattr__(self, "search_criteria", validate_imap_search(self.search_criteria))

        user_clean = (self.username or "").strip()
        if _CONTROL_RE.search(user_clean):
            raise ValidationError("IMAP username contains invalid control characters.")
        object.__setattr__(self, "username", user_clean)

        # Strip optional spaces Google displays in 16-char App Passwords ("abcd efgh ijkl mnop")
        pw_clean = "".join((self.app_password or "").split())
        if _CONTROL_RE.search(self.app_password or ""):
            raise ValidationError("IMAP app password contains invalid control characters.")
        object.__setattr__(self, "app_password", pw_clean)

        interval = int(self.poll_interval_seconds)
        if interval < MIN_POLL_INTERVAL_SECONDS or interval > MAX_POLL_INTERVAL_SECONDS:
            raise ValidationError(
                f"poll_interval_seconds must be between {MIN_POLL_INTERVAL_SECONDS} and {MAX_POLL_INTERVAL_SECONDS}."
            )
        object.__setattr__(self, "poll_interval_seconds", interval)

        max_msgs = int(self.max_messages_per_poll)
        if max_msgs < 1 or max_msgs > MAX_IMAP_FETCH_LIMIT:
            raise ValidationError(
                f"max_messages_per_poll must be between 1 and {MAX_IMAP_FETCH_LIMIT}."
            )
        object.__setattr__(self, "max_messages_per_poll", max_msgs)

    @property
    def is_configured(self) -> bool:
        return bool(self.username and self.app_password)

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize configuration with secrets strictly omitted/masked."""
        return {
            "enabled": self.enabled,
            "configured": self.is_configured,
            "host": self.host,
            "port": self.port,
            "username_masked": _mask_email(self.username),
            "password_configured": bool(self.app_password),
            "mailbox": self.mailbox,
            "search_criteria": self.search_criteria,
            "readonly": self.readonly,
            "poll_interval_seconds": self.poll_interval_seconds,
            "max_messages_per_poll": self.max_messages_per_poll,
            "timeout_seconds": self.timeout_seconds,
            "default_priority": self.default_priority,
            "skip_duplicates": self.skip_duplicates,
        }


@dataclass(slots=True)
class ImapFetchedMessage:
    """Raw RFC 5322 email fetched over IMAP TLS prior to static triage."""

    uid: str
    raw_bytes: bytes
    size_bytes: int


class ImapConnector:
    """Read-only IMAP-over-TLS client fetching bounded RFC 5322 messages."""

    def __init__(
        self,
        config: ImapConfig,
        *,
        limits: IngestionLimits | None = None,
        client_factory: Callable[..., imaplib.IMAP4_SSL] | None = None,
    ) -> None:
        self._config = config
        self._limits = limits or IngestionLimits()
        self._client_factory = client_factory or self._default_client_factory

    def _default_client_factory(self) -> imaplib.IMAP4_SSL:
        ctx = ssl.create_default_context()
        return imaplib.IMAP4_SSL(
            self._config.host,
            self._config.port,
            ssl_context=ctx,
            timeout=self._config.timeout_seconds,
        )

    def _open_authenticated_mailbox(self) -> imaplib.IMAP4_SSL:
        if not self._config.is_configured:
            raise ValidationError(
                "Gmail IMAP credentials are not configured. Set PHISHTRIAGE_IMAP_USERNAME and PHISHTRIAGE_IMAP_APP_PASSWORD in .env or provide them in the request."
            )
        try:
            conn = self._client_factory()
        except Exception as exc:
            msg = _scrub_secret(str(exc), self._config.app_password)
            raise ImapConnectionError(
                f"Failed to connect to IMAP server {self._config.host}:{self._config.port}: {msg}"
            ) from exc

        try:
            status, data = conn.login(self._config.username, self._config.app_password)
            if status != "OK":
                raise ImapConnectionError("IMAP authentication was rejected by server.")
            sel_status, sel_data = conn.select(
                self._quoted_mailbox(self._config.mailbox),
                readonly=bool(self._config.readonly),
            )
            if sel_status != "OK":
                detail = _scrub_secret(str(sel_data), self._config.app_password)
                raise ImapConnectionError(
                    f"Unable to open mailbox '{self._config.mailbox}': {detail}"
                )
            return conn
        except ImapConnectionError:
            self._safe_logout(conn)
            raise
        except Exception as exc:
            self._safe_logout(conn)
            msg = _scrub_secret(str(exc), self._config.app_password)
            raise ImapConnectionError(f"IMAP authentication/select failed: {msg}") from exc

    @staticmethod
    def _quoted_mailbox(mailbox: str) -> str:
        # Quote mailbox safely when spaces are present (e.g. "[Gmail]/All Mail")
        return f'"{mailbox}"' if " " in mailbox else mailbox

    @staticmethod
    def _safe_logout(conn: Any) -> None:
        try:
            conn.close()
        except Exception:
            pass
        try:
            conn.logout()
        except Exception:
            pass

    def _search_uids(self, conn: Any) -> list[str]:
        status, data = conn.uid("SEARCH", None, self._config.search_criteria)
        if status != "OK" or not data:
            raise ImapConnectionError("IMAP UID SEARCH failed.")
        raw_line = data[0]
        if isinstance(raw_line, bytes):
            tokens = raw_line.decode("ascii", errors="ignore").split()
        elif isinstance(raw_line, str):
            tokens = raw_line.split()
        else:
            tokens = []
        return [tok for tok in tokens if tok.isdigit()]

    def test_connection(self) -> dict[str, Any]:
        """Verify TLS connection, App Password login, and read-only mailbox selection."""
        conn = self._open_authenticated_mailbox()
        try:
            uids = self._search_uids(conn)
            return {
                "ok": True,
                "host": self._config.host,
                "port": self._config.port,
                "mailbox": self._config.mailbox,
                "readonly": bool(self._config.readonly),
                "search_criteria": self._config.search_criteria,
                "matching_count": len(uids),
            }
        finally:
            self._safe_logout(conn)

    def fetch_messages(self, *, max_messages: int | None = None) -> tuple[list[ImapFetchedMessage], int, list[str]]:
        """Fetch newest matching raw RFC 5322 emails up to configured limit."""
        effective_limit = (
            min(int(max_messages), MAX_IMAP_FETCH_LIMIT)
            if max_messages is not None
            else self._config.max_messages_per_poll
        )
        if effective_limit <= 0:
            raise ValidationError("max_messages must be a positive integer.")

        conn = self._open_authenticated_mailbox()
        fetched: list[ImapFetchedMessage] = []
        warnings: list[str] = []
        total_matching = 0

        try:
            uids = self._search_uids(conn)
            total_matching = len(uids)
            if total_matching == 0:
                return [], 0, []

            # Fetch most recent UIDs first so analysts see newest emails promptly
            target_uids = uids[-effective_limit:][::-1]
            if total_matching > effective_limit:
                warnings.append(
                    f"Mailbox matched {total_matching} message(s); bounded sync fetched newest {effective_limit}."
                )

            for uid in target_uids:
                size_status, size_data = conn.uid("FETCH", uid, "(RFC822.SIZE)")
                if size_status == "OK" and size_data:
                    first_item = size_data[0]
                    size_blob = (
                        first_item[0]
                        if isinstance(first_item, tuple)
                        else first_item
                    )
                    if isinstance(size_blob, bytes):
                        m = _RFC822_SIZE_RE.search(size_blob)
                        if m and int(m.group(1)) > self._limits.max_message_bytes:
                            warnings.append(
                                f"Skipped UID {uid}: size {int(m.group(1))} bytes exceeds limit {self._limits.max_message_bytes}."
                            )
                            continue

                body_status, body_data = conn.uid("FETCH", uid, "(BODY.PEEK[])")
                if body_status != "OK" or not body_data:
                    warnings.append(f"Skipped UID {uid}: server failed to return message payload.")
                    continue

                raw_bytes: bytes | None = None
                for part in body_data:
                    if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                        raw_bytes = bytes(part[1])
                        break

                if not raw_bytes:
                    warnings.append(f"Skipped UID {uid}: empty RFC 5322 payload.")
                    continue

                if len(raw_bytes) > self._limits.max_message_bytes:
                    warnings.append(
                        f"Skipped UID {uid}: downloaded size {len(raw_bytes)} bytes exceeds limit."
                    )
                    continue

                fetched.append(
                    ImapFetchedMessage(
                        uid=uid,
                        raw_bytes=raw_bytes,
                        size_bytes=len(raw_bytes),
                    )
                )

            return fetched, total_matching, warnings
        except ImapConnectionError:
            raise
        except Exception as exc:
            msg = _scrub_secret(str(exc), self._config.app_password)
            raise ImapConnectionError(f"IMAP fetch failed: {msg}") from exc
        finally:
            self._safe_logout(conn)


class ImapPoller:
    """Thread-safe background auto-poller + manual sync orchestrator for PhishTriage."""

    def __init__(
        self,
        app: Any,
        config: ImapConfig,
        *,
        client_factory: Callable[..., imaplib.IMAP4_SSL] | None = None,
    ) -> None:
        self._app = app
        self._config = config
        self._client_factory = client_factory
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._last_run_at: str | None = None
        self._last_status: str = "idle"
        self._last_error: str | None = None
        self._last_batch: dict[str, Any] | None = None
        self._total_runs: int = 0
        self._total_fetched: int = 0
        self._total_persisted: int = 0
        self._total_skipped_duplicates: int = 0
        self._total_failed: int = 0

    @property
    def config(self) -> ImapConfig:
        with self._lock:
            return self._config

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop_event.is_set()

    def update_config(
        self,
        *,
        enabled: bool | None = None,
        host: str | None = None,
        port: int | None = None,
        username: str | None = None,
        app_password: str | None = None,
        mailbox: str | None = None,
        search_criteria: str | None = None,
        poll_interval_seconds: int | None = None,
        max_messages_per_poll: int | None = None,
        default_priority: str | None = None,
        skip_duplicates: bool | None = None,
    ) -> ImapConfig:
        with self._lock:
            updated = replace(
                self._config,
                enabled=self._config.enabled if enabled is None else bool(enabled),
                host=self._config.host if host is None else host,
                port=self._config.port if port is None else int(port),
                username=self._config.username if username is None else username,
                app_password=self._config.app_password if app_password is None else app_password,
                mailbox=self._config.mailbox if mailbox is None else mailbox,
                search_criteria=(
                    self._config.search_criteria if search_criteria is None else search_criteria
                ),
                poll_interval_seconds=(
                    self._config.poll_interval_seconds
                    if poll_interval_seconds is None
                    else int(poll_interval_seconds)
                ),
                max_messages_per_poll=(
                    self._config.max_messages_per_poll
                    if max_messages_per_poll is None
                    else int(max_messages_per_poll)
                ),
                default_priority=(
                    self._config.default_priority if default_priority is None else default_priority
                ),
                skip_duplicates=(
                    self._config.skip_duplicates
                    if skip_duplicates is None
                    else bool(skip_duplicates)
                ),
            )
            self._config = updated
            return updated

    def start(self) -> bool:
        with self._lock:
            if not self._config.is_configured:
                raise ValidationError(
                    "Cannot start IMAP auto-poller without Gmail username and App Password."
                )
            if self._thread is not None and self._thread.is_alive():
                return False
            self._config = replace(self._config, enabled=True)
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._poll_loop,
                name="PhishTriageImapPoller",
                daemon=True,
            )
            self._thread.start()
            logger.info(
                "Started Gmail IMAP background poller host=%s mailbox=%s interval=%ss",
                self._config.host,
                self._config.mailbox,
                self._config.poll_interval_seconds,
            )
            return True

    def stop(self) -> bool:
        thread: threading.Thread | None = None
        with self._lock:
            self._stop_event.set()
            self._config = replace(self._config, enabled=False)
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        with self._lock:
            self._thread = None
        logger.info("Stopped Gmail IMAP background poller.")
        return True

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.sync_now()
            except Exception as exc:  # pragma: no cover - defensive loop guard
                logger.warning("IMAP background poll iteration failed: %s", type(exc).__name__)
            interval = max(MIN_POLL_INTERVAL_SECONDS, self.config.poll_interval_seconds)
            if self._stop_event.wait(timeout=interval):
                break

    def sync_now(
        self,
        *,
        override_config: ImapConfig | None = None,
        save_as_case: bool = True,
        skip_duplicates: bool | None = None,
        max_messages: int | None = None,
        priority: str | None = None,
        actor: str = "gmail-imap-poller",
    ) -> dict[str, Any]:
        """Fetch matching emails from IMAP and run full PhishTriage ingestion pipeline."""
        from app.ingestion.service import IngestionService
        from app.storage import CaseRepository, get_app_db

        cfg = override_config or self.config
        effective_skip = cfg.skip_duplicates if skip_duplicates is None else bool(skip_duplicates)
        effective_prio = priority or cfg.default_priority

        connector = ImapConnector(
            cfg,
            limits=self._app.extensions.get("phishtriage_ingestion_limits"),
            client_factory=self._client_factory,
        )

        with self._lock:
            self._last_run_at = _utc_now_iso()
            self._total_runs += 1

        try:
            fetched_msgs, total_matching, fetch_warnings = connector.fetch_messages(
                max_messages=max_messages
            )
            raw_list = [m.raw_bytes for m in fetched_msgs]

            with self._app.app_context():
                svc = IngestionService(
                    repository=CaseRepository(get_app_db()),
                    sample_library=self._app.extensions.get("phishtriage_sample_library"),
                    limits=self._app.extensions.get("phishtriage_ingestion_limits"),
                    yara_engine=self._app.extensions.get("phishtriage_yara_engine"),
                    rule_engine=self._app.extensions.get("phishtriage_rule_engine"),
                )
                batch = svc.ingest_imap_messages(
                    raw_list,
                    source_name=f"{cfg.host}/{cfg.mailbox} ({cfg.search_criteria})",
                    total_discovered=total_matching,
                    save_as_case=save_as_case,
                    priority=effective_prio,
                    actor=actor,
                    skip_duplicates=effective_skip,
                    extra_warnings=fetch_warnings,
                )

            batch_dict = batch.to_dict()
            with self._lock:
                self._last_status = "ok"
                self._last_error = None
                self._last_batch = batch_dict
                self._total_fetched += len(fetched_msgs)
                self._total_persisted += batch.persisted_count
                self._total_skipped_duplicates += batch.skipped_count
                self._total_failed += batch.failed_count

            return {
                "batch": batch_dict,
                "status": self.get_status(),
            }
        except Exception as exc:
            err_msg = _scrub_secret(str(exc), cfg.app_password)
            with self._lock:
                self._last_status = "error"
                self._last_error = err_msg
            logger.warning("IMAP sync failed: %s", err_msg)
            raise

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                **self._config.to_public_dict(),
                "polling_active": self.is_running,
                "last_run_at": self._last_run_at,
                "last_status": self._last_status,
                "last_error": self._last_error,
                "total_runs": self._total_runs,
                "total_fetched": self._total_fetched,
                "total_persisted": self._total_persisted,
                "total_skipped_duplicates": self._total_skipped_duplicates,
                "total_failed": self._total_failed,
                "last_batch": self._last_batch,
            }
