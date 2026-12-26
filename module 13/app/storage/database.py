"""SQLite connection management, path validation, and Flask lifecycle hooks."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from flask import Flask, current_app, g

from app.logger import logger
from app.storage.exceptions import DatabasePathError, StorageError
from app.storage.migrations import apply_migrations

DEFAULT_DB_PATH = "instance/phishtriage.db"
DEFAULT_DB_TIMEOUT = 5.0
ALLOWED_DB_EXTENSIONS = frozenset({".db", ".sqlite", ".sqlite3"})


def _get_project_root(app: Flask | None = None) -> Path:
    if app is not None:
        return Path(app.root_path).resolve().parent
    return Path(__file__).resolve().parent.parent.parent


def validate_db_path(
    db_path: str | Path,
    *,
    project_root: Path | None = None,
) -> str:
    """Validate and normalize the configured SQLite database path.

    Rules:
    - ``:memory:`` is allowed for isolated tests.
    - Null bytes and empty strings are rejected.
    - Relative paths must stay inside ``project_root`` (blocks ``..`` traversal).
    - Paths inside ``app/static`` or ``app/templates`` are always rejected so
      database files cannot be served via web routes.
    - File-backed paths must use an allowed SQLite extension.
    """
    raw = str(db_path).strip() if db_path is not None else ""
    if not raw:
        raise DatabasePathError("Database path cannot be empty.")
    if "\x00" in raw:
        raise DatabasePathError("Database path contains invalid null byte.")
    if raw == ":memory:":
        return ":memory:"

    root = (project_root or _get_project_root()).resolve()
    candidate = Path(raw)

    if candidate.is_absolute():
        resolved = candidate.resolve(strict=False)
    else:
        resolved = (root / candidate).resolve(strict=False)
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise DatabasePathError(
                "Relative database path must remain within the project directory."
            ) from exc

    if resolved.suffix.lower() not in ALLOWED_DB_EXTENSIONS:
        raise DatabasePathError(
            "Database path must use a SQLite file extension (.db, .sqlite, or .sqlite3)."
        )

    protected_dirs = (
        (root / "app" / "static").resolve(strict=False),
        (root / "app" / "templates").resolve(strict=False),
    )
    for protected in protected_dirs:
        try:
            resolved.relative_to(protected)
            raise DatabasePathError(
                "Database path cannot reside inside web-exposed static or template directories."
            )
        except ValueError:
            pass

    if resolved.exists() and resolved.is_dir():
        raise DatabasePathError("Database path must point to a file, not a directory.")

    return str(resolved)


def _apply_restrictive_permissions(path: str) -> None:
    """Set owner-only permissions on the SQLite database file where supported."""
    if path == ":memory:" or os.name != "posix":
        return
    try:
        if os.path.exists(path):
            os.chmod(path, 0o600)
    except OSError:
        logger.warning("Unable to apply restrictive permissions to database file.")


def connect_sqlite(db_path: str, timeout: float = DEFAULT_DB_TIMEOUT) -> sqlite3.Connection:
    """Open a configured SQLite connection with foreign keys, busy timeout, and WAL."""
    if db_path != ":memory:":
        parent = Path(db_path).parent
        if not parent.exists():
            parent.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                try:
                    os.chmod(parent, 0o700)
                except OSError:
                    pass

    try:
        conn = sqlite3.connect(
            db_path,
            timeout=timeout,
            isolation_level=None,  # Explicit transaction management
            detect_types=0,
        )
    except sqlite3.Error as exc:
        logger.error("SQLite connection failed: %s", type(exc).__name__)
        raise StorageError("Unable to open database connection.") from exc

    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        timeout_ms = max(0, int(timeout * 1000))
        conn.execute(f"PRAGMA busy_timeout = {timeout_ms};")
        if db_path != ":memory:":
            try:
                conn.execute("PRAGMA journal_mode = WAL;")
            except sqlite3.Error:
                logger.warning("WAL journal mode unavailable; continuing with default mode.")
            _apply_restrictive_permissions(db_path)
    except sqlite3.Error as exc:
        conn.close()
        raise StorageError("Unable to configure database connection.") from exc

    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run a block inside an explicit SQLite transaction with rollback on error."""
    already_in_tx = conn.in_transaction
    if not already_in_tx:
        conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except Exception:
        if not already_in_tx and conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    else:
        if not already_in_tx and conn.in_transaction:
            conn.execute("COMMIT")


def get_db() -> sqlite3.Connection:
    """Return the request/app-context SQLite connection, creating it if needed."""
    conn: sqlite3.Connection | None = g.get("_phishtriage_db")
    if conn is None:
        db_path = current_app.config["PHISHTRIAGE_DB_PATH"]
        timeout = float(current_app.config.get("PHISHTRIAGE_DB_TIMEOUT", DEFAULT_DB_TIMEOUT))
        conn = connect_sqlite(db_path, timeout=timeout)
        g._phishtriage_db = conn
    return conn


def close_db(_exc: BaseException | None = None) -> None:
    """Close the app-context SQLite connection on teardown."""
    conn: sqlite3.Connection | None = g.pop("_phishtriage_db", None)
    if conn is not None:
        conn.close()


def init_db(app: Flask) -> list[int]:
    """Validate database path, create schema if missing, and apply pending migrations."""
    raw_path = app.config.get("PHISHTRIAGE_DB_PATH", DEFAULT_DB_PATH)
    project_root = _get_project_root(app)
    validated_path = validate_db_path(raw_path, project_root=project_root)
    app.config["PHISHTRIAGE_DB_PATH"] = validated_path

    timeout = float(app.config.get("PHISHTRIAGE_DB_TIMEOUT", DEFAULT_DB_TIMEOUT))
    if timeout <= 0:
        timeout = DEFAULT_DB_TIMEOUT
        app.config["PHISHTRIAGE_DB_TIMEOUT"] = timeout

    conn = connect_sqlite(validated_path, timeout=timeout)
    try:
        applied = apply_migrations(conn)
        from app.ioc.schema import apply_ioc_migrations

        apply_ioc_migrations(conn)
        _apply_restrictive_permissions(validated_path)
        return applied
    finally:
        # Keep the connection alive only for :memory: databases via app extensions
        if validated_path == ":memory:":
            app.extensions["phishtriage_memory_db"] = conn
        else:
            conn.close()


def init_app(app: Flask) -> None:
    """Register database lifecycle hooks and run idempotent initialization."""
    app.teardown_appcontext(close_db)

    # For :memory: databases, reuse the single connection bound to app.extensions
    orig_get_db = get_db

    def _ctx_get_db() -> sqlite3.Connection:
        if app.config["PHISHTRIAGE_DB_PATH"] == ":memory:":
            mem_conn = app.extensions.get("phishtriage_memory_db")
            if mem_conn is not None:
                return mem_conn
        return orig_get_db()

    app.extensions["phishtriage_get_db"] = _ctx_get_db
    init_db(app)


def get_app_db() -> sqlite3.Connection:
    """Fetch the active connection using the app's configured provider."""
    provider = current_app.extensions.get("phishtriage_get_db")
    if callable(provider):
        return provider()
    return get_db()
