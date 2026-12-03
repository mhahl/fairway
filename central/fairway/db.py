"""SQLAlchemy 2.0 database manager supporting split SQLite WAL and PostgreSQL."""

from contextlib import contextmanager, nullcontext
import os
import secrets
import sqlite3
import threading
from typing import Any, Iterator

from sqlalchemy import case, create_engine, delete, event, func, inspect, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from .models import (
    AccessLog,
    Alert,
    Allowlist,
    Blocklist,
    BlocklistEntry,
    Decision,
    FairwayBase,
    LogsBase,
    Node,
    OffenseHistory,
    PowPolicy,
    Scenario,
    Setting,
    URLRule,
)


def normalize_database_url(raw: str) -> str:
    """Normalize PostgreSQL URLs to SQLAlchemy's psycopg3 dialect."""
    url = (raw or "").strip()
    if not url:
        return ""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def scalar_max(col: Any, val: Any):
    """Dialect-agnostic scalar MAX(col, val) (works on both SQLite and PostgreSQL)."""
    return case((col >= val, col), else_=val)


def _configure_sqlite_engine(engine: Engine, *, incremental_vacuum: bool = False) -> None:
    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_conn, _connection_record):
        cur = dbapi_conn.cursor()
        try:
            # auto_vacuum MUST be set before journal_mode=WAL initializes page 1
            if incremental_vacuum:
                cur.execute("PRAGMA auto_vacuum = INCREMENTAL;")
            cur.execute("PRAGMA journal_mode = WAL;")
            cur.execute("PRAGMA synchronous = NORMAL;")
            cur.execute("PRAGMA busy_timeout = 5000;")
            cur.execute("PRAGMA foreign_keys = ON;")
        finally:
            cur.close()


def _build_engine(url: str, *, is_logs: bool = False) -> Engine:
    if url.startswith("sqlite:"):
        engine = create_engine(
            url,
            connect_args={"check_same_thread": False, "timeout": 30.0},
            pool_size=8,
            max_overflow=8,
            pool_pre_ping=True,
            future=True,
        )
        _configure_sqlite_engine(engine, incremental_vacuum=is_logs)
        return engine
    return create_engine(
        url,
        pool_size=8,
        max_overflow=8,
        pool_pre_ping=True,
        future=True,
    )


class DatabaseManager:
    """Thread-safe SQLAlchemy 2.0 manager for split SQLite WAL or PostgreSQL."""

    def __init__(
        self,
        data_dir: str,
        initial_enroll_token: str = "",
        *,
        database_url: str = "",
        logs_database_url: str = "",
    ) -> None:
        self.data_dir = data_dir
        os.makedirs(self.data_dir, exist_ok=True)
        self.fairway_path = os.path.join(self.data_dir, "fairway.db")
        self.logs_path = os.path.join(self.data_dir, "logs.db")

        norm_main = normalize_database_url(database_url)
        norm_logs = normalize_database_url(logs_database_url)

        self.fairway_url = norm_main or f"sqlite:///{self.fairway_path}"
        if norm_logs:
            self.logs_url = norm_logs
        elif self.fairway_url.startswith("sqlite:"):
            self.logs_url = f"sqlite:///{self.logs_path}"
        else:
            self.logs_url = self.fairway_url

        self.fairway_engine = _build_engine(self.fairway_url, is_logs=False)
        if self.logs_url == self.fairway_url:
            self.logs_engine = self.fairway_engine
            self._shared_engine = True
        else:
            self.logs_engine = _build_engine(self.logs_url, is_logs=True)
            self._shared_engine = False

        self.dialect_name: str = self.fairway_engine.dialect.name
        self.logs_dialect_name: str = self.logs_engine.dialect.name
        self.is_sqlite: bool = self.dialect_name == "sqlite"
        self.is_sqlite_logs: bool = self.logs_dialect_name == "sqlite"

        self._FairwaySession = sessionmaker(
            bind=self.fairway_engine, expire_on_commit=False, future=True
        )
        self._LogsSession = sessionmaker(
            bind=self.logs_engine, expire_on_commit=False, future=True
        )
        self._write_lock = threading.Lock()
        self._logs_write_lock = threading.Lock()
        self._init_schemas(initial_enroll_token)

    def upsert(self, model: Any):
        """Return a dialect-appropriate INSERT statement supporting on_conflict_do_update/nothing."""
        if self.is_sqlite:
            return sqlite_insert(model)
        if self.dialect_name == "postgresql":
            return pg_insert(model)
        raise NotImplementedError(f"Upsert not implemented for dialect '{self.dialect_name}'")

    def logs_upsert(self, model: Any):
        if self.is_sqlite_logs:
            return sqlite_insert(model)
        if self.logs_dialect_name == "postgresql":
            return pg_insert(model)
        raise NotImplementedError(f"Upsert not implemented for dialect '{self.logs_dialect_name}'")

    @contextmanager
    def fairway_session(self) -> Iterator[Session]:
        """Short-lived read session for fairway state tables."""
        session = self._FairwaySession()
        try:
            yield session
        finally:
            session.close()

    @contextmanager
    def logs_session(self) -> Iterator[Session]:
        """Short-lived read session for access_logs."""
        session = self._LogsSession()
        try:
            yield session
        finally:
            session.close()

    @contextmanager
    def fairway_tx(self) -> Iterator[Session]:
        """Transactional session for fairway state writes (lock-serialized on SQLite)."""
        lock_ctx = self._write_lock if self.is_sqlite else nullcontext()
        with lock_ctx:
            session = self._FairwaySession()
            try:
                yield session
                session.commit()
            except Exception:
                session.rollback()
                raise
            finally:
                session.close()

    @contextmanager
    def logs_tx(self) -> Iterator[Session]:
        """Transactional session for access_logs writes (lock-serialized on SQLite)."""
        lock_ctx = self._logs_write_lock if self.is_sqlite_logs else nullcontext()
        with lock_ctx:
            session = self._LogsSession()
            try:
                yield session
                session.commit()
            except Exception:
                session.rollback()
                raise
            finally:
                session.close()

    @staticmethod
    def _ensure_column(engine: Engine, table: str, column: str, col_ddl: str) -> None:
        insp = inspect(engine)
        if not insp.has_table(table):
            return
        cols = {c["name"] for c in insp.get_columns(table)}
        if column not in cols:
            with engine.begin() as conn:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {col_ddl}"))

    def _init_schemas(self, initial_enroll_token: str) -> None:
        with (self._write_lock if self.is_sqlite else nullcontext()):
            FairwayBase.metadata.create_all(self.fairway_engine)
            self._ensure_column(
                self.fairway_engine, "nodes", "total_challenged", "BIGINT NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                self.fairway_engine, "blocklists", "action", "TEXT NOT NULL DEFAULT 'ban'"
            )
            self._ensure_column(
                self.fairway_engine,
                "url_rules",
                "challenge_difficulty",
                "INTEGER NOT NULL DEFAULT 0",
            )
            self._ensure_column(
                self.fairway_engine, "scenarios", "action", "TEXT NOT NULL DEFAULT 'ban'"
            )
            self._ensure_column(
                self.fairway_engine,
                "scenarios",
                "challenge_difficulty",
                "INTEGER NOT NULL DEFAULT 0",
            )

        with self.fairway_tx() as session:
            defaults = {
                "enroll_token": initial_enroll_token or ("enr_" + secrets.token_hex(24)),
                "auto_approve_nodes": "true",
                "progressive_bans": "true",
                "subnet_escalation_enabled": "false",
                "log_retention_days": "7",
                "alert_retention_days": "30",
                "cloudflare_auto_sync": "false",
                "cloudflare_last_synced": "0",
                "notify_on_ban": "false",
                "notify_on_node_offline": "false",
                "notify_on_feed_error": "false",
                "smtp_host": "",
                "smtp_port": "587",
                "smtp_username": "",
                "smtp_password": "",
                "smtp_from_addr": "",
                "smtp_to_addrs": "",
                "smtp_use_tls": "true",
                "telegram_bot_token": "",
                "telegram_chat_id": "",
                "flask_secret_key": secrets.token_hex(32),
                "pow_secret": secrets.token_hex(32),
                "pow_default_difficulty": "4",
                "pow_cookie_ttl_sec": "86400",
                "pow_challenge_ttl_sec": "300",
                "pow_page_title": "Verifying your browser",
                "pow_page_subtitle": "Automated anti-scraper check powered by Fairway.",
            }
            stmt = self.upsert(Setting).values(
                [{"key": k, "value": v} for k, v in defaults.items()]
            )
            session.execute(stmt.on_conflict_do_nothing(index_elements=[Setting.key]))

            if initial_enroll_token:
                node_count = session.scalar(select(func.count()).select_from(Node)) or 0
                if node_count == 0:
                    session.execute(
                        update(Setting)
                        .where(Setting.key == "enroll_token")
                        .values(value=initial_enroll_token)
                    )

        with (self._logs_write_lock if self.is_sqlite_logs else nullcontext()):
            if self.is_sqlite_logs:
                with self.logs_engine.begin() as conn:
                    conn.execute(text("PRAGMA auto_vacuum = INCREMENTAL;"))
            LogsBase.metadata.create_all(self.logs_engine)

    def get_setting(self, key: str, default: str = "") -> str:
        with self.fairway_session() as session:
            val = session.scalar(select(Setting.value).where(Setting.key == key))
            return val if val is not None else default

    def get_all_settings(self) -> dict[str, str]:
        with self.fairway_session() as session:
            rows = session.execute(select(Setting.key, Setting.value)).all()
            return {k: v for k, v in rows}

    def set_setting(self, key: str, value: str) -> None:
        with self.fairway_tx() as session:
            stmt = self.upsert(Setting).values(key=key, value=str(value))
            session.execute(
                stmt.on_conflict_do_update(
                    index_elements=[Setting.key],
                    set_={"value": stmt.excluded.value},
                )
            )

    def set_settings_bulk(self, pairs: dict[str, str]) -> None:
        if not pairs:
            return
        with self.fairway_tx() as session:
            stmt = self.upsert(Setting).values(
                [{"key": k, "value": str(v)} for k, v in pairs.items()]
            )
            session.execute(
                stmt.on_conflict_do_update(
                    index_elements=[Setting.key],
                    set_={"value": stmt.excluded.value},
                )
            )

    def is_empty_config(self) -> bool:
        with self.fairway_session() as session:
            for model in (Blocklist, URLRule, Scenario, Allowlist, PowPolicy):
                cnt = session.scalar(select(func.count()).select_from(model)) or 0
                if cnt > 0:
                    return False
        return True

    def incremental_vacuum_logs(self, pages: int = 200) -> None:
        if not self.is_sqlite_logs:
            return
        safe_pages = max(1, int(pages))
        with self.logs_tx() as session:
            session.execute(text(f"PRAGMA incremental_vacuum({safe_pages});"))

    def backup_fairway_db(self, dst_path: str) -> None:
        """Create an online WAL-safe SQLite backup with flask_secret_key scrubbed."""
        if not self.is_sqlite:
            raise NotImplementedError(
                "Online SQLite backup is unavailable on non-SQLite backends; use pg_dump or YAML export."
            )
        raw_conn = self.fairway_engine.raw_connection()
        dst = None
        try:
            src_sqlite = getattr(raw_conn, "driver_connection", raw_conn)
            dst = sqlite3.connect(dst_path)
            src_sqlite.backup(dst)
            dst.execute("DELETE FROM settings WHERE key = 'flask_secret_key'")
            dst.commit()
        finally:
            if dst is not None:
                try:
                    dst.close()
                except Exception:
                    pass
            try:
                raw_conn.close()
            except Exception:
                pass

    def reset_all_tables(self) -> None:
        """Delete all rows from state and log tables (used by PostgreSQL test fixtures)."""
        with self.fairway_tx() as session:
            for model in (
                Alert,
                BlocklistEntry,
                Blocklist,
                Decision,
                Node,
                URLRule,
                Scenario,
                Allowlist,
                OffenseHistory,
                PowPolicy,
                Setting,
            ):
                session.execute(delete(model))
        with self.logs_tx() as session:
            session.execute(delete(AccessLog))

    def close_all(self) -> None:
        self.fairway_engine.dispose()
        if not self._shared_engine:
            self.logs_engine.dispose()
