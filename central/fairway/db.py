"""PostgreSQL-only SQLAlchemy 2.0 database manager with Kubernetes ConfigMap/Secret overrides."""

from contextlib import contextmanager
import logging
import os
import secrets
from typing import Any, Iterator

from sqlalchemy import case, create_engine, delete, func, inspect, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.orm import Session, sessionmaker

from .models import (
    AccessLog,
    Alert,
    Allowlist,
    ApiToken,
    Blocklist,
    BlocklistEntry,
    Decision,
    DecisionChangelog,
    FairwayBase,
    LogsBase,
    Node,
    OffenseHistory,
    PowPolicy,
    Scenario,
    SecurityEvent,
    Setting,
    SystemBlob,
    URLRule,
)

logger = logging.getLogger(__name__)

SETTING_ENV_PREFIX = "FAIRWAY_SETTING_"

DEDICATED_SETTING_ENV_VARS: dict[str, str] = {
    "enroll_token": "FAIRWAY_ENROLL_TOKEN",
    "flask_secret_key": "FAIRWAY_FLASK_SECRET_KEY",
    "pow_secret": "FAIRWAY_POW_SECRET",
    "smtp_password": "FAIRWAY_SMTP_PASSWORD",
    "telegram_bot_token": "FAIRWAY_TELEGRAM_BOT_TOKEN",
}

_POSTGRES_PREFIXES = ("postgres://", "postgresql://", "postgresql+psycopg://")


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


def validate_postgres_url(raw: str, *, env_name: str = "FAIRWAY_DATABASE_URL") -> str:
    """Validate and normalize a PostgreSQL connection URL, raising ValueError otherwise."""
    stripped = (raw or "").strip()
    if not stripped or not stripped.startswith(_POSTGRES_PREFIXES):
        raise ValueError(
            f"{env_name} is required and must be a PostgreSQL URL "
            "(postgres://, postgresql://, or postgresql+psycopg://)"
        )
    return normalize_database_url(stripped)


def scalar_max(col: Any, val: Any):
    """SQL scalar MAX(col, val) expression."""
    return case((col >= val, col), else_=val)


def _env_setting_overrides() -> dict[str, str]:
    """Read authoritative ConfigMap/Secret setting overrides from process environment."""
    overrides: dict[str, str] = {}
    for env_name, env_val in os.environ.items():
        if env_name.startswith(SETTING_ENV_PREFIX):
            key = env_name[len(SETTING_ENV_PREFIX) :].strip().lower()
            if key:
                overrides[key] = env_val
    for setting_key, env_name in DEDICATED_SETTING_ENV_VARS.items():
        env_val = os.environ.get(env_name, "")
        if env_val:
            overrides[setting_key] = env_val
    return overrides


def _build_engine(url: str) -> Engine:
    return create_engine(
        url,
        pool_size=8,
        max_overflow=8,
        pool_pre_ping=True,
        future=True,
    )


class DatabaseManager:
    """Thread-safe SQLAlchemy 2.0 PostgreSQL manager for Fairway state and access logs."""

    def __init__(
        self,
        database_url: str,
        *,
        logs_database_url: str = "",
        initial_enroll_token: str = "",
    ) -> None:
        self.fairway_url = validate_postgres_url(
            database_url, env_name="FAIRWAY_DATABASE_URL"
        )
        if (logs_database_url or "").strip():
            self.logs_url = validate_postgres_url(
                logs_database_url, env_name="FAIRWAY_LOGS_DATABASE_URL"
            )
        else:
            self.logs_url = self.fairway_url

        self.fairway_engine = _build_engine(self.fairway_url)
        if self.logs_url == self.fairway_url:
            self.logs_engine = self.fairway_engine
            self._shared_engine = True
        else:
            self.logs_engine = _build_engine(self.logs_url)
            self._shared_engine = False

        self.dialect_name: str = self.fairway_engine.dialect.name
        self.logs_dialect_name: str = self.logs_engine.dialect.name

        self._FairwaySession = sessionmaker(
            bind=self.fairway_engine, expire_on_commit=False, future=True
        )
        self._LogsSession = sessionmaker(
            bind=self.logs_engine, expire_on_commit=False, future=True
        )
        self._init_schemas(initial_enroll_token)

    def upsert(self, model: Any):
        """Return a PostgreSQL INSERT statement supporting on_conflict_do_update/nothing."""
        return pg_insert(model)

    def logs_upsert(self, model: Any):
        """Return a PostgreSQL INSERT statement for logs models."""
        return pg_insert(model)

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
        """Transactional session for fairway state writes."""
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
        """Transactional session for access_logs writes."""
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
    def _ensure_column(conn: Connection, table: str, column: str, col_ddl: str) -> None:
        insp = inspect(conn)
        if not insp.has_table(table):
            return
        cols = {c["name"] for c in insp.get_columns(table)}
        if column not in cols:
            conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {col_ddl}"))

    def _init_schemas(self, initial_enroll_token: str) -> None:
        managed = self.managed_setting_keys()
        with self.fairway_engine.begin() as conn:
            conn.execute(text("SELECT pg_advisory_xact_lock(hashtext('fairway_schema_init'))"))
            FairwayBase.metadata.create_all(bind=conn)
            self._ensure_column(
                conn, "nodes", "total_challenged", "BIGINT NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                conn, "nodes", "description", "TEXT NOT NULL DEFAULT ''"
            )
            self._ensure_column(
                conn, "nodes", "config_json", "TEXT NOT NULL DEFAULT '{}'"
            )
            self._ensure_column(
                conn, "nodes", "synced_config_etag", "TEXT NOT NULL DEFAULT ''"
            )
            self._ensure_column(
                conn, "nodes", "tags_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "nodes", "role", "TEXT NOT NULL DEFAULT 'hybrid'"
            )
            self._ensure_column(
                conn, "blocklists", "action", "TEXT NOT NULL DEFAULT 'ban'"
            )
            self._ensure_column(
                conn, "url_rules", "challenge_difficulty", "INTEGER NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                conn, "scenarios", "action", "TEXT NOT NULL DEFAULT 'ban'"
            )
            self._ensure_column(
                conn, "scenarios", "challenge_difficulty", "INTEGER NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                conn, "pow_policies", "mode", "TEXT NOT NULL DEFAULT 'auto'"
            )
            self._ensure_column(conn, "url_rules", "negate", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(
                conn, "url_rules", "include_paths_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "url_rules", "exclude_paths_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "url_rules", "include_countries_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "url_rules", "exclude_countries_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "url_rules", "include_asns_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "url_rules", "exclude_asns_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "url_rules", "include_cidrs_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "url_rules", "exclude_cidrs_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "url_rules", "block_status", "INTEGER NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                conn, "url_rules", "rate_limit_requests", "INTEGER NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                conn, "url_rules", "rate_limit_window_sec", "INTEGER NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                conn, "url_rules", "expires_at", "BIGINT NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                conn, "scenarios", "category", "TEXT NOT NULL DEFAULT 'behavioral'"
            )
            self._ensure_column(
                conn, "scenarios", "group_by", "TEXT NOT NULL DEFAULT 'ip'"
            )
            self._ensure_column(
                conn, "scenarios", "metric", "TEXT NOT NULL DEFAULT 'count'"
            )
            self._ensure_column(
                conn, "scenarios", "match_json", "TEXT NOT NULL DEFAULT '{}'"
            )
            self._ensure_column(
                conn, "scenarios", "methods_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "scenarios", "include_paths_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "scenarios", "include_countries_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "scenarios", "exclude_countries_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "scenarios", "include_asns_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "scenarios", "exclude_asns_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "scenarios", "include_cidrs_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "scenarios", "exclude_cidrs_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "scenarios", "cooldown_sec", "INTEGER NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                conn, "scenarios", "expires_at", "BIGINT NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                conn, "decisions", "challenge_difficulty", "INTEGER NOT NULL DEFAULT 0"
            )
            self._ensure_column(
                conn, "nodes", "engine_type", "TEXT NOT NULL DEFAULT 'caddy'"
            )
            self._ensure_column(
                conn, "nodes", "capabilities_json", "TEXT NOT NULL DEFAULT '{}'"
            )
            self._ensure_column(
                conn, "decisions", "target_engines_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "alerts", "engine", "TEXT NOT NULL DEFAULT 'http'"
            )
            self._ensure_column(
                conn, "blocklists", "target_engines_json", "TEXT NOT NULL DEFAULT '[]'"
            )
            self._ensure_column(
                conn, "scenarios", "source_engines_json", "TEXT NOT NULL DEFAULT '[\"http\"]'"
            )
            self._ensure_column(
                conn, "scenarios", "target_engines_json", "TEXT NOT NULL DEFAULT '[]'"
            )

            # Ensure critical operational indexes exist on upgraded databases as well as fresh installs.
            for idx_ddl in (
                "CREATE INDEX IF NOT EXISTS idx_nodes_api_key_hash ON nodes (api_key_hash)",
                "CREATE INDEX IF NOT EXISTS idx_alerts_decision_id ON alerts (decision_id)",
                "CREATE INDEX IF NOT EXISTS idx_alerts_ip_scenario_created ON alerts (ip, scenario, created_at DESC)",
                "CREATE INDEX IF NOT EXISTS idx_alerts_engine_created ON alerts (engine, created_at DESC)",
                "CREATE INDEX IF NOT EXISTS idx_offense_history_last_ban ON offense_history (last_ban_at)",
            ):
                conn.execute(text(idx_ddl))

            if self._shared_engine:
                LogsBase.metadata.create_all(bind=conn)

            defaults = {
                "enroll_token": initial_enroll_token or ("enr_" + secrets.token_hex(24)),
                "auto_approve_nodes": "false",
                "progressive_bans": "true",
                "subnet_escalation_enabled": "false",
                "log_retention_days": "7",
                "alert_retention_days": "30",
                "cloudflare_auto_sync": "false",
                "cloudflare_last_synced": "0",
                "fleet_engine_config": "{}",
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
                "pow_default_mode": "auto",
                "pow_cookie_ttl_sec": "86400",
                "pow_challenge_ttl_sec": "300",
                "pow_page_title": "Verifying your browser",
                "pow_page_subtitle": "Please wait while we verify your browser.",
            }
            # Keep env/Secret-managed secret values out of PostgreSQL.
            rows_to_seed = [
                {"key": k, "value": v}
                for k, v in defaults.items()
                if not (k in DEDICATED_SETTING_ENV_VARS and k in managed)
            ]
            if rows_to_seed:
                stmt = self.upsert(Setting).values(rows_to_seed)
                conn.execute(stmt.on_conflict_do_nothing(index_elements=[Setting.key]))

            if initial_enroll_token and "enroll_token" not in managed:
                node_count = conn.scalar(select(func.count()).select_from(Node)) or 0
                if node_count == 0:
                    conn.execute(
                        update(Setting)
                        .where(Setting.key == "enroll_token")
                        .values(value=initial_enroll_token)
                    )

        if not self._shared_engine:
            with self.logs_engine.begin() as logs_conn:
                logs_conn.execute(
                    text("SELECT pg_advisory_xact_lock(hashtext('fairway_logs_schema_init'))")
                )
                LogsBase.metadata.create_all(bind=logs_conn)

    def ping(self) -> bool:
        """Verify PostgreSQL connectivity (SELECT 1) for readiness probes."""
        try:
            with self.fairway_engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            if not self._shared_engine:
                with self.logs_engine.connect() as conn:
                    conn.execute(text("SELECT 1"))
            return True
        except Exception as exc:
            logger.warning("PostgreSQL readiness check failed: %s", exc)
            return False

    def managed_setting_keys(self) -> set[str]:
        """Return setting keys currently overridden via ConfigMap/Secret environment variables."""
        return set(_env_setting_overrides().keys())

    def get_setting(self, key: str, default: str = "") -> str:
        overrides = _env_setting_overrides()
        if key in overrides:
            return overrides[key]
        with self.fairway_session() as session:
            val = session.scalar(select(Setting.value).where(Setting.key == key))
            return val if val is not None else default

    def get_all_settings(self) -> dict[str, str]:
        with self.fairway_session() as session:
            rows = session.execute(select(Setting.key, Setting.value)).all()
            merged = {k: v for k, v in rows}
        merged.update(_env_setting_overrides())
        return merged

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

    def is_empty_config(self, session: Session | None = None) -> bool:
        def _check(sess: Session) -> bool:
            for model in (Blocklist, URLRule, Scenario, Allowlist, PowPolicy):
                cnt = sess.scalar(select(func.count()).select_from(model)) or 0
                if cnt > 0:
                    return False
            return True

        if session is not None:
            return _check(session)
        with self.fairway_session() as sess:
            return _check(sess)

    def reset_all_tables(self) -> None:
        """Delete all rows from state and log tables (used by PostgreSQL test fixtures)."""
        with self.fairway_tx() as session:
            for model in (
                Alert,
                BlocklistEntry,
                Blocklist,
                DecisionChangelog,
                Decision,
                Node,
                URLRule,
                Scenario,
                Allowlist,
                OffenseHistory,
                PowPolicy,
                ApiToken,
                Setting,
                SystemBlob,
            ):
                session.execute(delete(model))
        with self.logs_tx() as session:
            session.execute(delete(AccessLog))
            session.execute(delete(SecurityEvent))

    def close_all(self) -> None:
        self.fairway_engine.dispose()
        if not self._shared_engine:
            self.logs_engine.dispose()
