"""Split SQLite WAL database helpers and schema initialization."""

from contextlib import contextmanager
import os
import secrets
import sqlite3
import threading
from typing import Iterator

FAIRWAY_SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    api_key_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    caddy_version TEXT DEFAULT '',
    plugin_version TEXT DEFAULT '',
    last_seen INTEGER NOT NULL DEFAULT 0,
    total_blocked INTEGER NOT NULL DEFAULT 0,
    total_requests INTEGER NOT NULL DEFAULT 0,
    total_dropped INTEGER NOT NULL DEFAULT 0,
    synced_etag TEXT NOT NULL DEFAULT '',
    offline_notified INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT UNIQUE NOT NULL,
    scope TEXT NOT NULL,
    action TEXT NOT NULL DEFAULT 'ban',
    reason TEXT NOT NULL DEFAULT '',
    scenario TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    asn_org TEXT NOT NULL DEFAULT '',
    offense_count INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decisions_expires ON decisions(expires_at);
CREATE INDEX IF NOT EXISTS idx_decisions_source ON decisions(source);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    asn_org TEXT NOT NULL DEFAULT '',
    scenario TEXT NOT NULL,
    node_name TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    events_count INTEGER NOT NULL DEFAULT 1,
    sample_urls_json TEXT NOT NULL DEFAULT '[]',
    user_agent TEXT NOT NULL DEFAULT '',
    ref_ids_json TEXT NOT NULL DEFAULT '[]',
    decision_id INTEGER REFERENCES decisions(id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(ip);

CREATE TABLE IF NOT EXISTS blocklists (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    kind TEXT NOT NULL DEFAULT 'http',
    url TEXT NOT NULL DEFAULT '',
    format TEXT NOT NULL DEFAULT 'lines',
    auth_header TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    refresh_minutes INTEGER NOT NULL DEFAULT 60,
    min_score INTEGER NOT NULL DEFAULT 0,
    entry_count INTEGER NOT NULL DEFAULT 0,
    etag TEXT NOT NULL DEFAULT '',
    last_modified TEXT NOT NULL DEFAULT '',
    last_fetched INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS blocklist_entries (
    blocklist_id TEXT NOT NULL REFERENCES blocklists(id) ON DELETE CASCADE,
    target TEXT NOT NULL,
    scope TEXT NOT NULL,
    PRIMARY KEY (blocklist_id, target)
);
CREATE INDEX IF NOT EXISTS idx_bl_entries_target ON blocklist_entries(target);

CREATE TABLE IF NOT EXISTS url_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'custom',
    target TEXT NOT NULL,
    header_name TEXT NOT NULL DEFAULT '',
    match_type TEXT NOT NULL,
    patterns_json TEXT NOT NULL,
    methods_json TEXT NOT NULL DEFAULT '[]',
    include_hosts_json TEXT NOT NULL DEFAULT '[]',
    exclude_hosts_json TEXT NOT NULL DEFAULT '[]',
    action TEXT NOT NULL DEFAULT 'instant_ban',
    count_threshold INTEGER NOT NULL DEFAULT 3,
    count_window_sec INTEGER NOT NULL DEFAULT 300,
    ban_duration_sec INTEGER NOT NULL DEFAULT 86400,
    enabled INTEGER NOT NULL DEFAULT 1,
    dry_run INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS scenarios (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    threshold INTEGER NOT NULL,
    window_sec INTEGER NOT NULL,
    distinct_paths INTEGER NOT NULL DEFAULT 0,
    ignore_static_assets INTEGER NOT NULL DEFAULT 1,
    include_hosts_json TEXT NOT NULL DEFAULT '[]',
    exclude_hosts_json TEXT NOT NULL DEFAULT '[]',
    exclude_paths_json TEXT NOT NULL DEFAULT '[]',
    ban_duration_sec INTEGER NOT NULL DEFAULT 14400,
    enabled INTEGER NOT NULL DEFAULT 1,
    dry_run INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS allowlists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cidr TEXT UNIQUE NOT NULL,
    kind TEXT NOT NULL DEFAULT 'allow',
    note TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS offense_history (
    ip TEXT PRIMARY KEY,
    offense_count INTEGER NOT NULL DEFAULT 1,
    last_ban_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

LOGS_SCHEMA = """
CREATE TABLE IF NOT EXISTS access_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    ip TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL DEFAULT '',
    status INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    ua TEXT NOT NULL DEFAULT '',
    rule_id TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT 'allow',
    ref_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON access_logs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_logs_ip_ts ON access_logs(ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_logs_ref ON access_logs(ref_id) WHERE ref_id != '';
CREATE INDEX IF NOT EXISTS idx_logs_host_ts ON access_logs(host, ts DESC);
"""


def _configure_conn(conn: sqlite3.Connection) -> sqlite3.Connection:
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


class DatabaseManager:
    """Thread-safe split SQLite WAL manager for fairway.db and logs.db."""

    def __init__(self, data_dir: str, initial_enroll_token: str = "") -> None:
        self.data_dir = data_dir
        os.makedirs(self.data_dir, exist_ok=True)
        self.fairway_path = os.path.join(self.data_dir, "fairway.db")
        self.logs_path = os.path.join(self.data_dir, "logs.db")
        self._local = threading.local()
        self._write_lock = threading.Lock()
        self._logs_write_lock = threading.Lock()
        self._all_conns: list[sqlite3.Connection] = []
        self._conns_lock = threading.Lock()
        self._init_schemas(initial_enroll_token)

    def _open_conn(self, path: str) -> sqlite3.Connection:
        conn = sqlite3.connect(path, check_same_thread=False, timeout=30.0)
        _configure_conn(conn)
        with self._conns_lock:
            self._all_conns.append(conn)
        return conn

    def get_fairway_conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "fairway_conn", None)
        if conn is None:
            conn = self._open_conn(self.fairway_path)
            self._local.fairway_conn = conn
        return conn

    def get_logs_conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "logs_conn", None)
        if conn is None:
            conn = self._open_conn(self.logs_path)
            self._local.logs_conn = conn
        return conn

    @contextmanager
    def fairway_tx(self) -> Iterator[sqlite3.Connection]:
        """Serialize write transactions to fairway.db across threads."""
        with self._write_lock:
            conn = self.get_fairway_conn()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    @contextmanager
    def logs_tx(self) -> Iterator[sqlite3.Connection]:
        """Serialize write transactions to logs.db across threads."""
        with self._logs_write_lock:
            conn = self.get_logs_conn()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def _init_schemas(self, initial_enroll_token: str) -> None:
        with self.fairway_tx() as conn:
            conn.executescript(FAIRWAY_SCHEMA)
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
            }
            for key, val in defaults.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)",
                    (key, val),
                )
            if initial_enroll_token:
                # If explicitly provided via env, keep DB in sync when no nodes exist yet or on fresh start
                row = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()
                if row and row[0] == 0:
                    conn.execute(
                        "UPDATE settings SET value = ? WHERE key = 'enroll_token'",
                        (initial_enroll_token,),
                    )

        with self.logs_tx() as conn:
            conn.execute("PRAGMA auto_vacuum = INCREMENTAL;")
            conn.executescript(LOGS_SCHEMA)

    def get_setting(self, key: str, default: str = "") -> str:
        conn = self.get_fairway_conn()
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def get_all_settings(self) -> dict[str, str]:
        conn = self.get_fairway_conn()
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        return {r["key"]: r["value"] for r in rows}

    def set_setting(self, key: str, value: str) -> None:
        with self.fairway_tx() as conn:
            conn.execute(
                "INSERT INTO settings(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )

    def set_settings_bulk(self, pairs: dict[str, str]) -> None:
        with self.fairway_tx() as conn:
            conn.executemany(
                "INSERT INTO settings(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [(k, str(v)) for k, v in pairs.items()],
            )

    def is_empty_config(self) -> bool:
        conn = self.get_fairway_conn()
        for table in ("blocklists", "url_rules", "scenarios", "allowlists"):
            row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
            if row and row[0] > 0:
                return False
        return True

    def close_all(self) -> None:
        with self._conns_lock:
            for conn in self._all_conns:
                try:
                    conn.close()
                except Exception:
                    pass
            self._all_conns.clear()
        self._local.__dict__.clear()
