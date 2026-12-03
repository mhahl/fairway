"""Tests for SQLAlchemy 2.0 ORM models, DatabaseManager, and dual-backend portability."""

import os
import sqlite3
import time

import pytest
from sqlalchemy import delete, func, select, text

from fairway.db import DatabaseManager, normalize_database_url, scalar_max
from fairway.models import Alert, Blocklist, BlocklistEntry, Decision, Node, Setting


def test_normalize_database_url():
    assert normalize_database_url("") == ""
    assert normalize_database_url("   ") == ""
    assert (
        normalize_database_url("postgres://u:p@db:5432/fairway")
        == "postgresql+psycopg://u:p@db:5432/fairway"
    )
    assert (
        normalize_database_url("postgresql://u:p@db:5432/fairway")
        == "postgresql+psycopg://u:p@db:5432/fairway"
    )
    assert (
        normalize_database_url("postgresql+psycopg://u:p@db:5432/fairway")
        == "postgresql+psycopg://u:p@db:5432/fairway"
    )
    assert (
        normalize_database_url("sqlite:////tmp/fairway.db")
        == "sqlite:////tmp/fairway.db"
    )


def test_sqlite_wal_pragmas_and_split_files(tmp_path):
    data_dir = str(tmp_path / "orm_sqlite")
    db = DatabaseManager(data_dir)
    try:
        assert db.is_sqlite is True
        assert db.is_sqlite_logs is True
        assert db.dialect_name == "sqlite"
        assert os.path.exists(db.fairway_path)
        assert os.path.exists(db.logs_path)

        with db.fairway_session() as session:
            assert session.execute(text("PRAGMA journal_mode;")).scalar().lower() == "wal"
            assert int(session.execute(text("PRAGMA foreign_keys;")).scalar()) == 1
        with db.logs_session() as session:
            assert session.execute(text("PRAGMA journal_mode;")).scalar().lower() == "wal"
            assert int(session.execute(text("PRAGMA auto_vacuum;")).scalar()) == 2
    finally:
        db.close_all()


def test_foreign_key_cascade_and_set_null(fairway_ctx):
    """Deleting a Blocklist cascades to BlocklistEntry; deleting a Decision sets Alert.decision_id NULL."""
    db = fairway_ctx["db"]
    now = int(time.time())

    with db.fairway_tx() as session:
        session.add(
            Blocklist(
                id="bl_fk_test",
                name="FK Test Feed",
                kind="http",
                url="https://example.test/fk.txt",
                enabled=1,
            )
        )
        session.flush()
        session.add_all(
            [
                BlocklistEntry(blocklist_id="bl_fk_test", target="198.51.100.1/32", scope="ip"),
                BlocklistEntry(blocklist_id="bl_fk_test", target="198.51.100.2/32", scope="ip"),
            ]
        )

        dec = Decision(
            target="198.51.100.99",
            scope="ip",
            action="ban",
            reason="fk test",
            source="manual",
            created_at=now,
            expires_at=now + 3600,
        )
        session.add(dec)
        session.flush()
        dec_id = dec.id

        alert = Alert(
            ip="198.51.100.99",
            scenario="fk_test",
            decision_id=dec_id,
            created_at=now,
        )
        session.add(alert)
        session.flush()
        alert_id = alert.id

    with db.fairway_tx() as session:
        session.execute(delete(Blocklist).where(Blocklist.id == "bl_fk_test"))
        session.execute(delete(Decision).where(Decision.id == dec_id))

    with db.fairway_session() as session:
        entry_cnt = int(
            session.scalar(
                select(func.count())
                .select_from(BlocklistEntry)
                .where(BlocklistEntry.blocklist_id == "bl_fk_test")
            )
            or 0
        )
        assert entry_cnt == 0

        alert_after = session.get(Alert, alert_id)
        assert alert_after is not None
        assert alert_after.decision_id is None


def test_upsert_and_scalar_max_portability(fairway_ctx):
    """DatabaseManager.upsert() and scalar_max() work identically on SQLite and PostgreSQL."""
    db = fairway_ctx["db"]
    now = int(time.time())

    with db.fairway_tx() as session:
        stmt = db.upsert(Setting).values(key="orm_test_key", value="v1")
        stmt = stmt.on_conflict_do_update(
            index_elements=[Setting.key],
            set_={"value": stmt.excluded.value},
        )
        session.execute(stmt)
    assert db.get_setting("orm_test_key") == "v1"

    with db.fairway_tx() as session:
        stmt = db.upsert(Setting).values(key="orm_test_key", value="v2")
        stmt = stmt.on_conflict_do_update(
            index_elements=[Setting.key],
            set_={"value": stmt.excluded.value},
        )
        session.execute(stmt)
    assert db.get_setting("orm_test_key") == "v2"

    # Test scalar_max keeps the higher last_seen value
    with db.fairway_tx() as session:
        session.add(
            Node(
                id="nd_smax",
                name="edge-smax",
                api_key_hash="hash_smax",
                status="active",
                last_seen=now + 100,
                created_at=now,
            )
        )
    with db.fairway_tx() as session:
        from sqlalchemy import update

        session.execute(
            update(Node)
            .where(Node.id == "nd_smax")
            .values(last_seen=scalar_max(Node.last_seen, now + 50))
        )
    with db.fairway_session() as session:
        assert session.scalar(select(Node.last_seen).where(Node.id == "nd_smax")) == now + 100

    with db.fairway_tx() as session:
        from sqlalchemy import update

        session.execute(
            update(Node)
            .where(Node.id == "nd_smax")
            .values(last_seen=scalar_max(Node.last_seen, now + 200))
        )
    with db.fairway_session() as session:
        assert session.scalar(select(Node.last_seen).where(Node.id == "nd_smax")) == now + 200


def test_backup_fairway_db_sqlite_and_postgres_501(client, fairway_ctx, tmp_path, monkeypatch):
    db = fairway_ctx["db"]

    if db.is_sqlite:
        db.set_setting("flask_secret_key", "do-not-leak-in-backup")
        db.set_setting("orm_backup_marker", "preserved")
        out_path = str(tmp_path / "bak.db")
        db.backup_fairway_db(out_path)
        conn = sqlite3.connect(out_path)
        try:
            assert (
                conn.execute(
                    "SELECT value FROM settings WHERE key = 'flask_secret_key'"
                ).fetchone()
                is None
            )
            marker = conn.execute(
                "SELECT value FROM settings WHERE key = 'orm_backup_marker'"
            ).fetchone()
            assert marker is not None and marker[0] == "preserved"
        finally:
            conn.close()

        # Verify PostgreSQL fallback path on /settings/backup/db and /settings UI
        monkeypatch.setattr(db, "is_sqlite", False)
        monkeypatch.setattr(db, "dialect_name", "postgresql")

    r_bak = client.get("/settings/backup/db")
    assert r_bak.status_code == 501
    assert r_bak.get_json()["error"] == "sqlite_backup_unavailable_on_postgres"

    r_settings = client.get("/settings")
    assert r_settings.status_code == 200
    html = r_settings.get_data(as_text=True)
    assert "/settings/backup/db" not in html
    assert "pg_dump" in html

    with pytest.raises(RuntimeError, match="unavailable on non-SQLite"):
        db.backup_fairway_db(str(tmp_path / "should_fail.db"))
