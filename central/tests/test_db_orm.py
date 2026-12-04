"""Tests for SQLAlchemy 2.0 ORM models, PostgreSQL DatabaseManager, and SystemBlob."""

import hashlib
import time

import pytest
from sqlalchemy import delete, func, select, update

from fairway.db import DatabaseManager, normalize_database_url, scalar_max, validate_postgres_url
from fairway.models import Alert, Blocklist, BlocklistEntry, Decision, Node, Setting, SystemBlob


def test_normalize_and_validate_postgres_url():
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
        validate_postgres_url("postgres://u:p@db:5432/fairway")
        == "postgresql+psycopg://u:p@db:5432/fairway"
    )
    for invalid in ("", "   ", "sqlite:////tmp/fairway.db", "mysql://u:p@db/fw"):
        with pytest.raises(ValueError, match="PostgreSQL"):
            validate_postgres_url(invalid)
        with pytest.raises(ValueError, match="PostgreSQL"):
            DatabaseManager(invalid)


def test_postgres_dialect_ping_and_system_blob(fairway_ctx):
    db = fairway_ctx["db"]
    assert db.dialect_name == "postgresql"
    assert db.logs_dialect_name == "postgresql"
    assert db.ping() is True
    assert not hasattr(db, "is_sqlite")
    assert not hasattr(db, "backup_fairway_db")

    payload = b"sample-geoip-bytes"
    digest = hashlib.sha256(payload).hexdigest()
    now = int(time.time())
    with db.fairway_tx() as session:
        session.add(
            SystemBlob(
                key="test_blob",
                sha256=digest,
                updated_at=now,
                data=payload,
            )
        )
    with db.fairway_session() as session:
        blob = session.get(SystemBlob, "test_blob")
        assert blob is not None
        assert blob.sha256 == digest
        assert bytes(blob.data) == payload
        assert blob.updated_at == now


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


def test_upsert_and_scalar_max_postgres(fairway_ctx):
    """DatabaseManager.upsert() and scalar_max() work cleanly on PostgreSQL."""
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
        session.execute(
            update(Node)
            .where(Node.id == "nd_smax")
            .values(last_seen=scalar_max(Node.last_seen, now + 50))
        )
    with db.fairway_session() as session:
        assert session.scalar(select(Node.last_seen).where(Node.id == "nd_smax")) == now + 100

    with db.fairway_tx() as session:
        session.execute(
            update(Node)
            .where(Node.id == "nd_smax")
            .values(last_seen=scalar_max(Node.last_seen, now + 200))
        )
    with db.fairway_session() as session:
        assert session.scalar(select(Node.last_seen).where(Node.id == "nd_smax")) == now + 200


def test_sqlite_backup_route_removed_and_settings_shows_postgres_guidance(client):
    r_bak = client.get("/settings/backup/db")
    assert r_bak.status_code == 404

    r_settings = client.get("/settings")
    assert r_settings.status_code == 200
    html = r_settings.get_data(as_text=True)
    assert "/settings/backup/db" not in html
    assert "pg_dump" in html
    assert "CloudNativePG" in html
