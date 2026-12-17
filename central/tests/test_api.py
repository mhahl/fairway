"""Tests for /api/v1/* wire endpoints, PostgreSQL bootstrap, and Redis SyncCache."""

import gzip
import json
import time

from sqlalchemy import delete, func, select, update

from fairway.models import (
    AccessLog,
    Allowlist,
    Blocklist,
    BlocklistEntry,
    Decision,
    Node,
    PowPolicy,
    Scenario,
    Setting,
    URLRule,
)


def test_seed_and_postgres_dialect(fairway_ctx):
    db = fairway_ctx["db"]
    assert db.dialect_name == "postgresql"
    assert db.logs_dialect_name == "postgresql"
    assert db.ping() is True
    assert fairway_ctx["redis"].ping() is True

    with db.fairway_session() as session:
        assert int(session.scalar(select(func.count()).select_from(Blocklist)) or 0) >= 8
        assert int(session.scalar(select(func.count()).select_from(URLRule)) or 0) >= 25
        assert int(session.scalar(select(func.count()).select_from(Scenario)) or 0) >= 6
        assert int(session.scalar(select(func.count()).select_from(Allowlist)) or 0) == 5
        assert int(session.scalar(select(func.count()).select_from(PowPolicy)) or 0) >= 3


def test_enroll_and_key_rotation(client, fairway_ctx):
    # Bad token -> 401
    r = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "wrong", "node_name": "edge-1"},
    )
    assert r.status_code == 401

    # Valid enroll
    r = client.post(
        "/api/v1/nodes/enroll",
        json={
            "enroll_token": "enr_test_secret_token",
            "node_name": "edge-1",
            "caddy_version": "v2.9.1",
            "plugin_version": "0.1.0",
        },
    )
    assert r.status_code == 200
    data1 = r.get_json()
    assert data1["node_id"].startswith("nd_")
    assert data1["api_key"].startswith("sk_node_")
    assert data1["status"] == "active"

    # Unauthenticated re-enroll of an already-active node is rejected (409) so a leaked
    # enroll_token cannot hijack active edge nodes.
    r_hijack = client.post(
        "/api/v1/nodes/enroll",
        json={
            "enroll_token": "enr_test_secret_token",
            "node_name": "edge-1",
            "caddy_version": "v2.9.2",
            "plugin_version": "0.1.1",
        },
    )
    assert r_hijack.status_code == 409
    assert r_hijack.get_json()["error"] == "node_already_active"

    # Existing key still works after rejected takeover attempt
    r_still = client.get(
        "/api/v1/sync", headers={"Authorization": f"Bearer {data1['api_key']}"}
    )
    assert r_still.status_code == 200

    # Authenticated re-enroll (proving current Bearer key) rotates key while preserving node_id
    r2 = client.post(
        "/api/v1/nodes/enroll",
        json={
            "enroll_token": "enr_test_secret_token",
            "node_name": "edge-1",
            "caddy_version": "v2.9.2",
            "plugin_version": "0.1.1",
        },
        headers={"Authorization": f"Bearer {data1['api_key']}"},
    )
    assert r2.status_code == 200
    data2 = r2.get_json()
    assert data2["node_id"] == data1["node_id"]
    assert data2["api_key"] != data1["api_key"]

    # Old key is now rejected (401)
    r_old = client.get(
        "/api/v1/sync", headers={"Authorization": f"Bearer {data1['api_key']}"}
    )
    assert r_old.status_code == 401

    # New key works
    r_new = client.get(
        "/api/v1/sync", headers={"Authorization": f"Bearer {data2['api_key']}"}
    )
    assert r_new.status_code == 200

    # Admin-initiated key rotation ("rot_" sentinel hash) allows unauthenticated re-enroll
    db = fairway_ctx["db"]
    with db.fairway_tx() as session:
        session.execute(
            update(Node).where(Node.id == data1["node_id"]).values(api_key_hash="rot_admin_reset")
        )
    r3 = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-1"},
    )
    assert r3.status_code == 200
    assert r3.get_json()["node_id"] == data1["node_id"]
    assert r3.get_json()["api_key"] != data2["api_key"]


def test_enroll_rate_limit_and_validation(client):
    r_bad_name = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "bad name!"},
    )
    assert r_bad_name.status_code == 400

    for _ in range(10):
        resp = client.post(
            "/api/v1/nodes/enroll",
            json={"enroll_token": "nope", "node_name": "edge-rl"},
        )
        assert resp.status_code == 401

    resp_429 = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-rl"},
    )
    assert resp_429.status_code == 429


def test_pending_and_revoked_node_sync_403(client, fairway_ctx):
    db = fairway_ctx["db"]
    db.set_setting("auto_approve_nodes", "false")

    r = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-pending"},
    )
    assert r.status_code == 200
    data = r.get_json()
    assert data["status"] == "pending"

    r_sync = client.get(
        "/api/v1/sync", headers={"Authorization": f"Bearer {data['api_key']}"}
    )
    assert r_sync.status_code == 403
    assert r_sync.get_json()["status"] == "pending"

    # Activate then revoke
    with db.fairway_tx() as session:
        session.execute(
            update(Node).where(Node.id == data["node_id"]).values(status="revoked")
        )

    r_rev = client.get(
        "/api/v1/sync", headers={"Authorization": f"Bearer {data['api_key']}"}
    )
    assert r_rev.status_code == 403
    assert r_rev.get_json()["status"] == "revoked"


def test_sync_etag_304_gzip_allowlist_subtraction_and_heartbeats(client, fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    heartbeats = fairway_ctx["heartbeats"]

    r = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-sync"},
    )
    creds = r.get_json()
    auth = {"Authorization": f"Bearer {creds['api_key']}"}

    # Initial 200 gzipped sync
    r1 = client.get("/api/v1/sync", headers=auth)
    assert r1.status_code == 200
    assert r1.headers.get("Content-Encoding") == "gzip"
    etag1 = r1.headers["ETag"].strip('"')
    payload1 = json.loads(gzip.decompress(r1.data))
    assert payload1["etag"] == etag1
    assert len(payload1["url_rules"]) >= 25

    # 304 on matching ETag + heartbeat deltas (including ETag & dropped events) counted even on 304
    r304 = client.get(
        "/api/v1/sync",
        headers={
            **auth,
            "If-None-Match": f'"{etag1}"',
            "X-Fairway-ETag": etag1,
            "X-Fairway-Blocked-Delta": "4",
            "X-Fairway-Requests-Delta": "120",
            "X-Fairway-Dropped-Events": "7",
        },
    )
    assert r304.status_code == 304

    heartbeats.flush_to_db(db)
    with db.fairway_session() as session:
        node_row = session.get(Node, creds["node_id"])
        assert node_row is not None
        assert node_row.total_blocked == 4
        assert node_row.total_requests == 120
        assert node_row.total_dropped == 7
        assert node_row.synced_etag == etag1

    # Add a /24 ban that contains an allowlisted IP, plus a trusted_proxy, and invalidate cache
    now = int(time.time())
    with db.fairway_tx() as session:
        session.add(
            Decision(
                target="203.0.113.0/24",
                scope="cidr",
                action="ban",
                reason="test cidr",
                source="manual",
                created_at=now,
                expires_at=now + 3600,
            )
        )
        session.add(
            Allowlist(
                cidr="203.0.113.10/32",
                kind="allow",
                note="exempt host",
                created_at=now,
            )
        )
        session.add(
            Allowlist(
                cidr="173.245.48.0/20",
                kind="trusted_proxy",
                note="Cloudflare",
                created_at=now,
            )
        )
    cache.mark_dirty()

    r2 = client.get("/api/v1/sync", headers={**auth, "If-None-Match": f'"{etag1}"'})
    assert r2.status_code == 200
    etag2 = r2.headers["ETag"].strip('"')
    assert etag2 != etag1
    payload2 = json.loads(gzip.decompress(r2.data))

    assert "173.245.48.0/20" in payload2["trusted_proxies"]
    assert "203.0.113.10/32" in payload2["allowlist"]
    # 203.0.113.10 was carved out of 203.0.113.0/24
    assert "203.0.113.0/24" not in payload2["decisions"]["cidrs"]
    assert "203.0.113.10" not in payload2["decisions"]["ips"]
    assert "203.0.113.11" in payload2["decisions"]["ips"]
    assert "203.0.113.0/29" in payload2["decisions"]["cidrs"]


def test_events_gzip_ingestion_and_limits(client, fairway_ctx):
    r = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-ev"},
    )
    api_key = r.get_json()["api_key"]
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Encoding": "gzip",
        "Content-Type": "application/json",
    }

    body = gzip.compress(
        json.dumps(
            {
                "events": [
                    {
                        "ts": int(time.time()),
                        "ip": "198.51.100.7",
                        "host": "app.example.com",
                        "method": "GET",
                        "path": "/.env",
                        "query": "",
                        "status": 403,
                        "latency_ms": 1,
                        "ua": "curl/8.0",
                        "rule_id": "rule_env_probe",
                        "action": "blocked",
                        "ref_id": "fw-deadbeef",
                    }
                ]
            }
        ).encode("utf-8")
    )
    resp = client.post("/api/v1/events", data=body, headers=headers)
    assert resp.status_code == 202
    assert resp.get_json()["accepted"] == 1

    with fairway_ctx["db"].logs_session() as session:
        row = session.scalar(select(AccessLog).where(AccessLog.ref_id == "fw-deadbeef"))
        assert row is not None
        assert row.node_name == "edge-ev"
        assert row.ip == "198.51.100.7"
        assert row.path == "/.env"
        assert row.status == 403

    # Reject > 1000 events
    too_many = gzip.compress(
        json.dumps({"events": [{"ip": "198.51.100.1", "method": "GET", "path": "/"}] * 1001}).encode("utf-8")
    )
    r_many = client.post("/api/v1/events", data=too_many, headers=headers)
    assert r_many.status_code == 400


def test_enroll_rate_limit_isolates_clients_behind_loopback_proxy(client):
    # 10 failed attempts from client A behind local oauth2-proxy (127.0.0.1)
    for _ in range(10):
        resp = client.post(
            "/api/v1/nodes/enroll",
            json={"enroll_token": "bad", "node_name": "edge-a"},
            headers={"X-Forwarded-For": "198.51.100.10"},
            environ_base={"REMOTE_ADDR": "127.0.0.1"},
        )
        assert resp.status_code == 401

    # Client A is now rate-limited
    r_a = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-a"},
        headers={"X-Forwarded-For": "198.51.100.10"},
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    assert r_a.status_code == 429

    # Client B behind the same loopback proxy is NOT blocked
    r_b = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-b"},
        headers={"X-Forwarded-For": "198.51.100.11"},
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    assert r_b.status_code == 200

    # Non-loopback client cannot bypass rate limit by spoofing X-Forwarded-For
    for i in range(10):
        resp = client.post(
            "/api/v1/nodes/enroll",
            json={"enroll_token": "bad", "node_name": "edge-spoof"},
            headers={"X-Forwarded-For": f"203.0.113.{i + 1}"},
            environ_base={"REMOTE_ADDR": "203.0.113.200"},
        )
        assert resp.status_code == 401
    r_spoof = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-spoof"},
        headers={"X-Forwarded-For": "203.0.113.99"},
        environ_base={"REMOTE_ADDR": "203.0.113.200"},
    )
    assert r_spoof.status_code == 429


def test_events_rejects_gzip_bomb(client):
    r = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-bomb"},
    )
    api_key = r.get_json()["api_key"]
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Encoding": "gzip",
        "Content-Type": "application/json",
    }

    # 17 MB of spaces compresses to < 20 KB (passes 2 MB compressed check, fails 16 MB decompressed cap)
    bomb = gzip.compress(b" " * (17 * 1024 * 1024))
    assert len(bomb) < 100 * 1024
    resp = client.post("/api/v1/events", data=bomb, headers=headers)
    assert resp.status_code == 413


def test_sync_cache_decisions_reuse_collapsed_blocklists(fairway_ctx, monkeypatch):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]

    with db.fairway_tx() as session:
        session.add(
            BlocklistEntry(
                blocklist_id="spamhaus_drop_v4", target="203.0.113.0/24", scope="cidr"
            )
        )
    cache.mark_blocklists_dirty()

    bl_loads = 0
    orig_loader = cache._load_collapsed_blocklists

    def counted_loader():
        nonlocal bl_loads
        bl_loads += 1
        return orig_loader()

    monkeypatch.setattr(cache, "_load_collapsed_blocklists", counted_loader)

    # First snapshot loads blocklists once
    snap1 = cache.get_snapshot()
    assert bl_loads == 1
    assert snap1.decision_cidr_count >= 1

    # Adding a decision only marks decisions dirty; lookups & snapshot rebuild must NOT reload blocklists
    now = int(time.time())
    with db.fairway_tx() as session:
        session.add(
            Decision(
                target="198.51.100.55",
                scope="ip",
                action="ban",
                reason="test",
                source="manual",
                created_at=now,
                expires_at=now + 3600,
            )
        )
    cache.mark_decisions_dirty()

    assert cache.is_allowlisted("127.0.0.1") is True
    snap2 = cache.get_snapshot()
    assert bl_loads == 1
    assert snap2.etag != snap1.etag


def test_sync_payload_includes_methods_hosts_and_header_name(client, fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]

    with db.fairway_tx() as session:
        session.add(
            URLRule(
                id="rule_hdr_sync",
                name="Referer JNDI",
                category="injection",
                target="header",
                header_name="Referer",
                match_type="contains_ci",
                patterns_json='["${jndi:"]',
                methods_json='["POST"]',
                include_hosts_json='["*.app.example.com"]',
                exclude_hosts_json='["staging.app.example.com"]',
                action="instant_ban",
                count_threshold=1,
                count_window_sec=300,
                ban_duration_sec=86400,
                enabled=1,
                dry_run=0,
            )
        )
    cache.mark_rules_dirty()

    r_enr = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-rules-sync"},
    )
    api_key = r_enr.get_json()["api_key"]
    r_sync = client.get("/api/v1/sync", headers={"Authorization": f"Bearer {api_key}"})
    assert r_sync.status_code == 200
    payload = json.loads(gzip.decompress(r_sync.data))
    matched = [r for r in payload["url_rules"] if r["id"] == "rule_hdr_sync"]
    assert len(matched) == 1
    assert matched[0]["target"] == "header"
    assert matched[0]["header_name"] == "Referer"
    assert matched[0]["methods"] == ["POST"]
    assert matched[0]["include_hosts"] == ["*.app.example.com"]
    assert matched[0]["exclude_hosts"] == ["staging.app.example.com"]


def test_events_validation_invalid_ip_ref_id_and_malformed_numbers(client, fairway_ctx):
    r = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-validate"},
    )
    api_key = r.get_json()["api_key"]
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    payload = {
        "events": [
            # Invalid IP (XSS attempt) -> dropped
            {"ip": "1.2.3.4' onmouseover='alert(1)", "path": "/bad", "status": 200},
            # Empty / non-IP -> dropped
            {"ip": "not-an-ip", "path": "/bad2", "status": 200},
            # Valid IPv4 with invalid ref_id and malformed numeric fields -> accepted cleanly
            {
                "ip": "198.51.100.88",
                "ts": "not-a-timestamp",
                "status": "bad-status",
                "latency_ms": "fast",
                "path": "/ok",
                "ref_id": "fw-bad'quote",
            },
            # Valid IPv6 with valid ref_id -> canonicalized and preserved
            {
                "ip": "2001:0db8::0001",
                "ts": int(time.time()),
                "status": 403,
                "latency_ms": 12,
                "path": "/v6",
                "ref_id": "fw-Ab12cD34",
            },
        ]
    }
    resp = client.post("/api/v1/events", json=payload, headers=headers)
    assert resp.status_code == 202
    assert resp.get_json()["accepted"] == 2

    with fairway_ctx["db"].logs_session() as session:
        rows = list(
            session.scalars(
                select(AccessLog)
                .where(AccessLog.node_name == "edge-validate")
                .order_by(AccessLog.id)
            )
        )
        assert len(rows) == 2
        assert rows[0].ip == "198.51.100.88"
        assert rows[0].ts > 0
        assert rows[0].status == 200
        assert rows[0].latency_ms == 0
        assert rows[0].ref_id == ""
        assert rows[1].ip == "2001:db8::1"
        assert rows[1].status == 403
        assert rows[1].latency_ms == 12
        assert rows[1].ref_id == "fw-Ab12cD34"


def test_events_bounded_chunked_body_without_content_length(client, monkeypatch):
    import io
    import fairway.api as api_mod

    r = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-chunked"},
    )
    api_key = r.get_json()["api_key"]
    monkeypatch.setattr(api_mod, "MAX_EVENTS_BYTES", 512)

    class CountingStream(io.BytesIO):
        def __init__(self, data: bytes):
            super().__init__(data)
            self.bytes_read = 0

        def read(self, size: int = -1) -> bytes:
            chunk = super().read(size)
            self.bytes_read += len(chunk)
            return chunk

    huge = CountingStream(b"x" * 100000)
    resp = client.post(
        "/api/v1/events",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Transfer-Encoding": "chunked",
        },
        environ_overrides={
            "wsgi.input": huge,
            "wsgi.input_terminated": True,
            "CONTENT_LENGTH": "",
        },
    )
    assert resp.status_code == 413
    # Hard cap stops reading right after MAX_EVENTS_BYTES + 1 bytes
    assert huge.bytes_read <= 513


def test_revoked_node_cannot_self_reactivate_via_enroll(client, fairway_ctx):
    db = fairway_ctx["db"]
    db.set_setting("auto_approve_nodes", "true")

    r1 = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-rev-test"},
    )
    assert r1.status_code == 200
    node_id = r1.get_json()["node_id"]

    with db.fairway_tx() as session:
        session.execute(update(Node).where(Node.id == node_id).values(status="revoked"))
    with db.fairway_session() as session:
        old_hash = session.scalar(select(Node.api_key_hash).where(Node.id == node_id))

    # Attempting to re-enroll a revoked node must return 403 and keep it revoked
    r2 = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-rev-test"},
    )
    assert r2.status_code == 403
    assert r2.get_json()["status"] == "revoked"

    with db.fairway_session() as session:
        row = session.get(Node, node_id)
        assert row is not None
        assert row.status == "revoked"
        assert row.api_key_hash == old_hash

    # Once an admin explicitly re-activates and marks the key rotated, re-enrollment works again
    with db.fairway_tx() as session:
        session.execute(
            update(Node)
            .where(Node.id == node_id)
            .values(status="active", api_key_hash="rot_reactivated")
        )
    r3 = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-rev-test"},
    )
    assert r3.status_code == 200
    assert r3.get_json()["status"] == "active"


def test_heartbeat_tracker_restores_deltas_on_db_failure(fairway_ctx):
    from contextlib import contextmanager
    import pytest
    from fairway.api import HeartbeatTracker

    db = fairway_ctx["db"]
    now = int(time.time())
    with db.fairway_tx() as session:
        session.add(
            Node(
                id="nd_hb_fail",
                name="edge-hb-fail",
                api_key_hash="hbhash",
                status="active",
                last_seen=0,
                created_at=now,
            )
        )

    tracker = HeartbeatTracker(fairway_ctx["redis"])
    tracker.record("nd_hb_fail", 3, 50, now=now, dropped_delta=2, synced_etag="v1-aaaa")

    class FailingDB:
        @contextmanager
        def fairway_tx(self):
            # Simulate a concurrent heartbeat arriving during the failing DB call
            tracker.record("nd_hb_fail", 1, 10, now=now + 5, dropped_delta=1, synced_etag="v2-bbbb")
            raise RuntimeError("postgres connection lost")
            yield  # pragma: no cover

    with pytest.raises(RuntimeError, match="postgres connection lost"):
        tracker.flush_to_db(FailingDB())

    # Pending deltas must be restored and merged with concurrent update
    overlay = tracker.get_overlay()
    assert overlay["nd_hb_fail"]["blocked"] == 4
    assert overlay["nd_hb_fail"]["requests"] == 60
    assert overlay["nd_hb_fail"]["dropped"] == 3
    assert overlay["nd_hb_fail"]["synced_etag"] == "v2-bbbb"

    # Subsequent real flush commits combined totals cleanly
    assert tracker.flush_to_db(db) == 1
    with db.fairway_session() as session:
        row = session.get(Node, "nd_hb_fail")
        assert row is not None
        assert row.total_blocked == 4
        assert row.total_requests == 60
        assert row.total_dropped == 3
        assert row.synced_etag == "v2-bbbb"


def test_sync_payload_separates_cloudflare_proxies_from_generic_trusted_proxies(client, fairway_ctx):
    from fairway.feeds import CF_AUTO_NOTE

    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    now = int(time.time())

    with db.fairway_tx() as session:
        session.add_all(
            [
                Allowlist(
                    cidr="198.51.100.0/24",
                    kind="trusted_proxy",
                    note="Internal ALB",
                    created_at=now,
                ),
                Allowlist(
                    cidr="173.245.48.0/20",
                    kind="trusted_proxy",
                    note=CF_AUTO_NOTE,
                    created_at=now,
                ),
            ]
        )
    cache.mark_allowlists_dirty()

    r_enr = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-cf-proxies"},
    )
    api_key = r_enr.get_json()["api_key"]
    r_sync = client.get("/api/v1/sync", headers={"Authorization": f"Bearer {api_key}"})
    assert r_sync.status_code == 200
    payload = json.loads(gzip.decompress(r_sync.data))

    assert "198.51.100.0/24" in payload["trusted_proxies"]
    assert "173.245.48.0/20" in payload["trusted_proxies"]
    assert payload["cloudflare_proxies"] == ["173.245.48.0/20"]


def test_app_security_headers_max_content_length_and_secret_fallback(app, client, clean_backend):
    from fairway.app import create_app
    from fairway.config import Config

    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"
    csp = resp.headers.get("Content-Security-Policy") or ""
    assert "default-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'self'" in csp
    assert "form-action 'self'" in csp
    assert "frame-ancestors 'none'" in csp

    assert app.config["MAX_CONTENT_LENGTH"] == 4 * 1024 * 1024
    assert app.config["TEMPLATES_AUTO_RELOAD"] is True
    assert app.secret_key != "fairway-fallback-secret"

    # Even if flask_secret_key is wiped in DB, fallback is random, never hardcoded
    db = app.extensions["fairway"]["db"]
    with db.fairway_tx() as session:
        session.execute(delete(Setting).where(Setting.key == "flask_secret_key"))
    cfg = Config.from_env(
        {
            "database_url": clean_backend["database_url"],
            "logs_database_url": clean_backend["logs_database_url"],
            "redis_url": clean_backend["redis_url"],
            "redis_prefix": clean_backend["redis_prefix"],
            "dev_no_auth": False,
            "disable_background": True,
        }
    )
    app2 = create_app(cfg, start_background=False)
    try:
        assert app2.secret_key != "fairway-fallback-secret"
        assert len(app2.secret_key) >= 32
        assert not app2.config.get("TEMPLATES_AUTO_RELOAD")
    finally:
        ctx2 = app2.extensions["fairway"]
        ctx2["redis"].close()
        ctx2["db"].close_all()


def test_sync_cache_linear_cidr_subtraction_performance_and_no_store_header(client, fairway_ctx):
    from fairway.cache import (
        _intervals_to_ips_and_cidrs,
        _merge_intervals,
        _parse_cidr_interval,
        _subtract_intervals,
    )

    # 1. Verify O((N+M) log(N+M)) interval subtraction handles large ban x challenge sets in <2s
    ban_iv = _merge_intervals([(i * 512, i * 512 + 255) for i in range(20000)])
    chal_iv = _merge_intervals([(i * 512 + 128, i * 512 + 383) for i in range(10000)])
    allow_iv = _merge_intervals([(0, 255), (1024, 1279)])

    t0 = time.perf_counter()
    ban_rem = _subtract_intervals(ban_iv, allow_iv)
    chal_rem = _subtract_intervals(_subtract_intervals(chal_iv, allow_iv), ban_rem)
    ban_ips: list[str] = []
    ban_cidrs: list[str] = []
    chal_ips: list[str] = []
    chal_cidrs: list[str] = []
    _intervals_to_ips_and_cidrs(ban_rem, 4, ban_ips, ban_cidrs)
    _intervals_to_ips_and_cidrs(chal_rem, 4, chal_ips, chal_cidrs)
    elapsed = time.perf_counter() - t0

    assert elapsed < 2.0, f"CIDR subtraction took too long: {elapsed:.2f}s"
    assert "0.0.0.0/24" not in ban_cidrs
    assert len(ban_cidrs) == 19998
    assert len(chal_cidrs) == 10000  # Each challenge /24 had its overlapping /25 subtracted by ban
    assert _parse_cidr_interval("49.179.62.199") == (4, 833830599, 833830599)

    # 2. Verify /api/v1/sync returns Cache-Control: no-store on both 200 and 304
    enroll = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-cache-ctrl"},
    )
    assert enroll.status_code == 200
    api_key = enroll.get_json()["api_key"]
    hdrs = {"Authorization": f"Bearer {api_key}"}

    r200 = client.get("/api/v1/sync", headers=hdrs)
    assert r200.status_code == 200
    assert r200.headers.get("Cache-Control") == "no-store"
    etag = r200.headers["ETag"]

    r304 = client.get("/api/v1/sync", headers={**hdrs, "If-None-Match": etag})
    assert r304.status_code == 304
    assert r304.headers.get("Cache-Control") == "no-store"


def test_heartbeat_delta_cap_and_maintenance_fault_isolation(client, fairway_ctx):
    from fairway.api import MAX_HEARTBEAT_DELTA
    from fairway.jobs import run_maintenance

    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    redis_store = fairway_ctx["redis"]
    now = int(time.time())

    # 1. Poison-pill huge delta header is clamped at MAX_HEARTBEAT_DELTA instead of overflowing BIGINT
    enroll = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-poison"},
    )
    assert enroll.status_code == 200
    node_id = enroll.get_json()["node_id"]
    api_key = enroll.get_json()["api_key"]

    r = client.get(
        "/api/v1/sync",
        headers={
            "Authorization": f"Bearer {api_key}",
            "X-Fairway-Requests-Delta": "9223372036854775800",
            "X-Fairway-Blocked-Delta": "9223372036854775800",
        },
    )
    assert r.status_code == 200
    fairway_ctx["heartbeats"].flush_to_db(db)

    with db.fairway_session() as session:
        node = session.get(Node, node_id)
        assert node is not None
        assert node.total_requests == MAX_HEARTBEAT_DELTA
        assert node.total_blocked == MAX_HEARTBEAT_DELTA

    # 2. Even if heartbeat flushing raises, maintenance still expires decisions
    with db.fairway_tx() as session:
        session.add(
            Decision(
                target="198.51.100.250",
                scope="ip",
                action="ban",
                source="manual",
                reason="expiring",
                created_at=now - 100,
                expires_at=now - 10,
            )
        )

    class BrokenHB:
        def flush_to_db(self, _db):
            raise RuntimeError("redis down")

        def get_overlay(self):
            return {}

    summary = run_maintenance(
        db, cache, redis_store, heartbeats=BrokenHB(), now=now, use_lock=False
    )
    assert summary["expired_decisions"] == 1


def test_sync_cache_respects_lock_not_acquired(fairway_ctx, monkeypatch):
    from contextlib import contextmanager
    import pytest

    cache = fairway_ctx["cache"]
    redis_store = fairway_ctx["redis"]

    # Warm initial snapshot first
    snap1 = cache.get_snapshot()
    assert snap1 is not None

    # Force a generation bump and simulate lock timeout (acquired=False)
    cache.mark_decisions_dirty()

    @contextmanager
    def _never_acquire(*_args, **_kwargs):
        yield False

    monkeypatch.setattr(redis_store, "distributed_lock", _never_acquire)

    # Should fall back to existing local snapshot instead of racing without lock
    snap2 = cache.get_snapshot()
    assert snap2.etag == snap1.etag

    # With no local snapshot and lock unacquired, must fail cleanly instead of racing
    cache._snapshot = None
    with pytest.raises(RuntimeError, match="Timed out acquiring sync snapshot build lock"):
        cache.get_snapshot()


