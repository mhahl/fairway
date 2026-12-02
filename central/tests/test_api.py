"""Tests for /api/v1/* wire endpoints, split SQLite WAL, and SyncCache."""

import gzip
import json
import time


def test_seed_and_wal_pragmas(fairway_ctx):
    db = fairway_ctx["db"]
    s_conn = db.get_fairway_conn()
    l_conn = db.get_logs_conn()

    assert s_conn.execute("PRAGMA journal_mode;").fetchone()[0].lower() == "wal"
    assert l_conn.execute("PRAGMA journal_mode;").fetchone()[0].lower() == "wal"
    assert s_conn.execute("SELECT COUNT(*) FROM blocklists").fetchone()[0] == 8
    assert s_conn.execute("SELECT COUNT(*) FROM url_rules").fetchone()[0] == 4
    assert s_conn.execute("SELECT COUNT(*) FROM scenarios").fetchone()[0] == 5
    assert s_conn.execute("SELECT COUNT(*) FROM allowlists").fetchone()[0] == 5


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

    # Re-enroll rotates key while preserving node_id
    r2 = client.post(
        "/api/v1/nodes/enroll",
        json={
            "enroll_token": "enr_test_secret_token",
            "node_name": "edge-1",
            "caddy_version": "v2.9.2",
            "plugin_version": "0.1.1",
        },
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
    with db.fairway_tx() as conn:
        conn.execute("UPDATE nodes SET status = 'revoked' WHERE id = ?", (data["node_id"],))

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
    assert len(payload1["url_rules"]) == 4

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
    node_row = db.get_fairway_conn().execute(
        "SELECT total_blocked, total_requests, total_dropped, synced_etag FROM nodes WHERE id = ?",
        (creds["node_id"],),
    ).fetchone()
    assert node_row["total_blocked"] == 4
    assert node_row["total_requests"] == 120
    assert node_row["total_dropped"] == 7
    assert node_row["synced_etag"] == etag1

    # Add a /24 ban that contains an allowlisted IP, plus a trusted_proxy, and invalidate cache
    now = int(time.time())
    with db.fairway_tx() as conn:
        conn.execute(
            """
            INSERT INTO decisions(target, scope, action, reason, source, created_at, expires_at)
            VALUES ('203.0.113.0/24', 'cidr', 'ban', 'test cidr', 'manual', ?, ?)
            """,
            (now, now + 3600),
        )
        conn.execute(
            """
            INSERT INTO allowlists(cidr, kind, note, created_at)
            VALUES ('203.0.113.10/32', 'allow', 'exempt host', ?)
            """,
            (now,),
        )
        conn.execute(
            """
            INSERT INTO allowlists(cidr, kind, note, created_at)
            VALUES ('173.245.48.0/20', 'trusted_proxy', 'Cloudflare', ?)
            """,
            (now,),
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

    logs_conn = fairway_ctx["db"].get_logs_conn()
    row = logs_conn.execute(
        "SELECT node_name, ip, path, status, ref_id FROM access_logs WHERE ref_id = 'fw-deadbeef'"
    ).fetchone()
    assert row is not None
    assert row["node_name"] == "edge-ev"
    assert row["ip"] == "198.51.100.7"
    assert row["path"] == "/.env"
    assert row["status"] == 403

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

    with db.fairway_tx() as conn:
        conn.execute(
            "INSERT INTO blocklist_entries(blocklist_id, target, scope) VALUES ('spamhaus_drop_v4', '203.0.113.0/24', 'cidr')"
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
    with db.fairway_tx() as conn:
        conn.execute(
            """
            INSERT INTO decisions(target, scope, action, reason, source, created_at, expires_at)
            VALUES ('198.51.100.55', 'ip', 'ban', 'test', 'manual', ?, ?)
            """,
            (now, now + 3600),
        )
    cache.mark_decisions_dirty()

    assert cache.is_allowlisted("127.0.0.1") is True
    snap2 = cache.get_snapshot()
    assert bl_loads == 1
    assert snap2.etag != snap1.etag


def test_sync_payload_includes_methods_hosts_and_header_name(client, fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]

    with db.fairway_tx() as conn:
        conn.execute(
            """
            INSERT INTO url_rules(
                id, name, category, target, header_name, match_type, patterns_json,
                methods_json, include_hosts_json, exclude_hosts_json, action,
                count_threshold, count_window_sec, ban_duration_sec, enabled, dry_run
            )
            VALUES (
                'rule_hdr_sync', 'Referer JNDI', 'injection', 'header', 'Referer',
                'contains_ci', '["${jndi:"]', '["POST"]', '["*.app.example.com"]',
                '["staging.app.example.com"]', 'instant_ban', 1, 300, 86400, 1, 0
            )
            """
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
