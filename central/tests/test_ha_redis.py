"""Multi-replica High Availability tests with two concurrent create_app() instances sharing PostgreSQL + Redis."""

import gzip
import json
import time

import pytest
from sqlalchemy import select, update

from conftest import DEPLOY_RULES_DIR
from fairway.app import create_app
from fairway.cache import CF_AUTO_NOTE
from fairway.config import Config
from fairway.geoip import GEOIP_BLOB_KEY, GeoIPIndex
from fairway.jobs import run_feeds, run_maintenance, run_sync_config
from fairway.models import Allowlist, Blocklist, Decision, Node, Setting, SystemBlob, URLRule
from fairway.notifier import Notifier
from fairway.yaml_io import sync_config_dirs


def _make_replica(clean_backend, *, seed_dir=DEPLOY_RULES_DIR, sync_mode="seed", dev_no_auth=True, enroll_token="enr_ha_test_token"):
    cfg = Config.from_env(
        {
            "database_url": clean_backend["database_url"],
            "logs_database_url": clean_backend["logs_database_url"],
            "redis_url": clean_backend["redis_url"],
            "redis_prefix": clean_backend["redis_prefix"],
            "seed_dir": seed_dir,
            "config_sync_mode": sync_mode,
            "dev_no_auth": dev_no_auth,
            "enroll_token": enroll_token,
            "disable_background": True,
        }
    )
    app = create_app(cfg, start_background=False)
    app.config["TESTING"] = True
    return app


def _close_replica(app) -> None:
    ctx = app.extensions["fairway"]
    ctx["notifier"].stop()
    ctx["redis"].close()
    ctx["db"].close_all()


@pytest.fixture()
def ha_replicas(clean_backend):
    """Two independent Flask app replicas sharing one PostgreSQL DB and one Redis instance."""
    pod_a = _make_replica(clean_backend)
    pod_a.extensions["fairway"]["db"].set_setting("auto_approve_nodes", "true")
    pod_b = _make_replica(clean_backend)
    try:
        yield pod_a, pod_b
    finally:
        _close_replica(pod_b)
        _close_replica(pod_a)


def _ev(ip, path="/", status=200, ts=None, rule_id="", action="allow", ref_id="", query=""):
    return {
        "ts": ts if ts is not None else int(time.time()),
        "ip": ip,
        "host": "app.example.com",
        "method": "GET",
        "path": path,
        "query": query,
        "status": status,
        "latency_ms": 2,
        "ua": "Mozilla/5.0",
        "rule_id": rule_id,
        "action": action,
        "ref_id": ref_id,
    }


def _enroll(client, node_name: str, token: str = "enr_ha_test_token") -> dict:
    resp = client.post(
        "/api/v1/nodes/enroll",
        json={
            "enroll_token": token,
            "node_name": node_name,
            "caddy_version": "v2.11.9",
            "plugin_version": "0.1.0",
        },
    )
    assert resp.status_code == 200, resp.get_data(as_text=True)
    return resp.get_json()


def test_ha_behavioral_windows_split_across_replicas(ha_replicas):
    """(a) URL rules, distinct_paths=True/False scenarios, and subnet escalation aggregate across Pod A and Pod B."""
    pod_a, pod_b = ha_replicas
    ctx_a = pod_a.extensions["fairway"]
    ctx_b = pod_b.extensions["fairway"]
    db = ctx_a["db"]
    eng_a = ctx_a["engine"]
    eng_b = ctx_b["engine"]
    now = int(time.time())

    # 1. URL rule block_and_count (rule_sqli_xss_query threshold=3): 2 on Pod A + 1 on Pod B -> ban
    ip_rule = "198.51.100.11"
    eng_a.process_batch(
        "edge-1",
        [
            _ev(ip_rule, path="/search", query="q=union+select", status=403, ts=now, rule_id="rule_sqli_xss_query", action="blocked"),
            _ev(ip_rule, path="/search", query="q=union+select", status=403, ts=now + 1, rule_id="rule_sqli_xss_query", action="blocked"),
        ],
    )
    with db.fairway_session() as session:
        assert session.scalar(select(Decision).where(Decision.target == ip_rule)) is None

    eng_b.process_batch(
        "edge-2",
        [
            _ev(ip_rule, path="/search", query="q=union+select", status=403, ts=now + 2, rule_id="rule_sqli_xss_query", action="blocked"),
        ],
    )
    with db.fairway_session() as session:
        dec = session.scalar(select(Decision).where(Decision.target == ip_rule))
        assert dec is not None and dec.scenario == "rule_sqli_xss_query"

    # 2. Scenario distinct_paths=True (http_404_probing threshold=20):
    # Duplicate paths across Pod A & Pod B do NOT double-count; 20 distinct paths split across pods trigger ban.
    ip_404 = "198.51.100.12"
    eng_a.process_batch(
        "edge-1",
        [_ev(ip_404, path=f"/probe-a-{i}", status=404, ts=now + i) for i in range(10)],
    )
    # Repeat the exact same 10 paths on Pod B -> still only 10 distinct paths, no ban yet
    eng_b.process_batch(
        "edge-2",
        [_ev(ip_404, path=f"/probe-a-{i}", status=404, ts=now + 10 + i) for i in range(10)],
    )
    with db.fairway_session() as session:
        assert session.scalar(select(Decision).where(Decision.target == ip_404)) is None

    # 10 new distinct paths on Pod B -> reaches 20 distinct paths -> ban!
    eng_b.process_batch(
        "edge-2",
        [_ev(ip_404, path=f"/probe-b-{i}", status=404, ts=now + 20 + i) for i in range(10)],
    )
    with db.fairway_session() as session:
        dec = session.scalar(select(Decision).where(Decision.target == ip_404))
        assert dec is not None and dec.scenario == "http_404_probing"

    # 3. Scenario distinct_paths=False (http_auth_bruteforce threshold=10): 5 on Pod A + 5 on Pod B -> ban
    ip_auth = "198.51.100.13"
    eng_a.process_batch(
        "edge-1",
        [_ev(ip_auth, path="/login", status=401, ts=now + i) for i in range(5)],
    )
    with db.fairway_session() as session:
        assert session.scalar(select(Decision).where(Decision.target == ip_auth)) is None

    eng_b.process_batch(
        "edge-2",
        [_ev(ip_auth, path="/login", status=401, ts=now + 5 + i) for i in range(5)],
    )
    with db.fairway_session() as session:
        dec = session.scalar(select(Decision).where(Decision.target == ip_auth))
        assert dec is not None and dec.scenario == "http_auth_bruteforce"

    # 4. Subnet escalation (/24 threshold=5): 3 distinct IPs on Pod A + 2 distinct IPs on Pod B -> /24 ban
    db.set_setting("subnet_escalation_enabled", "true")
    for i in range(1, 4):
        eng_a.process_batch(
            "edge-1",
            [_ev(f"203.0.113.{i}", path="/.env", status=403, ts=now + i, rule_id="rule_env_probe", action="blocked")],
        )
    with db.fairway_session() as session:
        assert session.scalar(select(Decision).where(Decision.target == "203.0.113.0/24")) is None

    for i in range(4, 6):
        eng_b.process_batch(
            "edge-2",
            [_ev(f"203.0.113.{i}", path="/.env", status=403, ts=now + i, rule_id="rule_env_probe", action="blocked")],
        )
    with db.fairway_session() as session:
        cidr_dec = session.scalar(select(Decision).where(Decision.target == "203.0.113.0/24"))
        assert cidr_dec is not None
        assert cidr_dec.scope == "cidr"
        assert cidr_dec.scenario == "subnet_escalation"


def test_ha_sync_cache_etag_monotonicity_and_cross_replica_invalidation(ha_replicas):
    """(b) Both replicas serve the exact same monotonic ETag and propagate invalidations instantaneously."""
    pod_a, pod_b = ha_replicas
    client_a = pod_a.test_client()
    client_b = pod_b.test_client()
    ctx_a = pod_a.extensions["fairway"]
    db = ctx_a["db"]

    creds = _enroll(client_a, "edge-ha-sync")
    auth = {"Authorization": f"Bearer {creds['api_key']}"}

    # Initial sync on Pod A
    r_a1 = client_a.get("/api/v1/sync", headers=auth)
    assert r_a1.status_code == 200
    etag1 = r_a1.headers["ETag"].strip('"')
    ver1 = int(etag1.split("-", 1)[0].lstrip("v"))

    # Sync on Pod B with Pod A's ETag -> immediate 304 with identical ETag (no ping-pong!)
    r_b304 = client_b.get("/api/v1/sync", headers={**auth, "If-None-Match": f'"{etag1}"'})
    assert r_b304.status_code == 304
    assert r_b304.headers["ETag"].strip('"') == etag1

    # Add a decision and invalidate via Pod A's SyncCache
    now = int(time.time())
    with db.fairway_tx() as session:
        session.add(
            Decision(
                target="198.51.100.200",
                scope="ip",
                action="ban",
                reason="cross-pod ban",
                source="manual",
                created_at=now,
                expires_at=now + 3600,
            )
        )
    ctx_a["cache"].mark_decisions_dirty()

    # Pod B immediately returns 200 with strictly higher monotonic version & new ban
    r_b2 = client_b.get("/api/v1/sync", headers={**auth, "If-None-Match": f'"{etag1}"'})
    assert r_b2.status_code == 200
    etag2 = r_b2.headers["ETag"].strip('"')
    ver2 = int(etag2.split("-", 1)[0].lstrip("v"))
    assert ver2 > ver1
    payload_b2 = json.loads(gzip.decompress(r_b2.data))
    assert "198.51.100.200" in payload_b2["decisions"]["ips"]

    # Pod A immediately agrees on etag2 (304 on If-None-Match: etag2)
    r_a304 = client_a.get("/api/v1/sync", headers={**auth, "If-None-Match": f'"{etag2}"'})
    assert r_a304.status_code == 304
    assert r_a304.headers["ETag"].strip('"') == etag2


def test_ha_heartbeats_cross_replica_overlay_maintenance_flush_and_offline_detection(ha_replicas):
    """(c) HeartbeatTracker aggregates across pods; jobs.run_maintenance flushes atomically & detects offline nodes."""
    pod_a, pod_b = ha_replicas
    ctx_a = pod_a.extensions["fairway"]
    ctx_b = pod_b.extensions["fairway"]
    db = ctx_a["db"]
    redis_store = ctx_a["redis"]
    hb_a = ctx_a["heartbeats"]
    hb_b = ctx_b["heartbeats"]
    now = int(time.time())

    db.set_setting("notify_on_node_offline", "true")
    with db.fairway_tx() as session:
        session.add_all(
            [
                Node(
                    id="nd_online",
                    name="edge-online",
                    api_key_hash="h_on",
                    status="active",
                    last_seen=now - 200,
                    created_at=now - 1000,
                ),
                Node(
                    id="nd_offline",
                    name="edge-offline",
                    api_key_hash="h_off",
                    status="active",
                    last_seen=now - 300,
                    created_at=now - 1000,
                ),
            ]
        )

    # Deltas arrive at different pods
    hb_a.record("nd_online", blocked_delta=3, requests_delta=100, now=now - 20, dropped_delta=1, synced_etag="v1-aaa", challenged_delta=2)
    hb_b.record("nd_online", blocked_delta=4, requests_delta=200, now=now - 5, dropped_delta=2, synced_etag="v2-bbb", challenged_delta=5)

    # Both pods see identical aggregated overlay from Redis
    for ov in (hb_a.get_overlay(), hb_b.get_overlay()):
        assert ov["nd_online"]["blocked"] == 7
        assert ov["nd_online"]["requests"] == 300
        assert ov["nd_online"]["challenged"] == 7
        assert ov["nd_online"]["dropped"] == 3
        assert ov["nd_online"]["last_seen"] == now - 5
        assert ov["nd_online"]["synced_etag"] == "v2-bbb"

    # Spy on sync notifier during jobs.run_maintenance
    offline_alerts: list[str] = []
    sync_notif = Notifier(db, redis_store, start_worker=False, sync=True)
    orig_offline = sync_notif.notify_node_offline

    def spy_offline(node_name: str, last_seen: int) -> bool:
        offline_alerts.append(node_name)
        return orig_offline(node_name, last_seen)

    sync_notif.notify_node_offline = spy_offline

    res = run_maintenance(db, ctx_a["cache"], redis_store, notifier=sync_notif, now=now)
    assert res["skipped"] is False
    assert res["flushed_heartbeats"] == 1
    assert res["offline_notified"] == 1
    assert offline_alerts == ["edge-offline"]

    # Verify DB totals and overlay drained
    assert hb_a.get_overlay() == {}
    with db.fairway_session() as session:
        n_on = session.get(Node, "nd_online")
        n_off = session.get(Node, "nd_offline")
        assert n_on is not None
        assert (n_on.total_blocked, n_on.total_requests, n_on.total_challenged, n_on.total_dropped) == (7, 300, 7, 3)
        assert n_on.synced_etag == "v2-bbb"
        assert n_on.offline_notified == 0
        assert n_off is not None and n_off.offline_notified == 1

    # Verify Redis distributed lock prevents overlapping maintenance execution
    with redis_store.distributed_lock("job:maintenance", ttl_sec=30) as acquired:
        assert acquired is True
        skipped_res = run_maintenance(db, ctx_a["cache"], redis_store, now=now)
        assert skipped_res == {"skipped": True, "reason": "lock_held"}


def test_ha_shared_enroll_rate_limiter_across_replicas(ha_replicas):
    """(d) Failed enrollment attempts split across Pod A and Pod B trigger 429 on both pods."""
    pod_a, pod_b = ha_replicas
    client_a = pod_a.test_client()
    client_b = pod_b.test_client()
    env_ip = {"REMOTE_ADDR": "203.0.113.77"}

    for _ in range(6):
        r = client_a.post(
            "/api/v1/nodes/enroll",
            json={"enroll_token": "wrong", "node_name": "edge-rl-ha"},
            environ_base=env_ip,
        )
        assert r.status_code == 401

    for _ in range(4):
        r = client_b.post(
            "/api/v1/nodes/enroll",
            json={"enroll_token": "wrong", "node_name": "edge-rl-ha"},
            environ_base=env_ip,
        )
        assert r.status_code == 401

    # 11th request (even with valid token) is blocked on BOTH Pod A and Pod B
    for client in (client_a, client_b):
        r = client.post(
            "/api/v1/nodes/enroll",
            json={"enroll_token": "enr_ha_test_token", "node_name": "edge-rl-ha"},
            environ_base=env_ip,
        )
        assert r.status_code == 429


def test_ha_shared_notifier_cooldown_burst_and_feed_dedup(ha_replicas):
    """(e) Notifier cooldowns, burst suppression, and failing-feed deduplication are shared across pods."""
    pod_a, pod_b = ha_replicas
    ctx_a = pod_a.extensions["fairway"]
    ctx_b = pod_b.extensions["fairway"]
    db = ctx_a["db"]
    notif_a = ctx_a["notifier"]
    notif_b = ctx_b["notifier"]

    db.set_setting("notify_on_ban", "true")
    db.set_setting("notify_on_feed_error", "true")

    # Cooldown shared across pods
    assert notif_a.notify_ban("198.51.100.1", "http_404_probing", 3600) is True
    assert notif_b.notify_ban("198.51.100.1", "http_404_probing", 3600) is False

    # Burst limit (10/min) shared across pods: 9 more split across Pod A & Pod B
    for i in range(2, 11):
        target_notif = notif_a if i % 2 == 0 else notif_b
        assert target_notif.notify_ban(f"198.51.100.{i}", "http_404_probing", 3600) is True
    # 11th on Pod B emits single summary; 12th on Pod A is suppressed
    assert notif_b.notify_ban("198.51.100.50", "http_404_probing", 3600) is True
    assert notif_a.notify_ban("198.51.100.51", "http_404_probing", 3600) is False

    # Failing-feed dedup shared across pods
    assert notif_a.notify_feed_error("feed_x", "Feed X", "timeout") is True
    assert notif_b.notify_feed_error("feed_x", "Feed X", "timeout again") is False
    notif_b.clear_feed_error("feed_x")
    assert notif_a.notify_feed_error("feed_x", "Feed X", "new error") is True


def test_ha_geoip_system_blob_and_redis_hot_reload_across_replicas(ha_replicas, monkeypatch):
    """(f) GeoIP blob stored in Postgres system_blobs hot-reloads across replicas via Redis geoip:sha256."""
    pod_a, pod_b = ha_replicas
    ctx_a = pod_a.extensions["fairway"]
    ctx_b = pod_b.extensions["fairway"]
    db = ctx_a["db"]
    redis_store = ctx_a["redis"]
    geo_a = ctx_a["geoip"]
    geo_b = ctx_b["geoip"]

    assert geo_a.lookup("8.8.8.8") == ("", "")
    assert geo_b.lookup("8.8.8.8") == ("", "")

    # Store v1 blob from Pod A (in-memory gzip -> Postgres system_blobs + Redis geoip:sha256)
    tsv_v1 = "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE-V1\n".encode("utf-8")
    gz_v1 = gzip.compress(tsv_v1)
    sha_v1 = geo_a.store_blob(gz_v1)

    with db.fairway_session() as session:
        blob = session.get(SystemBlob, GEOIP_BLOB_KEY)
        assert blob is not None and blob.sha256 == sha_v1
    assert redis_store.client.get(redis_store.key("geoip", "sha256")).decode() == sha_v1

    # Pod B hot-reloads v1 from Postgres on ensure_fresh
    assert geo_b.ensure_fresh(force_check=True) is True
    assert geo_b.loaded_sha256 == sha_v1
    assert geo_b.lookup("8.8.8.8") == ("US", "AS15169 GOOGLE-V1")

    # Update to v2 (e.g. weekly geoip CronJob) -> Pod B detects new Redis sha256 and hot-reloads v2
    tsv_v2 = (
        "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE-V2\n"
        "1.1.1.0\t1.1.1.255\t13335\tAU\tCLOUDFLARENET\n"
    ).encode("utf-8")
    gz_v2 = gzip.compress(tsv_v2)
    sha_v2 = geo_a.store_blob(gz_v2)
    assert sha_v2 != sha_v1

    # Zero-interval check causes lookup() itself to trigger hot-reload automatically
    geo_b._reload_check_interval_sec = 0.0
    assert geo_b.lookup("8.8.8.8") == ("US", "AS15169 GOOGLE-V2")
    assert geo_b.lookup("1.1.1.1") == ("AU", "AS13335 CLOUDFLARENET")
    assert geo_b.loaded_sha256 == sha_v2

    # Also verify jobs.run_feeds() auto-bootstraps GeoIP when system_blobs is empty
    with db.fairway_tx() as session:
        session.execute(update(Blocklist).values(enabled=0))
        blob_row = session.get(SystemBlob, GEOIP_BLOB_KEY)
        if blob_row is not None:
            session.delete(blob_row)
    redis_store.client.delete(redis_store.key("geoip", "sha256"))

    fresh_geo = GeoIPIndex(db=db, redis_store=redis_store)

    def fake_refresh(timeout=30):
        fresh_geo.store_blob(gz_v2)
        return True

    monkeypatch.setattr(fresh_geo, "refresh", fake_refresh)
    feed_res = run_feeds(db, ctx_a["cache"], redis_store, geoip=fresh_geo)
    assert feed_res["geoip_bootstrapped"] is True
    assert fresh_geo.lookup("1.1.1.1") == ("AU", "AS13335 CLOUDFLARENET")


def test_ha_multidir_config_sync_modes_and_authoritative_env_overrides(tmp_path, clean_backend, monkeypatch):
    """(g) Multi-dir ConfigMap+Secret FAIRWAY_SEED_DIR, seed/merge/reconcile modes, and env overrides + read-only UI."""
    cm_dir = tmp_path / "cm_rules"
    secret_dir = tmp_path / "secret_rules"
    (cm_dir / "..data").mkdir(parents=True)  # K8s ConfigMap dot-symlink dir must be ignored
    secret_dir.mkdir(parents=True)

    (cm_dir / "..data" / "ignored.yaml").write_text("version: 999\n", encoding="utf-8")
    (cm_dir / "01-rules.yaml").write_text(
        (
            "version: 1\n"
            "allowlists:\n"
            "  - cidr: 10.0.0.0/8\n"
            "    kind: allow\n"
            "    note: RFC1918\n"
            "url_rules:\n"
            "  - id: cm_rule_1\n"
            "    name: CM Rule Initial\n"
            "    target: path\n"
            "    match_type: prefix\n"
            "    patterns: ['/cm-trap']\n"
            "    action: instant_ban\n"
        ),
        encoding="utf-8",
    )
    (secret_dir / "02-auth-feed.yaml").write_text(
        (
            "version: 1\n"
            "blocklists:\n"
            "  - id: secret_feed_1\n"
            "    name: Secret Auth Feed\n"
            "    kind: http\n"
            "    url: https://feeds.example.test/paid.txt\n"
            "    auth_header: 'Key: super-secret-feed-key'\n"
            "    enabled: true\n"
            "    refresh_minutes: 60\n"
        ),
        encoding="utf-8",
    )
    multi_seed = f"{cm_dir}:{secret_dir}"

    # Authoritative ConfigMap/Secret env overrides
    monkeypatch.setenv("FAIRWAY_ENROLL_TOKEN", "enr_from_k8s_secret")
    monkeypatch.setenv("FAIRWAY_SMTP_PASSWORD", "smtp_secret_never_in_db")
    monkeypatch.setenv("FAIRWAY_SETTING_LOG_RETENTION_DAYS", "14")
    monkeypatch.setenv("FAIRWAY_SETTING_AUTO_APPROVE_NODES", "false")

    pod = _make_replica(clean_backend, seed_dir=multi_seed, sync_mode="seed", enroll_token="ignored_initial")
    try:
        ctx = pod.extensions["fairway"]
        db = ctx["db"]
        cache = ctx["cache"]
        redis_store = ctx["redis"]
        client = pod.test_client()

        # Both ConfigMap and Secret YAML dirs loaded on boot
        with db.fairway_session() as session:
            assert session.get(URLRule, "cm_rule_1") is not None
            bl = session.get(Blocklist, "secret_feed_1")
            assert bl is not None and bl.auth_header == "Key: super-secret-feed-key"
            # Dedicated secret values must NOT be persisted in Postgres settings
            assert session.get(Setting, "enroll_token") is None
            assert session.get(Setting, "smtp_password") is None

        # Authoritative env overrides win over Postgres
        managed = db.managed_setting_keys()
        assert {"enroll_token", "smtp_password", "log_retention_days", "auto_approve_nodes"} <= managed
        assert db.get_setting("enroll_token") == "enr_from_k8s_secret"
        assert db.get_setting("smtp_password") == "smtp_secret_never_in_db"
        assert db.get_setting("log_retention_days") == "14"
        assert db.get_setting("auto_approve_nodes") == "false"

        # Settings UI renders read-only ConfigMap/Secret indicators & hides Rotate Token
        html = client.get("/settings").get_data(as_text=True)
        assert "Managed via ConfigMap/Secret" in html
        assert "Rotate in Secret / Doppler" in html
        assert "Rotate Token" not in html
        assert 'value="14"' in html

        # Enrollment API honors the Secret-managed enroll_token and auto_approve_nodes=false
        r_enr = client.post(
            "/api/v1/nodes/enroll",
            json={"enroll_token": "enr_from_k8s_secret", "node_name": "edge-secret-tok"},
        )
        assert r_enr.status_code == 200
        assert r_enr.get_json()["status"] == "pending"

        # Add a UI-created rule, a Cloudflare auto proxy, and edit cm_rule_1 in DB
        now = int(time.time())
        with db.fairway_tx() as session:
            session.execute(
                update(URLRule).where(URLRule.id == "cm_rule_1").values(name="Edited In UI")
            )
            session.add(
                URLRule(
                    id="ui_only_rule",
                    name="UI Created Rule",
                    category="custom",
                    target="path",
                    match_type="prefix",
                    patterns_json='["/ui-only"]',
                    action="instant_ban",
                    enabled=1,
                    dry_run=0,
                )
            )
            session.add(
                Allowlist(
                    cidr="173.245.48.0/20",
                    kind="trusted_proxy",
                    note=CF_AUTO_NOTE,
                    created_at=now,
                )
            )

        # mode=seed on non-empty DB is a no-op (preserves UI edits)
        res_seed = sync_config_dirs(db, multi_seed, mode="seed", cache=cache)
        assert res_seed["applied"] is False
        with db.fairway_session() as session:
            assert session.get(URLRule, "cm_rule_1").name == "Edited In UI"
            assert session.get(URLRule, "ui_only_rule") is not None

        # mode=merge updates YAML-defined items while preserving UI-only rules
        (cm_dir / "01-rules.yaml").write_text(
            (
                "version: 1\n"
                "allowlists:\n"
                "  - cidr: 10.0.0.0/8\n"
                "    kind: allow\n"
                "    note: RFC1918\n"
                "url_rules:\n"
                "  - id: cm_rule_1\n"
                "    name: CM Rule Merged\n"
                "    target: path\n"
                "    match_type: prefix\n"
                "    patterns: ['/cm-trap']\n"
                "    action: instant_ban\n"
            ),
            encoding="utf-8",
        )
        res_merge = run_sync_config(db, cache, redis_store, seed_dir=multi_seed, mode="merge")
        assert res_merge["applied"] is True
        with db.fairway_session() as session:
            assert session.get(URLRule, "cm_rule_1").name == "CM Rule Merged"
            assert session.get(URLRule, "ui_only_rule") is not None

        # mode=reconcile removes UI-only rule not in YAML while preserving Cloudflare auto-synced proxy
        res_rec = run_sync_config(db, cache, redis_store, seed_dir=multi_seed, mode="reconcile")
        assert res_rec["applied"] is True
        with db.fairway_session() as session:
            assert session.get(URLRule, "cm_rule_1") is not None
            assert session.get(URLRule, "ui_only_rule") is None
            assert session.get(Blocklist, "secret_feed_1") is not None
            cf_row = session.scalar(select(Allowlist).where(Allowlist.cidr == "173.245.48.0/20"))
            assert cf_row is not None and cf_row.note == CF_AUTO_NOTE
    finally:
        _close_replica(pod)


def test_ha_healthz_and_readyz_healthy_and_degraded_503(ha_replicas, monkeypatch):
    """(h) /healthz returns 200 and /readyz reports 200 when healthy or 503 when Postgres or Redis fails."""
    pod_a, _ = ha_replicas
    client = pod_a.test_client()
    ctx = pod_a.extensions["fairway"]

    r_health = client.get("/healthz")
    assert r_health.status_code == 200
    assert r_health.get_json() == {"status": "ok"}

    r_ready = client.get("/readyz")
    assert r_ready.status_code == 200
    assert r_ready.get_json() == {"status": "ready", "postgres": "ok", "redis": "ok"}

    # Degraded PostgreSQL -> 503
    monkeypatch.setattr(ctx["db"], "ping", lambda: False)
    r_pg_down = client.get("/readyz")
    assert r_pg_down.status_code == 503
    assert r_pg_down.get_json() == {"status": "not_ready", "postgres": "error", "redis": "ok"}

    # Degraded Redis -> 503
    monkeypatch.undo()
    monkeypatch.setattr(ctx["redis"], "ping", lambda: False)
    r_redis_down = client.get("/readyz")
    assert r_redis_down.status_code == 503
    assert r_redis_down.get_json() == {"status": "not_ready", "postgres": "ok", "redis": "error"}
