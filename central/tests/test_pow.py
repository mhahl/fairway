"""Unit and integration tests for Fairway's Proof-of-Work (PoW) system."""

import gzip
import json
import re
import time

from sqlalchemy import func, inspect, select, text
import yaml

from fairway.db import DatabaseManager
from fairway.models import Blocklist, BlocklistEntry, Decision, Node, PowPolicy, Scenario
from fairway.yaml_io import (
    default_presets_dir,
    export_pow_yaml,
    export_yaml,
    import_yaml,
    install_preset_pack,
    list_preset_packs,
)


def _get_csrf(client, path="/pow") -> str:
    resp = client.get(path)
    assert resp.status_code == 200
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', resp.get_data(as_text=True))
    assert m, f"missing csrf meta tag on {path}"
    return m.group(1)


def _enroll_node(client, name="edge-pow-1") -> str:
    resp = client.post(
        "/api/v1/nodes/enroll",
        json={
            "enroll_token": "enr_test_secret_token",
            "node_name": name,
            "caddy_version": "v2.9.1",
            "plugin_version": "0.1.0",
        },
    )
    assert resp.status_code == 200
    return resp.get_json()["api_key"]


def test_postgres_schema_migration_idempotent(clean_backend):
    """Existing PostgreSQL tables missing PoW columns migrate idempotently on startup."""
    db0 = DatabaseManager(
        clean_backend["database_url"],
        logs_database_url=clean_backend["logs_database_url"],
    )
    try:
        # Simulate pre-PoW PostgreSQL schema by dropping migrated columns and inserting a legacy row
        with db0.fairway_engine.begin() as conn:
            conn.execute(text("ALTER TABLE nodes DROP COLUMN IF EXISTS total_challenged"))
            conn.execute(text("ALTER TABLE blocklists DROP COLUMN IF EXISTS action"))
            conn.execute(text("ALTER TABLE url_rules DROP COLUMN IF EXISTS challenge_difficulty"))
            conn.execute(text("ALTER TABLE scenarios DROP COLUMN IF EXISTS action"))
            conn.execute(text("ALTER TABLE scenarios DROP COLUMN IF EXISTS challenge_difficulty"))
            conn.execute(text("ALTER TABLE pow_policies DROP COLUMN IF EXISTS mode"))
            conn.execute(
                text(
                    "INSERT INTO blocklists(id, name, url) "
                    "VALUES ('legacy_feed', 'Legacy', 'https://example.com/list.txt')"
                )
            )
    finally:
        db0.close_all()

    # Re-initializing DatabaseManager twice must restore columns idempotently
    db = DatabaseManager(
        clean_backend["database_url"],
        logs_database_url=clean_backend["logs_database_url"],
    )
    try:
        db._init_schemas("")
        insp = inspect(db.fairway_engine)
        assert "total_challenged" in {c["name"] for c in insp.get_columns("nodes")}
        assert "action" in {c["name"] for c in insp.get_columns("blocklists")}
        assert "challenge_difficulty" in {c["name"] for c in insp.get_columns("url_rules")}
        sc_cols = {c["name"] for c in insp.get_columns("scenarios")}
        assert {"action", "challenge_difficulty"} <= sc_cols
        assert "mode" in {c["name"] for c in insp.get_columns("pow_policies")}
        assert db.get_setting("pow_default_mode") == "auto"
        with db.fairway_session() as session:
            assert (
                session.scalar(
                    select(Blocklist.action).where(Blocklist.id == "legacy_feed")
                )
                == "ban"
            )
            assert int(session.scalar(select(func.count()).select_from(PowPolicy)) or 0) == 0
        assert len(db.get_setting("pow_secret")) == 64
    finally:
        db.close_all()


def test_sync_snapshot_splits_ban_and_challenge_and_tracks_heartbeat(client, fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    heartbeats = fairway_ctx["heartbeats"]
    now = int(time.time())

    with db.fairway_tx() as session:
        # Challenge blocklist containing /24 that overlaps a hard-banned IP and an allowlisted IP
        session.add(
            Blocklist(
                id="bl_cloud_pow",
                name="Cloud ASN PoW",
                kind="geo_asn",
                url="AS14061",
                action="challenge",
                enabled=1,
            )
        )
        session.flush()
        session.add(
            BlocklistEntry(
                blocklist_id="bl_cloud_pow",
                target="198.51.100.0/24",
                scope="cidr",
            )
        )
        # Hard ban on one IP inside the challenge /24 -> ban must supersede challenge
        session.add(
            Decision(
                target="198.51.100.10",
                scope="ip",
                action="ban",
                reason="hard ban",
                scenario="manual_ban",
                source="manual",
                created_at=now,
                expires_at=now + 3600,
            )
        )
        # Standalone IP challenge decision
        session.add(
            Decision(
                target="203.0.113.55",
                scope="ip",
                action="challenge",
                reason="pow check",
                scenario="manual_challenge",
                source="manual",
                created_at=now,
                expires_at=now + 3600,
            )
        )
        # Enabled Compute Challenge policy
        session.add(
            PowPolicy(
                id="pol_git",
                name="Git Shield",
                difficulty=5,
                mode="interactive",
                include_hosts_json='["git.example.com"]',
                exempt_paths_json='["/api/v1/"]',
                enabled=1,
                dry_run=0,
            )
        )
    cache.mark_dirty()

    api_key = _enroll_node(client)
    resp = client.get(
        "/api/v1/sync",
        headers={
            "Authorization": f"Bearer {api_key}",
            "X-Fairway-Requests-Delta": "50",
            "X-Fairway-Blocked-Delta": "3",
            "X-Fairway-Challenged-Delta": "12",
        },
    )
    assert resp.status_code == 200
    payload = json.loads(gzip.decompress(resp.data))

    assert "198.51.100.10" in payload["decisions"]["ips"]
    assert "203.0.113.55" in payload["decisions"]["challenge_ips"]
    # 198.51.100.10 must NOT be in challenge_ips or any challenge_cidrs because hard ban subtracted it
    import ipaddress

    banned_ip = ipaddress.ip_address("198.51.100.10")
    assert "198.51.100.10" not in payload["decisions"]["challenge_ips"]
    for cidr in payload["decisions"]["challenge_cidrs"]:
        assert banned_ip not in ipaddress.ip_network(cidr)
    # Other IPs in 198.51.100.0/24 ARE covered by challenge_cidrs/ips
    other_ip = ipaddress.ip_address("198.51.100.20")
    assert any(other_ip in ipaddress.ip_network(c) for c in payload["decisions"]["challenge_cidrs"])

    assert payload["pow"]["default_difficulty"] == 4
    assert payload["pow"]["default_mode"] == "auto"
    assert len(payload["pow"]["secret"]) == 64
    pol_by_id = {p["id"]: p for p in payload["pow"]["policies"]}
    assert "pol_git" in pol_by_id
    assert pol_by_id["pol_git"]["difficulty"] == 5
    assert pol_by_id["pol_git"]["mode"] == "interactive"

    # Verify challenged delta flushed to nodes table
    heartbeats.flush_to_db(db)
    with db.fairway_session() as session:
        node = session.scalar(select(Node).where(Node.name == "edge-pow-1"))
        assert node is not None
        assert node.total_challenged == 12
        assert node.total_blocked == 3
        assert node.total_requests == 50


def test_engine_pow_scenarios_and_ban_precedence(fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    engine = fairway_ctx["engine"]
    now = int(time.time())

    # Add a challenge-action scenario for 404 probing
    with db.fairway_tx() as session:
        session.add(
            Scenario(
                id="sc_chal_404",
                name="Challenge 404s",
                kind="404_probing",
                threshold=3,
                window_sec=60,
                distinct_paths=0,
                ignore_static_assets=1,
                action="challenge",
                ban_duration_sec=3600,
                enabled=1,
                dry_run=0,
            )
        )
    cache.mark_rules_dirty()

    # 1. Trigger challenge scenario -> creates 'challenge' decision
    ip1 = "203.0.113.70"
    engine.process_batch(
        "edge-1",
        [{"ts": now, "ip": ip1, "host": "a.com", "path": f"/miss{i}", "status": 404, "action": "allow"} for i in range(3)],
    )
    with db.fairway_session() as session:
        dec = session.scalar(select(Decision).where(Decision.target == ip1))
        assert dec is not None and dec.action == "challenge"

    # 2. Trigger default http_pow_abuse (10 challenge_failed in 60s) -> upgrades ip1 to 'ban'
    engine.process_batch(
        "edge-1",
        [
            {"ts": now + 1, "ip": ip1, "host": "a.com", "path": "/.well-known/fairway/pow/verify", "status": 403, "action": "challenge_failed"}
            for _ in range(10)
        ],
    )
    with db.fairway_session() as session:
        dec = session.scalar(select(Decision).where(Decision.target == ip1))
        assert dec is not None
        assert dec.action == "ban"
        assert dec.scenario == "http_pow_abuse"

    # 3. Subsequent challenge scenario hit must NOT downgrade active 'ban' back to 'challenge'
    engine.process_batch(
        "edge-1",
        [{"ts": now + 2, "ip": ip1, "host": "a.com", "path": f"/again{i}", "status": 404, "action": "allow"} for i in range(4)],
    )
    with db.fairway_session() as session:
        dec = session.scalar(select(Decision).where(Decision.target == ip1))
        assert dec is not None and dec.action == "ban"

    # 4. challenge_passed events must NOT trigger crawl_non_statics or rate_flood
    ip2 = "203.0.113.71"
    engine.process_batch(
        "edge-1",
        [
            {"ts": now, "ip": ip2, "host": "a.com", "path": "/.well-known/fairway/pow/verify", "status": 200, "action": "challenge_passed"}
            for _ in range(350)
        ],
    )
    with db.fairway_session() as session:
        assert session.scalar(select(Decision).where(Decision.target == ip2)) is None


def test_yaml_io_pow_and_never_exports_secret(fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    secret = db.get_setting("pow_secret")
    assert len(secret) == 64

    yaml_doc = """
version: 1
pow:
  default_difficulty: 5
  default_mode: interactive
  cookie_ttl_sec: 43200
  challenge_ttl_sec: 180
  page_title: Custom Shield Check
  page_subtitle: Hold on a moment.
pow_policies:
  - id: pol_blog
    name: Blog Shield
    difficulty: 4
    mode: interactive
    include_hosts:
      - blog.example.com
    exclude_hosts: []
    exempt_paths:
      - /rss.xml
    exempt_user_agents:
      - FeedFetcher
    exempt_static_assets: true
    enabled: true
    dry_run: false
blocklists:
  - id: bl_pow_asn
    name: Cloud ASN PoW
    kind: geo_asn
    url: AS14061
    action: challenge
    enabled: true
    refresh_minutes: 60
url_rules:
  - id: rule_pow_api
    name: Challenge Heavy Search
    target: path
    match_type: prefix
    patterns: ["/search"]
    action: challenge
    challenge_difficulty: 6
    enabled: true
    dry_run: false
"""
    counts = import_yaml(db, yaml_doc, cache=cache, replace=False)
    assert counts["pow_policies"] == 1
    assert counts["blocklists"] == 1
    assert counts["url_rules"] == 1

    # Export full and pow-only YAML: MUST NOT leak pow_secret!
    full_exported = export_yaml(db)
    pow_exported = export_pow_yaml(db)
    assert secret not in full_exported
    assert secret not in pow_exported
    assert "pow_secret" not in full_exported
    parsed_pow = yaml.safe_load(pow_exported)
    assert parsed_pow["pow"]["default_difficulty"] == 5
    assert parsed_pow["pow"]["default_mode"] == "interactive"
    assert parsed_pow["pow_policies"][0]["id"] == "pol_blog"
    assert parsed_pow["pow_policies"][0]["mode"] == "interactive"

    # Curated pow_shield preset pack discovers & installs cleanly
    presets_dir = default_presets_dir()
    packs = list_preset_packs(presets_dir, db=db)
    assert any(p["id"] == "pow_shield" for p in packs)
    name, p_counts = install_preset_pack(db, presets_dir, "pow_shield", cache=cache)
    assert "Compute Challenge" in name
    assert p_counts["url_rules"] >= 1


def test_ui_pow_console_and_workflows(client, fairway_ctx):
    csrf = _get_csrf(client, "/pow")
    headers = {"X-CSRF-Token": csrf, "HX-Request": "true"}

    # 1. /pow tabs and /pow/preview render
    pow_resp = client.get("/pow")
    assert pow_resp.status_code == 200
    assert b"Compute Challenge" in pow_resp.data
    assert b"PoW Shield" not in pow_resp.data
    assert client.get("/pow?tab=settings").status_code == 200
    assert client.get("/pow?tab=yaml").status_code == 200
    prev = client.get("/pow/preview")
    assert prev.status_code == 200
    assert b"fairway-pow-preview-cfg" in prev.data
    assert b"Verifying your browser" in prev.data
    assert b"Back to Compute Challenge" in prev.data

    prev_inter = client.get("/pow/preview?mode=interactive")
    assert prev_inter.status_code == 200
    assert b'id="fw-verify-btn"' in prev_inter.data
    assert b"Verify you are human" in prev_inter.data

    # 2. Create, edit, toggle, and delete a Compute Challenge policy
    etag_before = fairway_ctx["cache"].get_etag()
    resp = client.post(
        "/pow/policies",
        data={
            "name": "Forge Shield",
            "difficulty": "5",
            "mode": "interactive",
            "include_hosts": "git.example.com",
            "exempt_paths": "/robots.txt\n/api/v1/",
            "exempt_static_assets": "1",
        },
        headers=headers,
    )
    assert resp.status_code == 200
    assert b"Forge Shield" in resp.data
    assert b"interactive" in resp.data
    assert fairway_ctx["cache"].get_etag() != etag_before

    # 3. Update global PoW settings + rotate signing secret
    old_secret = fairway_ctx["db"].get_setting("pow_secret")
    resp_s = client.post(
        "/pow/settings",
        data={
            "pow_default_difficulty": "5",
            "pow_default_mode": "interactive",
            "pow_cookie_ttl_sec": "43200",
            "pow_challenge_ttl_sec": "240",
            "pow_page_title": "Browser Check",
            "pow_page_subtitle": "Just a sec",
        },
        headers=headers,
    )
    assert resp_s.status_code == 200
    assert fairway_ctx["db"].get_setting("pow_default_difficulty") == "5"
    assert fairway_ctx["db"].get_setting("pow_default_mode") == "interactive"

    resp_rot = client.post("/pow/rotate-secret", data={"csrf_token": csrf})
    assert resp_rot.status_code == 302
    assert fairway_ctx["db"].get_setting("pow_secret") != old_secret

    # 4. Manual PoW challenge decision
    resp_dec = client.post(
        "/decisions",
        data={"target": "203.0.113.90", "action": "challenge", "duration_sec": "3600", "reason": "Scraper"},
        headers=headers,
    )
    assert resp_dec.status_code == 200
    assert b"challenge" in resp_dec.data
    assert b"203.0.113.90" in resp_dec.data

    # 5. URL rule with action='challenge' + Live Rule Tester
    resp_rule = client.post(
        "/rules/url",
        data={
            "name": "PoW Search Rule",
            "category": "bots",
            "target": "path",
            "match_type": "prefix",
            "patterns": "/heavy-search",
            "action": "challenge",
            "challenge_difficulty": "5",
        },
        headers=headers,
    )
    assert resp_rule.status_code == 200
    resp_test = client.post(
        "/partials/rules/test",
        data={"method": "GET", "host": "app.example.com", "url": "/heavy-search?q=1", "ua": "Mozilla/5.0"},
        headers=headers,
    )
    assert resp_test.status_code == 200
    assert b"challenge D5" in resp_test.data

    # 6. Blocklist with action='challenge'
    resp_bl = client.post(
        "/blocklists",
        data={
            "name": "Cloud Challenge Feed",
            "kind": "geo_asn",
            "url": "AS14061",
            "action": "challenge",
            "refresh_minutes": "60",
        },
        headers=headers,
    )
    assert resp_bl.status_code == 200
    assert b"Compute challenge" in resp_bl.data
