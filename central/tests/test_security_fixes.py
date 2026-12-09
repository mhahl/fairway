"""Regression tests for security hardening and critical bug fixes."""

import gzip
import json
import socket
import time

import pytest
from sqlalchemy import select

from fairway.api import HeartbeatTracker
from fairway.db import DatabaseManager
from fairway.feeds import _make_pinned_http_adapter, resolve_and_validate_feed_url
from fairway.mgmt_api import create_api_token, normalize_api_scopes, token_has_scope
from fairway.models import Decision, Node, Scenario
from fairway.notifier import Notifier
from fairway.yaml_io import _safe_load_all_bounded, validate_re2_regex


def _bearer(tok: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tok}"}


def test_strict_api_token_scopes_and_anti_escalation(client, fairway_ctx):
    db = fairway_ctx["db"]

    # Empty / None scopes must be rejected (no fail-open wildcard "*")
    for bad in (None, "", []):
        with pytest.raises(ValueError, match="At least one scope"):
            normalize_api_scopes(bad)

    # Granular :read scopes are valid and enforced
    _, dec_ro = create_api_token(db, name="dec-ro", scopes=["decisions:read"], created_by="test")
    assert client.get("/api/v1/decisions", headers=_bearer(dec_ro)).status_code == 200
    assert client.get("/api/v1/rules", headers=_bearer(dec_ro)).status_code == 403
    assert client.get("/api/v1/status", headers=_bearer(dec_ro)).status_code == 403

    # Single-resource write token must not gain global "read" access
    assert token_has_scope(["decisions:write"], "read") is False
    assert token_has_scope(["decisions:write"], "decisions:read") is True

    # Read-only token cannot call /blocklists/preview (SSRF defense)
    _, ro_tok = create_api_token(db, name="ro-only", scopes=["read"], created_by="test")
    r_prev = client.post(
        "/api/v1/blocklists/preview",
        json={"kind": "http", "url": "https://example.com/list.txt"},
        headers=_bearer(ro_tok),
    )
    assert r_prev.status_code == 403

    # tokens:admin-only token cannot escalate privileges by minting "*" or "decisions:write"
    _, tok_admin = create_api_token(db, name="tok-mgr", scopes=["tokens:admin"], created_by="test")
    r_esc_star = client.post(
        "/api/v1/tokens",
        json={"name": "escalated", "scopes": ["*"]},
        headers=_bearer(tok_admin),
    )
    assert r_esc_star.status_code == 403

    r_esc_empty = client.post(
        "/api/v1/tokens",
        json={"name": "empty-scopes"},
        headers=_bearer(tok_admin),
    )
    assert r_esc_empty.status_code == 400

    # Minting subset scope held by caller succeeds
    r_ok = client.post(
        "/api/v1/tokens",
        json={"name": "sub-tok-mgr", "scopes": ["tokens:admin"]},
        headers=_bearer(tok_admin),
    )
    assert r_ok.status_code == 201


def test_mgmt_api_blocklist_sync_no_typeerror_and_rules_test_bad_headers(
    client, fairway_ctx, monkeypatch
):
    db = fairway_ctx["db"]
    _, admin_tok = create_api_token(db, name="bl-admin", scopes=["*"], created_by="test")
    hdrs = _bearer(admin_tok)

    real_getaddrinfo = socket.getaddrinfo

    def _fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "feeds.example.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr("fairway.feeds.socket.getaddrinfo", _fake_getaddrinfo)

    class _FakeResp:
        status_code = 200
        headers = {"ETag": '"v1"'}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def raise_for_status(self):
            return None

        def iter_content(self, chunk_size=65536):
            yield b"198.51.100.10\n"

    monkeypatch.setattr("fairway.feeds.requests.get", lambda *a, **kw: _FakeResp())

    r_create = client.post(
        "/api/v1/blocklists",
        json={
            "name": "Sync Test Feed",
            "kind": "http",
            "url": "https://feeds.example.test/list.txt",
            "sync_now": True,
        },
        headers=hdrs,
    )
    assert r_create.status_code == 201
    feed_id = r_create.get_json()["blocklist"]["id"]

    r_sync = client.post(f"/api/v1/blocklists/{feed_id}/sync", headers=hdrs)
    assert r_sync.status_code == 200
    assert r_sync.get_json()["ok"] is True

    r_sync_all = client.post("/api/v1/blocklists/sync-all", headers=hdrs)
    assert r_sync_all.status_code == 200
    assert feed_id in r_sync_all.get_json()["results"]

    # Non-dict headers in /rules/test returns clean 400 (not 500 AttributeError)
    r_bad_hdr = client.post(
        "/api/v1/rules/test",
        json={"url": "/admin", "headers": ["not-a-dict"]},
        headers=hdrs,
    )
    assert r_bad_hdr.status_code == 400


def test_yaml_bomb_redos_smtp_ssrf_and_pinned_feed_adapter(monkeypatch):
    # YAML alias bomb rejected
    bomb = 'a: &a ["x", "x", "x"]\n' + "\n".join(f"k{i}: *a" for i in range(110))
    with pytest.raises(ValueError, match="alias"):
        _safe_load_all_bounded(bomb)

    # Catastrophic ReDoS rejected; linear delimiter-separated Range regex accepted
    for bad in (r"(a+)+$", r"([a-z]+)*$", r"(\w+){2,5}$"):
        with pytest.raises(ValueError, match="ReDoS"):
            validate_re2_regex(bad)
    validate_re2_regex(r"(?:,\s*\d*-\d*){10,}")

    # SMTP SSRF blocks loopback/private by default
    monkeypatch.delenv("FAIRWAY_ALLOW_PRIVATE_SMTP", raising=False)
    monkeypatch.delenv("FAIRWAY_ALLOW_PRIVATE_FEEDS", raising=False)
    with pytest.raises(ValueError, match="disallowed"):
        Notifier._validate_smtp_target("127.0.0.1", 25)
    with pytest.raises(ValueError, match="disallowed"):
        Notifier._validate_smtp_target("169.254.169.254", 25)

    # Pinned-IP resolution returns validated IPs and builds adapter
    real_getaddrinfo = socket.getaddrinfo

    def _fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "feeds.example.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return real_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr("fairway.feeds.socket.getaddrinfo", _fake_getaddrinfo)
    norm_url, ips = resolve_and_validate_feed_url("https://feeds.example.test/list.txt")
    assert norm_url == "https://feeds.example.test/list.txt"
    assert ips == ["93.184.216.34"]
    adapter = _make_pinned_http_adapter(ips)
    assert adapter is not None


def test_fresh_db_defaults_auto_approve_false_and_ipv4_mapped_allowlist(clean_backend):
    db = DatabaseManager(clean_backend["database_url"])
    try:
        assert db.get_setting("auto_approve_nodes", "") == "false"
    finally:
        db.close_all()


def test_ipv4_mapped_ipv6_allowlist_and_heartbeat_rollback_preservation(fairway_ctx, monkeypatch):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    redis_store = fairway_ctx["redis"]

    # 127.0.0.0/8 is in default seed allowlist; IPv4-mapped IPv6 must match it
    assert cache.is_allowlisted("127.0.0.1") is True
    assert cache.is_allowlisted("::ffff:127.0.0.1") is True

    # HeartbeatTracker must re-queue batch if outer DB transaction commit fails
    hb = HeartbeatTracker(redis_store)
    hb.record("nd_rollback_test", now=1000, blocked_delta=5, requests_delta=20)

    class _FailingTx:
        def __enter__(self):
            class _FakeSession:
                def begin_nested(self):
                    class _NP:
                        def __enter__(self_inner):
                            return None

                        def __exit__(self_inner, *a):
                            return False

                    return _NP()

                def execute(self, stmt):
                    return None

            return _FakeSession()

        def __exit__(self, exc_type, exc, tb):
            raise RuntimeError("simulated commit failure")

    monkeypatch.setattr(db, "fairway_tx", lambda: _FailingTx())
    with pytest.raises(RuntimeError, match="simulated commit failure"):
        hb.flush_to_db(db)

    overlay = hb.get_overlay()
    assert "nd_rollback_test" in overlay
    assert overlay["nd_rollback_test"]["blocked"] == 5
    assert overlay["nd_rollback_test"]["requests"] == 20


def test_engine_challenge_difficulty_grace_window_and_permanent_cidr_ban(client, fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    engine = fairway_ctx["engine"]
    now = int(time.time())

    # 1. Scenario challenge_difficulty flows into Decision and /api/v1/sync
    engine._trigger_decision(
        ip="203.0.113.88",
        scenario="sc_custom_chal",
        reason="High Difficulty Challenge",
        source="scenario",
        decision_action="challenge",
        challenge_difficulty=7,
        base_duration=1800,
        node_name="edge-1",
        host="app.example.com",
        ua="Bot/1.0",
        sample_urls=["/login"],
        ref_ids=[],
        now=now,
        events_count=5,
    )
    with db.fairway_session() as session:
        dec = session.scalar(select(Decision).where(Decision.target == "203.0.113.88"))
        assert dec is not None
        assert dec.challenge_difficulty == 7

    snap = cache.get_snapshot()
    payload = json.loads(gzip.decompress(snap.gzip_bytes))
    assert payload["decisions"]["challenge_difficulties"]["203.0.113.88"] == 7

    # 2. Multi-node race 2s later does NOT escalate offense_count to 2
    engine._trigger_decision(
        ip="203.0.113.99",
        scenario="sc_race",
        reason="Scan",
        source="scenario",
        decision_action="ban",
        base_duration=3600,
        node_name="edge-1",
        host="app.example.com",
        ua="Bot/1.0",
        sample_urls=["/a"],
        ref_ids=[],
        now=now,
        events_count=3,
    )
    engine._trigger_decision(
        ip="203.0.113.99",
        scenario="sc_race",
        reason="Scan",
        source="scenario",
        decision_action="ban",
        base_duration=3600,
        node_name="edge-2",
        host="app.example.com",
        ua="Bot/1.0",
        sample_urls=["/b"],
        ref_ids=[],
        now=now + 2,
        events_count=3,
    )
    with db.fairway_session() as session:
        dec_race = session.scalar(select(Decision).where(Decision.target == "203.0.113.99"))
        assert dec_race is not None
        assert dec_race.offense_count == 1

    # 3. Permanent CIDR ban (expires_at == 0) is NOT downgraded by subnet escalation
    with db.fairway_tx() as session:
        session.add(
            Decision(
                target="198.51.100.0/24",
                scope="cidr",
                action="ban",
                reason="Permanent manual CIDR ban",
                scenario="manual",
                source="manual",
                created_at=now - 100,
                expires_at=0,
            )
        )
    for host_octet in range(1, 7):
        engine._check_subnet_escalation(
            ip=f"198.51.100.{host_octet}",
            now=now,
            node_name="edge-1",
            host="app.example.com",
        )
    with db.fairway_session() as session:
        cidr_dec = session.scalar(select(Decision).where(Decision.target == "198.51.100.0/24"))
        assert cidr_dec is not None
        assert cidr_dec.expires_at == 0


def test_pending_node_cannot_be_hijacked_without_current_key(client, fairway_ctx):
    db = fairway_ctx["db"]
    db.set_setting("auto_approve_nodes", "false")

    r1 = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-pending-lock"},
    )
    assert r1.status_code == 200
    assert r1.get_json()["status"] == "pending"

    # Unauthenticated second enroll for same pending name must be rejected (409)
    r2 = client.post(
        "/api/v1/nodes/enroll",
        json={"enroll_token": "enr_test_secret_token", "node_name": "edge-pending-lock"},
    )
    assert r2.status_code == 409
    assert r2.get_json()["error"] == "node_pending_approval"
