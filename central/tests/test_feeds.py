"""Tests for blocklist line parser, circuit breaker, Cloudflare sync, and scheduler expiry."""

import time
import pytest
from fairway.feeds import CircuitBreakerError, parse_feed_lines, refresh_blocklist, sync_cloudflare_ips, validate_feed_delta
from fairway.scheduler import Scheduler


def test_parse_feed_lines_comments_and_min_score():
    lines = [
        "# Comment line",
        "; Semicolon comment",
        "198.51.100.1 ; inline comment",
        "203.0.113.0/24 # another comment",
        "invalid-token",
        "",
    ]
    parsed = parse_feed_lines(lines, min_score=0)
    assert parsed == [("198.51.100.1/32", "ip"), ("203.0.113.0/24", "cidr")]

    ipsum_lines = [
        "# IPsum",
        "198.51.100.10\t2",
        "198.51.100.11\t3",
        "198.51.100.12\t8",
    ]
    scored = parse_feed_lines(ipsum_lines, min_score=3)
    assert scored == [("198.51.100.11/32", "ip"), ("198.51.100.12/32", "ip")]


def test_circuit_breaker_rejects_broad_empty_and_spike(fairway_ctx, monkeypatch):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]

    with pytest.raises(CircuitBreakerError):
        parse_feed_lines(["0.0.0.0/0"])
    with pytest.raises(CircuitBreakerError):
        parse_feed_lines(["::/0"])
    with pytest.raises(CircuitBreakerError):
        parse_feed_lines(["10.0.0.0/7"])
    with pytest.raises(CircuitBreakerError):
        parse_feed_lines(["2001:db8::/23"])

    with pytest.raises(CircuitBreakerError):
        validate_feed_delta([], prev_count=500)
    with pytest.raises(CircuitBreakerError):
        validate_feed_delta([("198.51.100.1/32", "ip")] * 3005, prev_count=1001)

    # Simulate prior valid entries, then a corrupted empty feed keeping old entries intact
    with db.fairway_tx() as conn:
        conn.execute(
            "INSERT INTO blocklist_entries(blocklist_id, target, scope) VALUES ('spamhaus_drop_v4', '203.0.113.0/24', 'cidr')"
        )
        conn.execute("UPDATE blocklists SET entry_count = 1 WHERE id = 'spamhaus_drop_v4'")

    monkeypatch.setattr("fairway.feeds._stream_feed_lines", lambda url: ["# empty now"])
    ok, msg = refresh_blocklist(db, cache, "spamhaus_drop_v4")
    assert not ok
    assert "0 entries" in msg

    # Old entry must still exist!
    cnt = db.get_fairway_conn().execute(
        "SELECT COUNT(*) FROM blocklist_entries WHERE blocklist_id = 'spamhaus_drop_v4'"
    ).fetchone()[0]
    assert cnt == 1
    bl = db.get_fairway_conn().execute(
        "SELECT last_error FROM blocklists WHERE id = 'spamhaus_drop_v4'"
    ).fetchone()
    assert "0 entries" in bl["last_error"]


def test_cloudflare_sync_and_scheduler_expiry(fairway_ctx, monkeypatch):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    heartbeats = fairway_ctx["heartbeats"]

    def fake_stream(url):
        if "ips-v4" in url:
            return ["173.245.48.0/20", "103.21.244.0/22"]
        return ["2400:cb00::/32"]

    monkeypatch.setattr("fairway.feeds._stream_feed_lines", fake_stream)
    ok, _ = sync_cloudflare_ips(db, cache)
    assert ok

    tp = db.get_fairway_conn().execute(
        "SELECT cidr FROM allowlists WHERE kind = 'trusted_proxy'"
    ).fetchall()
    assert {r["cidr"] for r in tp} == {"173.245.48.0/20", "103.21.244.0/22", "2400:cb00::/32"}

    # Scheduler expires active decisions when their expires_at passes and invalidates cache
    now = int(time.time())
    with db.fairway_tx() as conn:
        conn.execute(
            """
            INSERT INTO decisions(target, scope, action, reason, source, created_at, expires_at)
            VALUES ('198.51.100.99', 'ip', 'ban', 'soon-expired', 'manual', ?, ?)
            """,
            (now, now + 5),
        )
    cache.mark_dirty()
    etag_before = cache.get_etag()

    # Disable blocklist network fetches during scheduler tick test
    with db.fairway_tx() as conn:
        conn.execute("UPDATE blocklists SET enabled = 0")

    sched = Scheduler(db=db, cache=cache, heartbeats=heartbeats)
    sched.tick(now_wall=now + 10, now_mono=100.0)
    assert db.get_fairway_conn().execute("SELECT COUNT(*) FROM decisions WHERE target = '198.51.100.99'").fetchone()[0] == 0
    assert cache.get_etag() != etag_before
