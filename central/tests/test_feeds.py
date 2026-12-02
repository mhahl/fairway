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
    sched.stop()
    assert db.get_fairway_conn().execute("SELECT COUNT(*) FROM decisions WHERE target = '198.51.100.99'").fetchone()[0] == 0
    assert cache.get_etag() != etag_before


def test_cloudflare_sync_removes_retired_cidrs_and_preserves_custom_proxies(fairway_ctx, monkeypatch):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    now = int(time.time())

    # Add a custom non-Cloudflare trusted proxy
    with db.fairway_tx() as conn:
        conn.execute(
            "INSERT INTO allowlists(cidr, kind, note, created_at) VALUES ('198.51.100.0/24', 'trusted_proxy', 'Custom LB', ?)",
            (now,),
        )

    # First sync has 2 IPv4 ranges
    monkeypatch.setattr(
        "fairway.feeds._stream_feed_lines",
        lambda url: ["173.245.48.0/20", "103.21.244.0/22"] if "ips-v4" in url else ["2400:cb00::/32"],
    )
    ok, _ = sync_cloudflare_ips(db, cache)
    assert ok

    # Second sync retires 103.21.244.0/22 and adds 104.16.0.0/13
    monkeypatch.setattr(
        "fairway.feeds._stream_feed_lines",
        lambda url: ["173.245.48.0/20", "104.16.0.0/13"] if "ips-v4" in url else ["2400:cb00::/32"],
    )
    ok, _ = sync_cloudflare_ips(db, cache)
    assert ok

    tp = {
        r["cidr"]
        for r in db.get_fairway_conn().execute(
            "SELECT cidr FROM allowlists WHERE kind = 'trusted_proxy'"
        ).fetchall()
    }
    assert tp == {"173.245.48.0/20", "104.16.0.0/13", "2400:cb00::/32", "198.51.100.0/24"}


def test_scheduler_prunes_alerts_and_respects_heartbeat_overlay(fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    heartbeats = fairway_ctx["heartbeats"]
    notifier = fairway_ctx["notifier"]
    now = int(time.time())

    db.set_setting("notify_on_node_offline", "true")
    with db.fairway_tx() as conn:
        conn.execute("UPDATE blocklists SET enabled = 0")
        conn.execute(
            """
            INSERT INTO nodes(id, name, api_key_hash, status, last_seen, created_at)
            VALUES ('nd_live', 'edge-live', 'hash1', 'active', ?, ?)
            """,
            (now - 200, now - 500),
        )
        conn.execute(
            """
            INSERT INTO alerts(ip, scenario, created_at) VALUES ('198.51.100.1', 'old_sc', ?), ('198.51.100.2', 'new_sc', ?)
            """,
            (now - 40 * 86400, now - 10),
        )
        conn.execute(
            """
            INSERT INTO offense_history(ip, offense_count, last_ban_at) VALUES ('198.51.100.1', 3, ?), ('198.51.100.2', 1, ?)
            """,
            (now - 10 * 86400, now - 60),
        )

    # Record a fresh RAM heartbeat so node is actually online even before flush
    heartbeats.record("nd_live", 0, 1, now=now - 5)

    sched = Scheduler(db=db, cache=cache, heartbeats=heartbeats, notifier=notifier)
    sched._last_heartbeat_flush = 100.0  # Skip flush on this tick to verify overlay check
    sched.tick(now_wall=now, now_mono=110.0)
    alerts_del, off_del = sched.prune_old_alerts_and_history(now=now)
    sched.stop()

    row = db.get_fairway_conn().execute("SELECT offline_notified FROM nodes WHERE id = 'nd_live'").fetchone()
    assert row["offline_notified"] == 0
    assert alerts_del == 1
    assert off_del == 1


def test_parse_csv_and_json_formats():
    from fairway.feeds import parse_feed_content

    csv_text = """# header comment
ipAddress,abuseConfidenceScore,countryCode
198.51.100.10,85,US
198.51.100.11,40,DE
203.0.113.0/24,95,NL
"""
    csv_entries = parse_feed_content(csv_text, fmt="csv", min_score=80)
    assert csv_entries == [("198.51.100.10/32", "ip"), ("203.0.113.0/24", "cidr")]

    # Spamhaus DROP NDJSON format (with metadata trailer)
    ndjson_text = """{"cidr":"198.51.100.0/24","sblid":"SBL1"}
{"cidr":"203.0.113.5/32","sblid":"SBL2"}
{"type":"metadata","timestamp":1700000000}
"""
    ndjson_entries = parse_feed_content(ndjson_text, fmt="json", min_score=0)
    assert ndjson_entries == [("198.51.100.0/24", "cidr"), ("203.0.113.5/32", "ip")]

    # AbuseIPDB JSON format with score filtering
    abuse_json = """{"data": [{"ipAddress": "198.51.100.20", "abuseConfidenceScore": 100}, {"ipAddress": "198.51.100.21", "abuseConfidenceScore": 50}]}"""
    abuse_entries = parse_feed_content(abuse_json, fmt="json", min_score=75)
    assert abuse_entries == [("198.51.100.20/32", "ip")]

    # Broad prefix still rejected in JSON & CSV
    with pytest.raises(CircuitBreakerError):
        parse_feed_content('["0.0.0.0/0"]', fmt="json")
    with pytest.raises(CircuitBreakerError):
        parse_feed_content("cidr\n10.0.0.0/7\n", fmt="csv")


def test_http_304_conditional_fetch_and_auth_header(fairway_ctx, monkeypatch):
    import requests as req_mod

    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]

    with db.fairway_tx() as conn:
        conn.execute(
            """
            INSERT INTO blocklists(id, name, kind, url, format, auth_header, enabled, refresh_minutes, min_score)
            VALUES ('auth_feed', 'Auth Feed', 'http', 'https://feeds.example.test/list.json', 'json', 'Key: secret-token-1', 1, 60, 0)
            """
        )

    calls = []

    class FakeResp:
        def __init__(self, status_code, body=b"", headers=None):
            self.status_code = status_code
            self._body = body
            self.headers = headers or {}
            self.closed = False

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            self.closed = True
            return False

        def raise_for_status(self):
            if self.status_code >= 400:
                raise req_mod.HTTPError(f"HTTP {self.status_code}")

        def iter_content(self, chunk_size=65536):
            yield self._body

    responses = []

    def fake_get(url, stream=True, timeout=30, headers=None, allow_redirects=False):
        assert allow_redirects is False
        calls.append(dict(headers or {}))
        if len(calls) == 1:
            r = FakeResp(
                200,
                b'["198.51.100.42"]',
                {"ETag": '"v1-etag"', "Last-Modified": "Wed, 01 Jan 2026 00:00:00 GMT"},
            )
        else:
            r = FakeResp(304, b"", {"ETag": '"v1-etag"'})
        responses.append(r)
        return r

    monkeypatch.setattr(
        "fairway.feeds.socket.getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("93.184.216.34", port))],
    )
    monkeypatch.setattr("fairway.feeds.requests.get", fake_get)

    ok1, msg1 = refresh_blocklist(db, cache, "auth_feed")
    assert ok1 and "1" in msg1
    assert calls[0]["Key"] == "secret-token-1"

    ok2, msg2 = refresh_blocklist(db, cache, "auth_feed")
    assert ok2 and "304" in msg2
    assert calls[1]["If-None-Match"] == '"v1-etag"'
    assert calls[1]["If-Modified-Since"] == "Wed, 01 Jan 2026 00:00:00 GMT"
    assert all(r.closed for r in responses)

    cnt = db.get_fairway_conn().execute(
        "SELECT COUNT(*) FROM blocklist_entries WHERE blocklist_id = 'auth_feed'"
    ).fetchone()[0]
    assert cnt == 1


def test_force_sync_bypasses_spike_and_geoip_blocklists(fairway_ctx, monkeypatch):
    from fairway.feeds import compute_feed_hits_24h, lookup_ip_in_blocklists, preview_feed_impact
    from fairway.geoip import GeoIPIndex

    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]

    # Seed spike scenario: prev_count = 1001, new feed has 3500 entries (>3x)
    with db.fairway_tx() as conn:
        conn.execute("UPDATE blocklists SET entry_count = 1001 WHERE id = 'spamhaus_drop_v4'")

    big_feed = [f"198.18.{i // 256}.{i % 256}" for i in range(3500)]
    monkeypatch.setattr("fairway.feeds._stream_feed_lines", lambda url: big_feed)

    ok_normal, msg_normal = refresh_blocklist(db, cache, "spamhaus_drop_v4", force=False)
    assert not ok_normal and ">3x" in msg_normal

    ok_force, msg_force = refresh_blocklist(db, cache, "spamhaus_drop_v4", force=True)
    assert ok_force and "3,500" in msg_force

    # GeoIP country & ASN blocklists compiled locally from GeoIPIndex
    geo = GeoIPIndex(fairway_ctx["config"].data_dir)
    geo.load_from_lines(
        [
            "203.0.113.0\t203.0.113.255\t14061\tXX\tTEST-HOSTING",
            "198.51.100.0\t198.51.100.127\t64500\tYY\tOTHER-NET",
        ]
    )
    with db.fairway_tx() as conn:
        conn.execute(
            """
            INSERT INTO blocklists(id, name, kind, url, format, enabled, refresh_minutes, min_score)
            VALUES
              ('geo_xx', 'Block XX', 'geo_country', 'XX', 'lines', 1, 1440, 0),
              ('geo_asn_64500', 'Block AS64500', 'geo_asn', 'AS64500', 'lines', 1, 1440, 0)
            """
        )

    ok_cc, _ = refresh_blocklist(db, cache, "geo_xx", geoip=geo)
    ok_asn, _ = refresh_blocklist(db, cache, "geo_asn_64500", geoip=geo)
    assert ok_cc and ok_asn

    # True CIDR lookup finds 203.0.113.77 inside 203.0.113.0/24 from geo_xx
    lookup = lookup_ip_in_blocklists(db, cache, "203.0.113.77")
    assert lookup["enabled_match_count"] == 1
    assert lookup["matches"][0]["feed_id"] == "geo_xx"
    assert lookup["matches"][0]["target"] == "203.0.113.0/24"

    # Log traffic for impact preview & 24h hit attribution
    now = int(time.time())
    with db.logs_tx() as conn:
        conn.executemany(
            """
            INSERT INTO access_logs(ts, node_id, node_name, ip, country, host, method, path, query, status, latency_ms, ua, rule_id, action, ref_id)
            VALUES (?, 'n1', 'edge', ?, 'XX', 'app.test', 'GET', '/', '', 403, 1, 'ua', '', 'blocked', '')
            """,
            [
                (now - 60, "203.0.113.77"),
                (now - 30, "203.0.113.77"),
                (now - 20, "127.0.0.1"),
            ],
        )

    hits = compute_feed_hits_24h(db)
    assert hits.get("geo_xx") == 2

    # Impact preview against candidate feed covering 203.0.113.0/24 and allowlisted 127.0.0.1/32
    monkeypatch.setattr("fairway.feeds._stream_feed_lines", lambda url: ["203.0.113.0/24", "127.0.0.1/32"])
    prev = preview_feed_impact(db, cache, kind="http", url="https://example.test/cand.txt")
    assert prev["ok"] is True
    assert prev["entry_count"] == 2
    assert prev["would_block_ips"] == 1
    assert prev["would_block_requests"] == 2
    assert prev["allowlisted_exempt_ips"] == 1


def test_feed_ssrf_url_validation_and_private_env_override(fairway_ctx, monkeypatch):
    from fairway.feeds import preview_feed_impact, validate_feed_url

    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    monkeypatch.delenv("FAIRWAY_ALLOW_PRIVATE_FEEDS", raising=False)

    blocked_urls = [
        "file:///etc/passwd",
        "ftp://1.1.1.1/feed.txt",
        "http://127.0.0.1:5001/settings",
        "http://[::1]:5001/",
        "http://[::ffff:127.0.0.1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/feed.txt",
        "http://172.16.0.1/feed.txt",
        "http://192.168.1.10/feed.txt",
        "http://224.0.0.1/feed.txt",
        "http://0.0.0.0/feed.txt",
    ]
    for bad in blocked_urls:
        with pytest.raises(ValueError):
            validate_feed_url(bad)

    # Hostname resolving to loopback / private IP is rejected
    monkeypatch.setattr(
        "fairway.feeds.socket.getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("127.0.0.1", port))],
    )
    with pytest.raises(ValueError, match="disallowed"):
        validate_feed_url("https://internal.example.test/list.txt")

    # preview_feed_impact rejects SSRF URL before making any HTTP call
    called = False

    def fail_get(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("requests.get must not be called for SSRF URL")

    monkeypatch.setattr("fairway.feeds.requests.get", fail_get)
    res = preview_feed_impact(db, cache, kind="http", url="http://127.0.0.1:5001/settings")
    assert res["ok"] is False
    assert not called

    # Hostname resolving to public IP passes
    monkeypatch.setattr(
        "fairway.feeds.socket.getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("93.184.216.34", port))],
    )
    assert validate_feed_url("https://feeds.example.test/list.txt") == "https://feeds.example.test/list.txt"
    assert validate_feed_url("https://1.1.1.1/list.txt") == "https://1.1.1.1/list.txt"

    # Opt-in env override allows private/loopback feed URLs
    monkeypatch.setenv("FAIRWAY_ALLOW_PRIVATE_FEEDS", "true")
    assert validate_feed_url("http://127.0.0.1:8080/local-feed.txt") == "http://127.0.0.1:8080/local-feed.txt"


def test_feed_redirects_validated_capped_and_strip_auth_cross_host(monkeypatch):
    from fairway.feeds import _fetch_feed_raw

    monkeypatch.delenv("FAIRWAY_ALLOW_PRIVATE_FEEDS", raising=False)
    monkeypatch.setattr(
        "fairway.feeds.socket.getaddrinfo",
        lambda host, port, type=0: [
            (2, 1, 6, "", ("93.184.216.34" if host != "evil-local.test" else "127.0.0.1", port))
        ],
    )

    class FakeResp:
        def __init__(self, status_code, body=b"", headers=None):
            self.status_code = status_code
            self._body = body
            self.headers = headers or {}
            self.closed = False

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            self.closed = True
            return False

        def raise_for_status(self):
            pass

        def iter_content(self, chunk_size=65536):
            yield self._body

    # 1. Cross-host redirect strips auth_header before sending to host B
    seen_calls = []

    def fake_get_cross_host(url, stream=True, timeout=30, headers=None, allow_redirects=False):
        seen_calls.append((url, dict(headers or {})))
        if "host-a.test" in url:
            return FakeResp(302, b"", {"Location": "https://host-b.test/final.txt"})
        return FakeResp(200, b"198.51.100.1\n", {})

    monkeypatch.setattr("fairway.feeds.requests.get", fake_get_cross_host)
    not_mod, text, _, _ = _fetch_feed_raw(
        "https://host-a.test/start.txt", auth_header="Key: top-secret"
    )
    assert not not_mod and "198.51.100.1" in text
    assert seen_calls[0][1].get("Key") == "top-secret"
    assert "Key" not in seen_calls[1][1]

    # 2. Redirect to loopback / private host is rejected
    def fake_get_ssrf_redirect(url, stream=True, timeout=30, headers=None, allow_redirects=False):
        return FakeResp(302, b"", {"Location": "http://127.0.0.1:5001/secret"})

    monkeypatch.setattr("fairway.feeds.requests.get", fake_get_ssrf_redirect)
    with pytest.raises(ValueError, match="disallowed"):
        _fetch_feed_raw("https://host-a.test/start.txt")

    # 3. Redirect loop > 5 hops is rejected
    def fake_get_loop(url, stream=True, timeout=30, headers=None, allow_redirects=False):
        return FakeResp(302, b"", {"Location": "https://host-a.test/loop"})

    monkeypatch.setattr("fairway.feeds.requests.get", fake_get_loop)
    with pytest.raises(ValueError, match="Too many redirects"):
        _fetch_feed_raw("https://host-a.test/start.txt")


def test_parse_auth_header_blocks_sensitive_proxy_headers():
    from fairway.feeds import parse_auth_header

    for bad in (
        "X-Forwarded-Email: admin@example.com",
        "x-forwarded-for: 127.0.0.1",
        "X-Auth-Request-User: admin",
        "X-Real-IP: 127.0.0.1",
        "Host: internal.local",
        "Cookie: session=abc",
    ):
        with pytest.raises(ValueError, match="Disallowed"):
            parse_auth_header(bad)

    assert parse_auth_header("Key: my-token") == {"Key": "my-token"}
    assert parse_auth_header("Authorization: Bearer abc123") == {"Authorization": "Bearer abc123"}


def test_cached_blocklist_cidr_index_nested_overlap_and_hits_cache(fairway_ctx):
    from fairway.feeds import compute_feed_hits_24h, lookup_ip_in_blocklists

    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]

    with db.fairway_tx() as conn:
        conn.execute(
            """
            INSERT INTO blocklists(id, name, kind, url, format, enabled, refresh_minutes, min_score)
            VALUES
              ('bl_wide', 'Wide Net', 'http', 'https://example.test/wide.txt', 'lines', 1, 60, 0),
              ('bl_mid', 'Mid Net', 'http', 'https://example.test/mid.txt', 'lines', 1, 60, 0),
              ('bl_exact', 'Exact Host', 'http', 'https://example.test/exact.txt', 'lines', 1, 60, 0),
              ('bl_v6', 'IPv6 Net', 'http', 'https://example.test/v6.txt', 'lines', 1, 60, 0)
            """
        )
        conn.executemany(
            "INSERT INTO blocklist_entries(blocklist_id, target, scope) VALUES (?, ?, ?)",
            [
                ("bl_wide", "203.0.0.0/16", "cidr"),
                ("bl_mid", "203.0.113.0/24", "cidr"),
                ("bl_exact", "203.0.113.77/32", "ip"),
                ("bl_v6", "2001:db8::/32", "cidr"),
            ],
        )
    cache.mark_blocklists_dirty()

    idx1 = cache.get_blocklist_cidr_index()
    idx2 = cache.get_blocklist_cidr_index()
    assert idx1 is idx2  # cached for same blocklists_gen

    # Nested & exact overlap lookup returns all 3 matching feeds
    res = lookup_ip_in_blocklists(db, cache, "203.0.113.77")
    assert {m["feed_id"] for m in res["matches"]} == {"bl_wide", "bl_mid", "bl_exact"}

    # Non-exact IP in /24 matches only wide + mid
    res_mid = lookup_ip_in_blocklists(db, cache, "203.0.113.200")
    assert {m["feed_id"] for m in res_mid["matches"]} == {"bl_wide", "bl_mid"}

    # IPv6 CIDR lookup
    res_v6 = lookup_ip_in_blocklists(db, cache, "2001:db8::42")
    assert {m["feed_id"] for m in res_v6["matches"]} == {"bl_v6"}

    # 24h feed hits attribution + 30s TTL cache + invalidation on mark_blocklists_dirty()
    now = int(time.time())
    with db.logs_tx() as conn:
        conn.execute(
            """
            INSERT INTO access_logs(ts, node_id, node_name, ip, country, host, method, path, query, status, latency_ms, ua, rule_id, action, ref_id)
            VALUES (?, 'n1', 'edge', '203.0.113.77', 'US', 'app.test', 'GET', '/', '', 403, 1, 'ua', '', 'blocked', '')
            """,
            (now - 10,),
        )
    hits1 = compute_feed_hits_24h(db, cache=cache)
    assert hits1["bl_wide"] == 1
    assert hits1["bl_mid"] == 1
    assert hits1["bl_exact"] == 1

    # Add another log entry inside same 30s bucket -> served from 30s cache until dirty
    with db.logs_tx() as conn:
        conn.execute(
            """
            INSERT INTO access_logs(ts, node_id, node_name, ip, country, host, method, path, query, status, latency_ms, ua, rule_id, action, ref_id)
            VALUES (?, 'n1', 'edge', '203.0.113.77', 'US', 'app.test', 'GET', '/', '', 403, 1, 'ua', '', 'blocked', '')
            """,
            (now - 5,),
        )
    hits_cached = compute_feed_hits_24h(db, cache=cache)
    assert hits_cached["bl_exact"] == 1

    # Invalidate blocklists_gen -> rebuilds index & refreshes hits cache
    cache.mark_blocklists_dirty()
    idx3 = cache.get_blocklist_cidr_index()
    assert idx3 is not idx1
    hits_fresh = compute_feed_hits_24h(db, cache=cache)
    assert hits_fresh["bl_exact"] == 2
