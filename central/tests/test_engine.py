"""Tests for BehavioralEngine: cross-node aggregation, escalation, /24 subnet, static asset skip."""

import time

from sqlalchemy import delete, func, select, update

from fairway.models import Alert, Allowlist, Decision, Scenario, URLRule


def _ev(ip="198.51.100.10", path="/", status=200, ts=None, rule_id="", action="allow", ref_id="", query=""):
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


def test_cross_node_404_probing_and_static_asset_skip(fairway_ctx):
    db = fairway_ctx["db"]
    engine = fairway_ctx["engine"]
    now = int(time.time())

    # 25 static-asset 404s must NOT trigger 404_probing (ignore_static_assets=true)
    engine.process_batch(
        "edge-1",
        [_ev(ip="198.51.100.11", path=f"/assets/img-{i}.png", status=404, ts=now + i) for i in range(25)],
    )
    with db.fairway_session() as session:
        assert (
            int(
                session.scalar(
                    select(func.count())
                    .select_from(Decision)
                    .where(Decision.target == "198.51.100.11")
                )
                or 0
            )
            == 0
        )

    # 10 non-static distinct 404s from edge-1 + 10 from edge-2 -> triggers ban (threshold=20)
    engine.process_batch(
        "edge-1",
        [_ev(ip="198.51.100.20", path=f"/admin-{i}", status=404, ts=now + i) for i in range(10)],
    )
    with db.fairway_session() as session:
        assert (
            int(
                session.scalar(
                    select(func.count())
                    .select_from(Decision)
                    .where(Decision.target == "198.51.100.20")
                )
                or 0
            )
            == 0
        )
    engine.process_batch(
        "edge-2",
        [_ev(ip="198.51.100.20", path=f"/secret-{i}", status=404, ts=now + 10 + i) for i in range(10)],
    )
    with db.fairway_session() as session:
        dec = session.scalar(select(Decision).where(Decision.target == "198.51.100.20"))
        assert dec is not None
        assert dec.scenario == "http_404_probing"
        assert dec.source == "scenario"
        assert dec.offense_count == 1
        assert dec.expires_at - dec.created_at == 14400


def test_repeat_offender_escalation_and_7d_cap(fairway_ctx):
    db = fairway_ctx["db"]
    engine = fairway_ctx["engine"]
    now = int(time.time())
    ip = "198.51.100.30"

    # Offense 1: instant_ban rule (base 86400s -> 1x = 86400s)
    engine.process_batch("edge-1", [_ev(ip=ip, path="/.env", status=403, ts=now, rule_id="rule_env_probe", action="blocked", ref_id="fw-11111111")])
    with db.fairway_session() as session:
        d1 = session.scalar(select(Decision).where(Decision.target == ip))
        assert d1 is not None
        assert d1.offense_count == 1
        assert d1.expires_at - d1.created_at == 86400

    # Simulate expiry/removal and 2nd offense within 24h -> 4x = 345600s
    with db.fairway_tx() as session:
        session.execute(delete(Decision).where(Decision.target == ip))
    engine.process_batch("edge-1", [_ev(ip=ip, path="/.env", status=403, ts=now + 100, rule_id="rule_env_probe", action="blocked", ref_id="fw-22222222")])
    with db.fairway_session() as session:
        d2 = session.scalar(select(Decision).where(Decision.target == ip))
        assert d2 is not None
        assert d2.offense_count == 2
        assert d2.expires_at - d2.created_at == 345600

    # 3rd offense -> 12x * 86400 = 1,036,800s -> capped at 7d = 604800s
    with db.fairway_tx() as session:
        session.execute(delete(Decision).where(Decision.target == ip))
    engine.process_batch("edge-1", [_ev(ip=ip, path="/.env", status=403, ts=now + 200, rule_id="rule_env_probe", action="blocked", ref_id="fw-33333333")])
    with db.fairway_session() as session:
        d3 = session.scalar(select(Decision).where(Decision.target == ip))
        assert d3 is not None
        assert d3.offense_count == 3
        assert d3.expires_at - d3.created_at == 604800


def test_block_and_count_and_all_behavioral_scenarios(fairway_ctx):
    db = fairway_ctx["db"]
    engine = fairway_ctx["engine"]
    now = int(time.time())

    # block_and_count: threshold 3 for rule_sqli_xss_query
    ip_sqli = "198.51.100.40"
    for i in range(2):
        engine.process_batch("edge-1", [_ev(ip=ip_sqli, path="/s", query="q=union+select", status=403, ts=now + i, rule_id="rule_sqli_xss_query", action="blocked", ref_id=f"fw-aa00000{i}")])
    with db.fairway_session() as session:
        assert session.scalar(select(Decision).where(Decision.target == ip_sqli)) is None
    engine.process_batch("edge-1", [_ev(ip=ip_sqli, path="/s", query="q=union+select", status=403, ts=now + 2, rule_id="rule_sqli_xss_query", action="blocked", ref_id="fw-aa000002")])
    with db.fairway_session() as session:
        assert session.scalar(select(Decision.scenario).where(Decision.target == ip_sqli)) == "rule_sqli_xss_query"

    # auth_bruteforce: threshold 10 on status 401/403 with rule_id="" and action="allow"
    ip_auth = "198.51.100.41"
    engine.process_batch("edge-1", [_ev(ip=ip_auth, path="/login", status=401, ts=now + i) for i in range(10)])
    with db.fairway_session() as session:
        assert session.scalar(select(Decision.scenario).where(Decision.target == ip_auth)) == "http_auth_bruteforce"

    # 5xx_abuse: threshold 15
    ip_5xx = "198.51.100.42"
    engine.process_batch("edge-1", [_ev(ip=ip_5xx, path="/api/crash", status=502, ts=now + i) for i in range(15)])
    with db.fairway_session() as session:
        assert session.scalar(select(Decision.scenario).where(Decision.target == ip_5xx)) == "http_5xx_abuse"

    # Allowlisted IP is never banned
    ip_allow = "10.0.0.55"
    engine.process_batch("edge-1", [_ev(ip=ip_allow, path="/.env", status=403, ts=now, rule_id="rule_env_probe", action="blocked")])
    with db.fairway_session() as session:
        assert session.scalar(select(Decision).where(Decision.target == ip_allow)) is None


def test_opt_in_subnet_escalation_and_allowlist_skip(fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    engine = fairway_ctx["engine"]
    now = int(time.time())

    db.set_setting("subnet_escalation_enabled", "true")
    db.set_setting("notify_on_ban", "true")
    notifier = fairway_ctx["notifier"]
    notified_targets: list[tuple[str, str]] = []
    orig_notify = notifier.notify_ban

    def spy_notify(*args, **kwargs):
        notified_targets.append((kwargs.get("ip", ""), kwargs.get("scenario", "")))
        return orig_notify(*args, **kwargs)

    notifier.notify_ban = spy_notify

    # 5 distinct IPs in 203.0.113.0/24 trigger /24 CIDR ban
    for i in range(1, 6):
        engine.process_batch(
            "edge-1",
            [_ev(ip=f"203.0.113.{i}", path="/.env", status=403, ts=now + i, rule_id="rule_env_probe", action="blocked", ref_id=f"fw-sub0000{i}")],
        )

    with db.fairway_session() as session:
        cidr_row = session.scalar(
            select(Decision).where(Decision.target == "203.0.113.0/24")
        )
        assert cidr_row is not None
        assert cidr_row.scope == "cidr"
        assert cidr_row.scenario == "subnet_escalation"
        assert cidr_row.expires_at - cidr_row.created_at == 7200
    assert ("203.0.113.0/24", "subnet_escalation") in notified_targets

    # Subnet overlapping an allowlisted IP MUST NOT be escalated to /24
    with db.fairway_tx() as session:
        session.add(
            Allowlist(
                cidr="198.51.100.250/32", kind="allow", note="vip", created_at=now
            )
        )
    cache.mark_dirty()

    for i in range(1, 6):
        engine.process_batch(
            "edge-1",
            [_ev(ip=f"198.51.100.{100 + i}", path="/.env", status=403, ts=now + i, rule_id="rule_env_probe", action="blocked")],
        )
    with db.fairway_session() as session:
        assert session.scalar(select(Decision).where(Decision.target == "198.51.100.0/24")) is None


def test_scenario_host_and_path_scoping_and_dry_run_url_alerts(fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    engine = fairway_ctx["engine"]
    now = int(time.time())

    # Add a host/path-scoped custom 404 scenario (threshold=3)
    with db.fairway_tx() as session:
        session.execute(update(Scenario).values(enabled=0))
        session.add(
            Scenario(
                id="sc_scoped_404",
                name="Scoped 404",
                kind="404_probing",
                threshold=3,
                window_sec=60,
                distinct_paths=0,
                ignore_static_assets=1,
                include_hosts_json='["*.example.com"]',
                exclude_hosts_json='["noisy.example.com"]',
                exclude_paths_json='["/api/webhooks/"]',
                ban_duration_sec=3600,
                enabled=1,
                dry_run=0,
            )
        )
        session.execute(
            update(URLRule).where(URLRule.id == "rule_env_probe").values(dry_run=1)
        )
    cache.mark_rules_dirty()

    def _ev_host(ip, host, path, status=404, rule_id="", action="allow", ts_off=0):
        ev = _ev(ip=ip, path=path, status=status, ts=now + ts_off, rule_id=rule_id, action=action)
        ev["host"] = host
        return ev

    # Excluded host does NOT trigger
    engine.process_batch("edge-1", [_ev_host("198.51.100.70", "noisy.example.com", f"/p{i}", ts_off=i) for i in range(5)])
    with db.fairway_session() as session:
        assert session.scalar(select(Decision).where(Decision.target == "198.51.100.70")) is None

    # Non-included host does NOT trigger
    engine.process_batch("edge-1", [_ev_host("198.51.100.71", "other.org", f"/p{i}", ts_off=i) for i in range(5)])
    with db.fairway_session() as session:
        assert session.scalar(select(Decision).where(Decision.target == "198.51.100.71")) is None

    # Excluded path prefix does NOT trigger
    engine.process_batch("edge-1", [_ev_host("198.51.100.72", "app.example.com", f"/api/webhooks/{i}", ts_off=i) for i in range(5)])
    with db.fairway_session() as session:
        assert session.scalar(select(Decision).where(Decision.target == "198.51.100.72")) is None

    # Matching host & non-excluded path triggers ban
    engine.process_batch("edge-1", [_ev_host("198.51.100.73", "app.example.com", f"/probe/{i}", ts_off=i) for i in range(3)])
    with db.fairway_session() as session:
        dec = session.scalar(select(Decision).where(Decision.target == "198.51.100.73"))
        assert dec is not None and dec.scenario == "sc_scoped_404"

    # Dry-run URL rule records a single deduplicated alert within 60s and NO ban
    engine.process_batch(
        "edge-1",
        [
            _ev_host("198.51.100.74", "app.example.com", "/.env", status=200, rule_id="rule_env_probe", action="dry_run_rule", ts_off=1),
            _ev_host("198.51.100.74", "app.example.com", "/.git/config", status=200, rule_id="rule_env_probe", action="dry_run_rule", ts_off=5),
        ],
    )
    with db.fairway_session() as session:
        assert session.scalar(select(Decision).where(Decision.target == "198.51.100.74")) is None
        alert = session.scalar(
            select(Alert).where(
                Alert.ip == "198.51.100.74", Alert.scenario == "rule_env_probe"
            )
        )
        assert alert is not None
        assert alert.decision_id is None
        assert alert.events_count == 2


def test_engine_uses_server_wall_clock_for_ban_expiry(fairway_ctx):
    db = fairway_ctx["db"]
    engine = fairway_ctx["engine"]
    server_now = int(time.time())
    stale_ts = server_now - 200000  # > 2 days in the past

    engine.process_batch(
        "edge-1",
        [
            _ev(
                ip="198.51.100.91",
                path="/.env",
                status=403,
                ts=stale_ts,
                rule_id="rule_env_probe",
                action="blocked",
                ref_id="fw-1234abcd",
            )
        ],
    )
    with db.fairway_session() as session:
        dec = session.scalar(select(Decision).where(Decision.target == "198.51.100.91"))
        assert dec is not None
        assert abs(dec.created_at - server_now) <= 5
        assert dec.expires_at == dec.created_at + 86400


def test_engine_redis_windows_respect_configured_window_sec(fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    engine = fairway_ctx["engine"]
    redis_store = fairway_ctx["redis"]
    now = int(time.time())

    with db.fairway_tx() as session:
        session.execute(update(Scenario).values(enabled=0))
        session.add_all(
            [
                Scenario(
                    id="sc_long_win",
                    name="Long Window",
                    kind="404_probing",
                    threshold=10,
                    window_sec=7200,
                    distinct_paths=0,
                    ignore_static_assets=1,
                    ban_duration_sec=3600,
                    enabled=1,
                    dry_run=0,
                ),
                Scenario(
                    id="sc_short_win",
                    name="Short Window",
                    kind="404_probing",
                    threshold=10,
                    window_sec=60,
                    distinct_paths=0,
                    ignore_static_assets=1,
                    ban_duration_sec=3600,
                    enabled=1,
                    dry_run=0,
                ),
            ]
        )
    cache.mark_rules_dirty()

    # Seed an event 4000s old (inside 7200s window, outside 60s window) and then a fresh event
    engine.process_batch("edge-1", [_ev(ip="198.51.100.92", path="/a", status=404, ts=now - 4000)])
    engine.process_batch("edge-1", [_ev(ip="198.51.100.92", path="/b", status=404, ts=now)])

    long_key = redis_store.key("win", "sc", "sc_long_win", "198.51.100.92")
    short_key = redis_store.key("win", "sc", "sc_short_win", "198.51.100.92")
    assert redis_store.client.zcard(long_key) == 2
    assert redis_store.client.zcard(short_key) == 1
    assert redis_store.client.ttl(long_key) > 0
    assert redis_store.client.ttl(short_key) > 0
    assert engine.prune_windows(now=now) is None


def test_engine_normalize_host_trims_trailing_dots():
    from fairway.engine import _normalize_host_str, host_matches_patterns

    assert _normalize_host_str("App.Example.COM.") == "app.example.com"
    assert _normalize_host_str("app.example.com.:443") == "app.example.com"
    assert _normalize_host_str("[::1]:8443") == "::1"
    assert host_matches_patterns("api.example.com.", ["*.example.com"]) is True
    assert host_matches_patterns("api.example.com.:443", ["api.example.com"]) is True


def test_tier1_custom_detectors_subnet_metrics_and_ratio(fairway_ctx):
    import json

    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    engine = fairway_ctx["engine"]
    now = int(time.time())

    with db.fairway_tx() as session:
        session.execute(update(Scenario).values(enabled=0))
        session.add_all(
            [
                Scenario(
                    id="sc_subnet_stuffing",
                    name="Subnet Login Stuffing",
                    category="auth",
                    kind="custom",
                    group_by="subnet",
                    metric="distinct_ips",
                    match_json=json.dumps(
                        {
                            "methods": ["POST"],
                            "include_paths": ["/login"],
                            "statuses": [401, 403],
                        }
                    ),
                    threshold=3,
                    window_sec=60,
                    distinct_paths=0,
                    ignore_static_assets=1,
                    action="challenge",
                    challenge_difficulty=5,
                    ban_duration_sec=3600,
                    enabled=1,
                    dry_run=0,
                ),
                Scenario(
                    id="sc_ua_rotator",
                    name="UA Rotator",
                    category="bots",
                    kind="custom",
                    group_by="ip",
                    metric="distinct_uas",
                    match_json=json.dumps({"statuses": ["2xx"]}),
                    threshold=3,
                    window_sec=60,
                    distinct_paths=0,
                    ignore_static_assets=1,
                    action="ban",
                    ban_duration_sec=3600,
                    enabled=1,
                    dry_run=0,
                ),
                Scenario(
                    id="sc_ratio_404",
                    name="404 Ratio",
                    category="recon",
                    kind="custom",
                    group_by="ip",
                    metric="ratio",
                    match_json=json.dumps(
                        {
                            "ratio_threshold": 0.75,
                            "numerator": {"statuses": [404]},
                        }
                    ),
                    threshold=4,
                    window_sec=60,
                    distinct_paths=0,
                    ignore_static_assets=1,
                    action="ban",
                    ban_duration_sec=3600,
                    enabled=1,
                    dry_run=0,
                ),
            ]
        )
    cache.mark_rules_dirty()

    # 1. Subnet distinct_ips detector -> issues CIDR challenge decision for 203.0.113.0/24
    for i in range(1, 4):
        ev = _ev(ip=f"203.0.113.{i}", path="/login", status=401, ts=now + i)
        ev["method"] = "POST"
        engine.process_batch("edge-1", [ev])
    with db.fairway_session() as session:
        dec = session.scalar(select(Decision).where(Decision.target == "203.0.113.0/24"))
        assert dec is not None
        assert dec.scope == "cidr"
        assert dec.action == "challenge"
        assert dec.scenario == "sc_subnet_stuffing"

    # 2. Distinct UAs detector -> bans IP rotating 3 UAs
    for idx, ua_val in enumerate(["BotA/1.0", "BotB/1.0", "BotC/1.0"]):
        ev = _ev(ip="198.51.100.210", path="/items", status=200, ts=now + idx)
        ev["ua"] = ua_val
        engine.process_batch("edge-1", [ev])
    with db.fairway_session() as session:
        dec_ua = session.scalar(select(Decision).where(Decision.target == "198.51.100.210"))
        assert dec_ua is not None and dec_ua.scenario == "sc_ua_rotator"

    # 3. Ratio detector -> 3x 404 + 1x 200 = 75% over 4 samples -> triggers ban
    batch_ratio = [
        _ev(ip="198.51.100.211", path="/ok", status=200, ts=now),
        _ev(ip="198.51.100.211", path="/missing1", status=404, ts=now + 1),
        _ev(ip="198.51.100.211", path="/missing2", status=404, ts=now + 2),
        _ev(ip="198.51.100.211", path="/missing3", status=404, ts=now + 3),
    ]
    engine.process_batch("edge-1", batch_ratio)
    with db.fairway_session() as session:
        dec_ratio = session.scalar(select(Decision).where(Decision.target == "198.51.100.211"))
        assert dec_ratio is not None and dec_ratio.scenario == "sc_ratio_404"
