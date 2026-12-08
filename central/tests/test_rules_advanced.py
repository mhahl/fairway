"""Tests for advanced WAF URL/header rule capabilities across central components."""

import json
import re
import time

import pytest
from sqlalchemy import func, select

from fairway.jobs import run_maintenance
from fairway.models import AccessLog, Blocklist, BlocklistEntry, Decision, PowPolicy, URLRule
from fairway.yaml_io import export_yaml, import_yaml


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html_text)
    assert m is not None, "CSRF meta tag not found in HTML"
    return m.group(1)


def test_yaml_io_advanced_url_rules_validation_and_roundtrip(fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    future_exp = int(time.time()) + 7200

    yaml_text = f"""
version: 1
url_rules:
  - id: rule_adv_allow
    name: Allow trusted AU webhook
    target: header
    header_name: X-Webhook-Token
    match_type: exact
    patterns: ["secret-123"]
    methods: ["POST"]
    include_hosts: ["api.example.com"]
    include_paths: ["/webhooks/"]
    exclude_paths: ["/webhooks/debug"]
    include_countries: ["au"]
    include_asns: ["13335"]
    include_cidrs: ["198.51.100.0/24"]
    action: allow
    expires_at: {future_exp}
  - id: rule_adv_block_missing
    name: Block missing session cookie on /dashboard
    target: cookie
    header_name: session
    match_type: missing
    patterns: []
    include_paths: ["/dashboard"]
    exclude_countries: ["US"]
    exclude_asns: ["AS15169"]
    exclude_cidrs: ["192.0.2.0/24"]
    action: block
    block_status: 444
  - id: rule_adv_cl_rl
    name: Rate-limit large HTTP/1.1 uploads
    target: content_length
    match_type: exact
    negate: false
    patterns: [">1048576"]
    include_paths: ["/upload"]
    action: block
    block_status: 429
    rate_limit_requests: 5
    rate_limit_window_sec: 60
  - id: rule_adv_http10_negate
    name: Block non-HTTP/2 traffic
    target: http_version
    match_type: prefix
    negate: true
    patterns: ["HTTP/2"]
    action: log_only
"""

    counts = import_yaml(db, yaml_text, cache=cache, replace=False)
    assert counts["url_rules"] == 4

    with db.fairway_session() as session:
        r_allow = session.get(URLRule, "rule_adv_allow")
        assert r_allow is not None
        assert r_allow.action == "allow"
        assert json.loads(r_allow.include_countries_json) == ["AU"]
        assert json.loads(r_allow.include_asns_json) == ["AS13335"]
        assert json.loads(r_allow.include_cidrs_json) == ["198.51.100.0/24"]
        assert json.loads(r_allow.include_paths_json) == ["/webhooks/"]
        assert json.loads(r_allow.exclude_paths_json) == ["/webhooks/debug"]
        assert r_allow.expires_at == future_exp

        r_miss = session.get(URLRule, "rule_adv_block_missing")
        assert r_miss is not None
        assert r_miss.target == "cookie"
        assert r_miss.header_name == "session"
        assert r_miss.match_type == "missing"
        assert json.loads(r_miss.patterns_json) == []
        assert r_miss.action == "block"
        assert r_miss.block_status == 444

        r_cl = session.get(URLRule, "rule_adv_cl_rl")
        assert r_cl is not None
        assert r_cl.rate_limit_requests == 5
        assert r_cl.rate_limit_window_sec == 60
        assert r_cl.block_status == 429

        r_neg = session.get(URLRule, "rule_adv_http10_negate")
        assert r_neg is not None
        assert r_neg.negate == 1

    exported = export_yaml(db)
    assert "rule-adv-allow" in exported
    assert "rule_adv_allow" in exported
    assert "blockStatus: 444" in exported
    assert "rateLimitRequests: 5" in exported
    assert "negate: true" in exported

    # Validation rejects invalid advanced fields
    invalid_cases = [
        """
version: 1
url_rules:
  - id: bad_cc
    name: Bad CC
    target: path
    match_type: prefix
    patterns: ["/a"]
    include_countries: ["USA"]
""",
        """
version: 1
url_rules:
  - id: bad_asn
    name: Bad ASN
    target: path
    match_type: prefix
    patterns: ["/a"]
    include_asns: ["ASXYZ"]
""",
        """
version: 1
url_rules:
  - id: bad_cidr
    name: Bad CIDR
    target: path
    match_type: prefix
    patterns: ["/a"]
    include_cidrs: ["not-a-cidr"]
""",
        """
version: 1
url_rules:
  - id: bad_status
    name: Bad Status
    target: path
    match_type: prefix
    patterns: ["/a"]
    block_status: 200
""",
        """
version: 1
url_rules:
  - id: bad_cl
    name: Bad Content-Length
    target: content_length
    match_type: exact
    patterns: ["not-a-number"]
""",
        """
version: 1
url_rules:
  - id: bad_rl
    name: Partial Rate Limit
    target: path
    match_type: prefix
    patterns: ["/a"]
    rate_limit_requests: 10
""",
        """
version: 1
url_rules:
  - id: bad_empty_pats
    name: Empty Patterns on non-missing
    target: path
    match_type: prefix
    patterns: []
""",
    ]
    for bad_yaml in invalid_cases:
        with pytest.raises(ValueError):
            import_yaml(db, bad_yaml)


def test_sync_cache_geo_asn_cidrs_and_expiry_filtering(fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    geoip = fairway_ctx["geoip"]

    geoip.load_from_lines(
        [
            "1.0.0.0\t1.0.0.255\t13335\tAU\tCLOUDFLARENET",
            "203.0.113.0\t203.0.113.255\t64512\tCN\tEXAMPLE-CN",
            "198.51.100.0\t198.51.100.255\t64513\tRU\tEXAMPLE-RU",
        ]
    )

    now = int(time.time())
    with db.fairway_tx() as session:
        session.add(
            URLRule(
                id="rule_geo_active",
                name="Active CN/AS13335 rule",
                target="path",
                match_type="prefix",
                patterns_json=json.dumps(["/admin"]),
                include_countries_json=json.dumps(["CN"]),
                exclude_asns_json=json.dumps(["AS13335"]),
                action="block",
                block_status=404,
                enabled=1,
                expires_at=now + 3600,
            )
        )
        session.add(
            URLRule(
                id="rule_geo_expired",
                name="Expired RU rule",
                target="path",
                match_type="prefix",
                patterns_json=json.dumps(["/expired"]),
                include_countries_json=json.dumps(["RU"]),
                action="block",
                enabled=1,
                expires_at=now - 60,
            )
        )
    cache.mark_rules_dirty()
    snap = cache.get_snapshot()
    payload = json.loads(snap.json_bytes.decode("utf-8"))

    rule_ids = {r["id"] for r in payload["url_rules"]}
    assert "rule_geo_active" in rule_ids
    assert "rule_geo_expired" not in rule_ids

    assert payload["geo_cidrs"] == {"CN": ["203.0.113.0/24"]}
    assert payload["asn_cidrs"] == {"AS13335": ["1.0.0.0/24"]}


def test_maintenance_auto_disables_expired_url_rules(fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    redis_store = fairway_ctx["redis"]
    now = int(time.time())

    with db.fairway_tx() as session:
        session.add(
            URLRule(
                id="rule_temp_expired",
                name="Expired Temp Rule",
                target="path",
                match_type="prefix",
                patterns_json=json.dumps(["/temp"]),
                action="block",
                enabled=1,
                expires_at=now - 10,
            )
        )
        session.add(
            URLRule(
                id="rule_temp_future",
                name="Future Temp Rule",
                target="path",
                match_type="prefix",
                patterns_json=json.dumps(["/future"]),
                action="block",
                enabled=1,
                expires_at=now + 3600,
            )
        )

    res = run_maintenance(db, cache, redis_store, now=now, use_lock=False)
    assert res["expired_rules"] >= 1

    with db.fairway_session() as session:
        assert session.get(URLRule, "rule_temp_expired").enabled == 0
        assert session.get(URLRule, "rule_temp_future").enabled == 1


def test_engine_rule_allow_skips_scenarios_and_block_does_not_ban(fairway_ctx):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    engine = fairway_ctx["engine"]
    now = int(time.time())

    with db.fairway_tx() as session:
        session.add(
            URLRule(
                id="rule_reject_only_404",
                name="Reject-only 404 rule",
                target="path",
                match_type="prefix",
                patterns_json=json.dumps(["/restricted"]),
                action="block",
                block_status=404,
                enabled=1,
            )
        )
    cache.mark_rules_dirty()

    # 25 rule_allow 404 events must skip behavioral scenarios (no 404_probing ban)
    engine.process_batch(
        "edge-1",
        [
            {
                "ts": now + i,
                "ip": "198.51.100.81",
                "host": "app.example.com",
                "method": "GET",
                "path": f"/allowed-missing-{i}",
                "query": "",
                "status": 404,
                "latency_ms": 1,
                "ua": "Mozilla/5.0",
                "rule_id": "rule_some_allow",
                "action": "rule_allow",
                "ref_id": "",
            }
            for i in range(25)
        ],
    )

    # 25 reject-only block events with synthetic 404 status must NOT trigger any Decision
    engine.process_batch(
        "edge-1",
        [
            {
                "ts": now + i,
                "ip": "198.51.100.82",
                "host": "app.example.com",
                "method": "GET",
                "path": f"/restricted/{i}",
                "query": "",
                "status": 404,
                "latency_ms": 1,
                "ua": "Mozilla/5.0",
                "rule_id": "rule_reject_only_404",
                "action": "blocked",
                "ref_id": f"fw-blk-{i}",
            }
            for i in range(25)
        ],
    )

    with db.fairway_session() as session:
        cnt = int(
            session.scalar(
                select(func.count())
                .select_from(Decision)
                .where(Decision.target.in_(["198.51.100.81", "198.51.100.82"]))
            )
            or 0
        )
        assert cnt == 0


def test_ui_create_edit_clone_bulk_and_live_tester_advanced_rules(client, fairway_ctx):
    db = fairway_ctx["db"]
    geoip = fairway_ctx["geoip"]
    geoip.load_from_lines(
        [
            "1.0.0.0\t1.0.0.255\t13335\tAU\tCLOUDFLARENET",
            "203.0.113.0\t203.0.113.255\t64512\tCN\tEXAMPLE-CN",
        ]
    )

    r_page = client.get("/rules")
    assert r_page.status_code == 200
    csrf = _extract_csrf(r_page.get_data(as_text=True))

    # 1. Create advanced rule via Web Console form
    r_create = client.post(
        "/rules/url",
        data={
            "csrf_token": csrf,
            "name": "Geo-block admin except AU",
            "target": "path",
            "match_type": "prefix",
            "patterns": "/admin",
            "include_paths": "/admin",
            "exclude_countries": "AU",
            "include_asns": "64512",
            "include_cidrs": "203.0.113.0/24",
            "action": "block",
            "block_status": "444",
            "rate_limit_requests": "10",
            "rate_limit_window_sec": "60",
            "expires_in_sec": "86400",
        },
        headers={"HX-Request": "true"},
    )
    assert r_create.status_code == 200
    assert b"Geo-block admin except AU" in r_create.data

    with db.fairway_session() as session:
        row = session.scalar(
            select(URLRule).where(URLRule.name == "Geo-block admin except AU")
        )
        assert row is not None
        rule_id = row.id
        assert row.action == "block"
        assert row.block_status == 444
        assert json.loads(row.exclude_countries_json) == ["AU"]
        assert json.loads(row.include_asns_json) == ["AS64512"]
        assert row.rate_limit_requests == 10
        assert row.rate_limit_window_sec == 60
        assert row.expires_at > int(time.time())

    # 2. Render dedicated full-page URL rule builder
    r_modal = client.get(f"/rules/url/{rule_id}")
    assert r_modal.status_code == 200
    assert b"Geo-block admin except AU" in r_modal.data
    assert b"AS64512" in r_modal.data

    # 3. Edit rule to cookie missing + custom 404 status
    r_edit = client.post(
        f"/rules/url/{rule_id}/edit",
        data={
            "csrf_token": csrf,
            "name": "Geo-block admin updated",
            "target": "cookie",
            "header_name": "session",
            "match_type": "missing",
            "patterns": "",
            "include_paths": "/admin",
            "exclude_countries": "AU",
            "action": "block",
            "block_status": "404",
        },
        headers={"HX-Request": "true"},
    )
    assert r_edit.status_code == 200

    # 4. Clone rule preserves advanced fields
    r_clone = client.post(
        f"/rules/url/{rule_id}/clone",
        data={"csrf_token": csrf},
        headers={"HX-Request": "true"},
    )
    assert r_clone.status_code == 200
    with db.fairway_session() as session:
        cloned = session.scalar(
            select(URLRule).where(URLRule.name == "Geo-block admin updated (Copy)")
        )
        assert cloned is not None
        clone_id = cloned.id
        assert cloned.target == "cookie"
        assert cloned.match_type == "missing"
        assert cloned.block_status == 404
        assert json.loads(cloned.exclude_countries_json) == ["AU"]

    # 5. Bulk action supports allow and block
    r_bulk = client.post(
        "/rules/url/bulk-action",
        data={
            "csrf_token": csrf,
            "ids": [clone_id],
            "op": "set_action",
            "rule_action": "allow",
        },
        headers={"HX-Request": "true"},
    )
    assert r_bulk.status_code == 200
    with db.fairway_session() as session:
        assert session.get(URLRule, clone_id).action == "allow"

    # Disable clone so live tester matches the edited rule cleanly
    with db.fairway_tx() as session:
        session.get(URLRule, clone_id).enabled = 0
    fairway_ctx["cache"].mark_rules_dirty()

    # 6. Live Rule Tester evaluates Client IP Geo/ASN, Cookie, Path scoping, and custom status
    r_test_cn = client.post(
        "/partials/rules/test",
        data={
            "csrf_token": csrf,
            "method": "GET",
            "host": "example.com",
            "url": "/admin/settings",
            "client_ip": "203.0.113.5",
            "http_version": "HTTP/1.1",
            "cookie": "",
        },
    )
    assert r_test_cn.status_code == 200
    body_cn = r_test_cn.get_data(as_text=True)
    assert "Geo-block admin updated" in body_cn
    assert "block 404" in body_cn
    assert "CN" in body_cn

    # AU IP is excluded -> does not match rule_ui_geo_admin
    r_test_au = client.post(
        "/partials/rules/test",
        data={
            "csrf_token": csrf,
            "method": "GET",
            "host": "example.com",
            "url": "/admin/settings",
            "client_ip": "1.0.0.1",
            "http_version": "HTTP/1.1",
            "cookie": "",
        },
    )
    assert r_test_au.status_code == 200
    body_au = r_test_au.get_data(as_text=True)
    assert "Geo-block admin updated" not in body_au
    assert "AU" in body_au


def test_access_logs_display_human_readable_reasons_for_rules_decisions_and_blocklists(
    client, fairway_ctx
):
    db = fairway_ctx["db"]
    cache = fairway_ctx["cache"]
    now = int(time.time())

    with db.fairway_tx() as session:
        session.add(
            PowPolicy(
                id="pol_logs_reason_test",
                name="API Shield Policy",
                difficulty=4,
                mode="auto",
                include_hosts_json=json.dumps(["api.example.com"]),
                enabled=1,
            )
        )
        session.add(
            Decision(
                target="198.51.100.201",
                scope="ip",
                action="ban",
                source="scenario",
                scenario="http_404_probing",
                reason="404 Probing",
                offense_count=1,
                created_at=now - 60,
                expires_at=now + 3600,
            )
        )
        session.add(
            Blocklist(
                id="bl_logs_reason_test",
                name="Test Bad Feed",
                kind="http",
                url="https://example.invalid/bad.txt",
                format="cidr",
                action="ban",
                enabled=1,
                refresh_minutes=60,
            )
        )
        session.add(
            BlocklistEntry(
                blocklist_id="bl_logs_reason_test",
                target="203.0.113.0/24",
                scope="cidr",
            )
        )
    cache.mark_blocklists_dirty()
    cache.mark_decisions_dirty()
    cache.mark_pow_dirty()

    with db.logs_tx() as l_session:
        l_session.add_all(
            [
                AccessLog(
                    ts=now,
                    node_id="n1",
                    node_name="edge-1",
                    ip="198.51.100.200",
                    country="AU",
                    host="app.example.com",
                    method="GET",
                    path="/.env",
                    query="",
                    status=403,
                    latency_ms=0,
                    ua="curl/8.0",
                    rule_id="rule_env_probe",
                    action="blocked",
                    ref_id="fw-rule0001",
                ),
                AccessLog(
                    ts=now - 1,
                    node_id="n1",
                    node_name="edge-1",
                    ip="198.51.100.201",
                    country="US",
                    host="app.example.com",
                    method="GET",
                    path="/secret",
                    query="",
                    status=403,
                    latency_ms=0,
                    ua="Mozilla/5.0",
                    rule_id="",
                    action="blocked",
                    ref_id="fw-dec00002",
                ),
                AccessLog(
                    ts=now - 2,
                    node_id="n1",
                    node_name="edge-1",
                    ip="203.0.113.44",
                    country="CN",
                    host="app.example.com",
                    method="GET",
                    path="/",
                    query="",
                    status=403,
                    latency_ms=0,
                    ua="Mozilla/5.0",
                    rule_id="decision_ban",
                    action="blocked",
                    ref_id="fw-bl000003",
                ),
                AccessLog(
                    ts=now - 3,
                    node_id="n1",
                    node_name="edge-1",
                    ip="198.51.100.202",
                    country="AU",
                    host="api.example.com",
                    method="GET",
                    path="/v1/items",
                    query="",
                    status=200,
                    latency_ms=0,
                    ua="Mozilla/5.0",
                    rule_id="pol_logs_reason_test",
                    action="challenge_issued",
                    ref_id="fw-pol00004",
                ),
            ]
        )

    resp = client.get("/partials/logs/table")
    assert resp.status_code == 200
    html_text = resp.get_data(as_text=True)
    # 1. URL Rule name resolved
    assert "URL Rule" in html_text
    assert "rule_env_probe" in html_text
    # 2. Historical empty rule_id resolved to active Scenario Decision
    assert "Scenario" in html_text
    assert "404" in html_text
    # 3. decision_ban IP matched against enabled Blocklist feed
    assert "Blocklist" in html_text
    assert "Test Bad Feed" in html_text
    # 4. Challenge Policy name resolved
    assert "Challenge Policy" in html_text
    assert "API Shield Policy" in html_text
