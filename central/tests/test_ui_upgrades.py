"""Tests for dedicated Rule/Scenario Builder pages, Logs quick-ignore, Command Palette, and Overview health cards."""

import re
import time

from fairway.api import _hash_key
from fairway.models import AccessLog, Blocklist, Node, Scenario, URLRule
from fairway.node_config import parse_node_config_json


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html_text)
    assert m is not None
    return m.group(1)


def test_dedicated_url_rule_and_scenario_builder_pages(client, fairway_ctx):
    db = fairway_ctx["db"]
    csrf = _extract_csrf(client.get("/rules").get_data(as_text=True))
    hdrs = {"X-CSRF-Token": csrf}

    # 1. New URL Rule Wizard page with prefill query params (as linked from Logs/Alerts)
    r_new = client.get("/rules/url/new?path=/signalexchange.SignalExchange/&host=nb.example.com&method=POST")
    assert r_new.status_code == 200
    html_new = r_new.get_data(as_text=True)
    assert "Quick-Start Templates" in html_new
    assert "/signalexchange.SignalExchange/" in html_new
    assert "nb.example.com" in html_new

    # Create rule from page -> redirects to dedicated edit page
    r_create = client.post(
        "/rules/url",
        data={
            "csrf_token": csrf,
            "source": "page",
            "name": "Builder Test Rule",
            "category": "custom",
            "target": "path",
            "match_type": "prefix",
            "patterns": "/builder-probe",
            "action": "instant_ban",
            "ban_duration_sec": "3600",
        },
        headers=hdrs,
    )
    assert r_create.status_code == 302
    loc = r_create.headers["Location"]
    assert "/rules/url/rule_builder_test_rule_" in loc
    rule_id = loc.split("/rules/url/")[1].split("?")[0]

    # Dedicated edit page renders telemetry & live preview
    r_edit_pg = client.get(f"/rules/url/{rule_id}")
    assert r_edit_pg.status_code == 200
    edit_html = r_edit_pg.get_data(as_text=True)
    assert "Builder Test Rule" in edit_html
    assert "24h Rule Activity" in edit_html

    # Save edit from page
    r_save = client.post(
        f"/rules/url/{rule_id}/edit",
        data={
            "csrf_token": csrf,
            "source": "page",
            "name": "Builder Test Rule Updated",
            "category": "custom",
            "target": "path",
            "match_type": "prefix",
            "patterns": "/builder-probe-v2",
            "action": "block",
            "block_status": "403",
        },
        headers=hdrs,
    )
    assert r_save.status_code == 302
    with db.fairway_session() as session:
        assert session.get(URLRule, rule_id).name == "Builder Test Rule Updated"

    # Delete from page
    r_del = client.post(f"/rules/url/{rule_id}/delete", data={"csrf_token": csrf}, headers=hdrs)
    assert r_del.status_code == 302
    with db.fairway_session() as session:
        assert session.get(URLRule, rule_id) is None

    # 2. Dedicated Scenario Builder page
    r_sc_new = client.get("/rules/scenarios/new")
    assert r_sc_new.status_code == 200
    assert "Create Behavioral Scenario" in r_sc_new.get_data(as_text=True)

    r_sc_create = client.post(
        "/rules/scenarios",
        data={
            "csrf_token": csrf,
            "source": "page",
            "name": "Builder Test Scenario",
            "category": "behavioral",
            "kind": "404_probing",
            "group_by": "ip",
            "metric": "distinct_paths",
            "threshold": "25",
            "window_sec": "60",
            "action": "ban",
            "ban_duration_sec": "3600",
        },
        headers=hdrs,
    )
    assert r_sc_create.status_code == 302
    sc_loc = r_sc_create.headers["Location"]
    sc_id = sc_loc.split("/rules/scenarios/")[1].split("?")[0]
    assert client.get(f"/rules/scenarios/{sc_id}").status_code == 200
    assert client.post(f"/rules/scenarios/{sc_id}/delete", data={"csrf_token": csrf}, headers=hdrs).status_code == 302
    with db.fairway_session() as session:
        assert session.get(Scenario, sc_id) is None


def test_quick_ignore_node_path_command_palette_and_overview_health(client, fairway_ctx):
    db = fairway_ctx["db"]
    now = int(time.time())
    with db.fairway_tx() as session:
        session.add_all(
            [
                Node(
                    id="nd_up_online",
                    name="edge-nb-01",
                    api_key_hash=_hash_key("sk_node_nb_1"),
                    status="active",
                    last_seen=now,
                    synced_config_etag="stale_cfg_etag",
                    created_at=now,
                ),
                Node(
                    id="nd_up_pending",
                    name="edge-pending-01",
                    api_key_hash=_hash_key("sk_node_pend_1"),
                    status="pending",
                    last_seen=now,
                    created_at=now,
                ),
                Node(
                    id="nd_up_offline",
                    name="edge-offline-01",
                    api_key_hash=_hash_key("sk_node_off_1"),
                    status="active",
                    last_seen=now - 600,
                    created_at=now - 3600,
                ),
                Blocklist(
                    id="bl_err_health",
                    name="Broken Threat Feed",
                    kind="http",
                    url="https://example.invalid/feed.txt",
                    enabled=1,
                    last_error="connection refused",
                    created_at=now,
                ),
            ]
        )
    with db.logs_tx() as l_sess:
        l_sess.add(
            AccessLog(
                ts=now - 10,
                node_id="nd_up_online",
                node_name="edge-nb-01",
                ip="198.51.100.77",
                host="nb.example.com",
                method="POST",
                path="/signalexchange.SignalExchange/Connect",
                status=200,
                action="allow",
                rule_id="rule_env_probe",
            )
        )

    csrf = _extract_csrf(client.get("/logs").get_data(as_text=True))
    hdrs = {"X-CSRF-Token": csrf}

    # Logs table renders Create Rule & Ignore Log Path actions
    logs_html = client.get("/partials/logs/table").get_data(as_text=True)
    assert "Create Rule from Path" in logs_html
    assert "Ignore Log Path on edge-nb-01" in logs_html

    # One-click ignore_log_paths & bypass_paths append cleanly
    r_ig = client.post(
        "/nodes/nd_up_online/ignore-path",
        data={"path": "/signalexchange.SignalExchange/Connect", "mode": "ignore_log"},
        headers=hdrs,
    )
    assert r_ig.status_code == 200
    r_bp = client.post(
        "/nodes/nd_up_online/ignore-path",
        data={"path": "/healthz", "mode": "bypass"},
        headers=hdrs,
    )
    assert r_bp.status_code == 200

    with db.fairway_session() as session:
        cfg = parse_node_config_json(session.get(Node, "nd_up_online").config_json)
        assert "/signalexchange.SignalExchange/Connect" in cfg["ignore_log_paths"]
        assert "/healthz" in cfg["bypass_paths"]

    # Command Palette searches engines, rules, IPs, and pages
    r_cmd_ip = client.get("/partials/command-search?q=198.51.100.77")
    assert r_cmd_ip.status_code == 200
    assert "Search Decisions for 198.51.100.77" in r_cmd_ip.get_data(as_text=True)

    r_cmd_node = client.get("/partials/command-search?q=edge-nb-01")
    assert r_cmd_node.status_code == 200
    assert "/nodes/nd_up_online" in r_cmd_node.get_data(as_text=True)

    r_cmd_rule = client.get("/partials/command-search?q=rule_env_probe")
    assert r_cmd_rule.status_code == 200
    assert "/rules/url/rule_env_probe" in r_cmd_rule.get_data(as_text=True)

    # Overview renders actionable health cards and Top Firing Rules
    ov_html = client.get("/").get_data(as_text=True)
    assert "Pending Approval" in ov_html
    assert "Offline Engines" in ov_html
    assert "Config Sync Pending" in ov_html
    assert "Blocklist Sync Errors" in ov_html
    assert "Top Firing Rules" in ov_html
    assert "/rules/url/rule_env_probe" in ov_html
