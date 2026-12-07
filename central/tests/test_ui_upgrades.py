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


def test_ui_simplification_and_clarity_pass(client, fairway_ctx):
    """Covers the UI Simplification & Clarity Pass:
    1. Unified topbar search trigger, ETag tooltip, styled htmx:confirm modal, and page subtitles
    2. 3-tab /rules layout, Filters popover, Test Request toggle, read-only Action pills, summary Scenario cards
    3. Human-readable action labels & duration preset chips in Rule/Scenario builders
    4. Plain-English Access Log diagnosis banner & grouped Create Policy / Reduce Noise actions
    5. Consistent Blocklists tabs
    """
    from fairway.ui import human_action

    # human_action filter maps raw enums cleanly
    assert human_action("instant_ban") == "Instant Ban"
    assert human_action("block_and_count") == "Block & Ban"
    assert human_action("challenge") == "PoW Challenge"
    assert human_action("challenge_issued") == "Challenge Sent"
    assert human_action("rule_allow") == "Allowed by Rule"
    assert human_action("dry_run_rule") == "Dry-Run Match"

    # 1. Global shell: unified search trigger, styled confirm modal, ETag in tooltip, page subtitles
    rules_html = client.get("/rules").get_data(as_text=True)
    assert "Search IPs, rules, engines, or jump" in rules_html
    assert 'id="fairway-confirm-modal"' in rules_html
    assert "htmx:confirm" in rules_html
    assert "Active Fleet Sync ETag:" in rules_html
    assert "Automatic URL/header edge rules and multi-request behavioral detectors" in rules_html

    # 2. /rules 3-tab layout, header Test Request toggle, Filters popover, read-only Action pills
    assert "URL Rules" in rules_html
    assert "Scenarios" in rules_html
    assert "YAML Editor" in rules_html
    assert "Test Request" in rules_html
    assert "Filter &amp; Sort" in rules_html
    # Dead legacy inline addRuleModal must be gone
    assert 'x-show="addRuleModal"' not in rules_html
    # Inline action <select> must be replaced with read-only human-readable Action pills
    assert 'name="action"\n      aria-label="Action for' not in rules_html
    assert 'title="Raw action:' in rules_html

    # Summary-only Scenario cards (no embedded threshold/window/ban <form> inputs)
    sc_html = client.get("/rules?tab=scenarios").get_data(as_text=True)
    assert 'id="sc-threshold-' not in sc_html
    assert 'title="Raw action:' in sc_html
    assert "/rules/scenarios/" in sc_html

    # 3. Rule & Scenario builders carry valid x-data (no broken JSON attr quoting),
    #    4-step wizard stepper, valid enum values, duration preset chips, and YAML IDs
    new_url_html = client.get("/rules/url/new").get_data(as_text=True)
    assert 'x-data="urlRuleBuilder()"' in new_url_html
    assert "const __fairwayUrlRuleInit =" in new_url_html
    assert 'aria-label="Rule wizard steps"' in new_url_html
    assert 'value="contains_ci"' in new_url_html
    assert 'value="contains"' not in new_url_html
    for chip in ("15m", "1h", "4h", "24h", "7d", "30s", "5m"):
        assert f">{chip}</button>" in new_url_html
    assert 'id="add-rule-yaml-text"' in new_url_html

    new_sc_html = client.get("/rules/scenarios/new").get_data(as_text=True)
    assert 'x-data="scenarioBuilder()"' in new_sc_html
    assert "const __fairwayScenarioInit =" in new_sc_html
    assert 'aria-label="Scenario wizard steps"' in new_sc_html
    assert 'value="subnet"' in new_sc_html
    assert 'value="ip_host"' in new_sc_html
    assert 'value="subnet24"' not in new_sc_html
    assert 'value="host_ip"' not in new_sc_html
    for chip in ("30s", "1m", "5m", "15m", "1h", "4h", "24h", "7d"):
        assert f">{chip}</button>" in new_sc_html
    assert 'id="add-scenario-yaml-text"' in new_sc_html

    # 4. Access Logs: human-readable action badges, plain-English diagnosis banner, grouped actions
    db = fairway_ctx["db"]
    now = int(time.time())
    with db.logs_tx() as l_sess:
        l_sess.add_all(
            [
                AccessLog(
                    ts=now - 5,
                    node_id="nd_diag",
                    node_name="edge-diag-01",
                    ip="203.0.113.88",
                    host="app.example.com",
                    method="GET",
                    path="/.env",
                    status=403,
                    action="blocked",
                    rule_id="rule_env_probe",
                ),
                AccessLog(
                    ts=now - 4,
                    node_id="nd_diag",
                    node_name="edge-diag-01",
                    ip="203.0.113.89",
                    host="app.example.com",
                    method="GET",
                    path="/pricing",
                    status=403,
                    action="challenge_issued",
                ),
            ]
        )

    logs_table = client.get("/partials/logs/table").get_data(as_text=True)
    assert "data-log-diagnosis" in logs_table
    assert "Challenge Sent" in logs_table
    assert 'title="Raw action: challenge_issued"' in logs_table
    assert "Create Policy" in logs_table
    assert "Tune / Reduce Noise" in logs_table

    # 5. Blocklists uses consistent tabs-border + page subtitle
    bl_html = client.get("/blocklists").get_data(as_text=True)
    assert "Threat Feeds" in bl_html
    assert "YAML Editor" in bl_html
    assert "Managed threat feeds, GeoIP/ASN lists, and custom HTTP blocklists" in bl_html

