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
    assert "Quick-start templates" in html_new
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
    assert "24h rule activity" in edit_html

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
    assert "Create behavioral scenario" in r_sc_new.get_data(as_text=True)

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
    assert "Create rule from path" in logs_html
    assert "Ignore log path on edge-nb-01" in logs_html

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
    assert "Pending approval" in ov_html
    assert "Offline engines" in ov_html
    assert "Config sync pending" in ov_html
    assert "Blocklist sync errors" in ov_html
    assert "Top firing rules" in ov_html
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
    assert human_action("instant_ban") == "Instant ban"
    assert human_action("block_and_count") == "Block & ban"
    assert human_action("challenge") == "PoW challenge"
    assert human_action("challenge_issued") == "Challenge sent"
    assert human_action("rule_allow") == "Allowed by rule"
    assert human_action("dry_run_rule") == "Dry-run match"

    # 1. Global shell: unified search trigger, styled confirm modal, ETag in tooltip, page subtitles
    rules_html = client.get("/rules").get_data(as_text=True)
    assert "Search IPs, rules, engines, or jump" in rules_html
    assert 'id="fairway-confirm-modal"' in rules_html
    assert "htmx:confirm" in rules_html
    assert "Active Fleet Sync ETag:" in rules_html
    assert "Automatic URL/header edge rules and multi-request behavioral detectors" in rules_html

    # 2. /rules 3-tab layout, header Test Request toggle, Filters popover, read-only Action pills
    assert "URL rules" in rules_html
    assert "Scenarios" in rules_html
    assert "YAML editor" in rules_html
    assert "Test request" in rules_html
    assert "Filter &amp; sort" in rules_html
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
    assert "Challenge sent" in logs_table
    assert 'title="Raw action: challenge_issued"' in logs_table
    assert "Create policy" in logs_table
    assert "Tune / reduce noise" in logs_table

    # 5. Blocklists uses consistent tabs-border + page subtitle
    bl_html = client.get("/blocklists").get_data(as_text=True)
    assert "Threat feeds" in bl_html
    assert "YAML editor" in bl_html
    assert "Managed threat feeds, GeoIP/ASN lists, and custom HTTP blocklists" in bl_html


def test_enterprise_ux_audit_remediations(client, fairway_ctx):
    """Regression checks for enterprise UX, WCAG 2.1 AA, and daisyUI v5 remediation."""
    import pathlib
    import re

    from sqlalchemy import select
    from fairway.models import Decision, Node, Scenario

    templates_dir = pathlib.Path(__file__).resolve().parents[1] / "fairway" / "templates"
    for tpl in templates_dir.rglob("*.html"):
        text = tpl.read_text(encoding="utf-8")
        assert "confirm(" not in text, f"Native confirm() found in {tpl.name}"
        assert "cdn.jsdelivr.net" not in text and "unpkg.com" not in text

    # 1. Base shell: CodeMirror/contenteditable shortcut guard, native <dialog>, Lucide icons, HTMX error handler
    root_html = client.get("/").get_data(as_text=True)
    assert "active.isContentEditable" in root_html
    assert ".cm-editor" in root_html
    assert '<dialog' in root_html
    assert 'id="fairway-cmd-modal"' in root_html
    assert 'id="fairway-confirm-modal"' in root_html
    assert "vendor/icons.min.js" in root_html
    assert 'data-lucide="' in root_html
    assert "htmx:responseError" in root_html
    assert "data-confirm" in root_html
    assert len(re.findall(r"<h1\b", root_html)) == 1

    # 2. Single <h1> on detail & builder pages (topbar uses <span>, <main> owns <h1>)
    db = fairway_ctx["db"]
    with db.fairway_tx() as session:
        now_ts = int(time.time())
        session.add(
            Node(
                id="nd_ux_h1",
                name="edge-ux-01",
                api_key_hash="test-hash-ux",
                status="approved",
                last_seen=now_ts,
                created_at=now_ts,
            )
        )
        session.add(
            Decision(
                target="198.51.100.77",
                scope="ip",
                action="ban",
                source="manual",
                reason="ux test",
                created_at=now_ts,
                expires_at=now_ts + 3600,
            )
        )

    for url in ("/nodes/nd_ux_h1", "/rules/url/new", "/rules/scenarios/new"):
        html = client.get(url).get_data(as_text=True)
        assert len(re.findall(r"<h1\b", html)) == 1, f"Expected single <h1> on {url}"

    # 3. Legacy modal routes removed
    assert client.get("/partials/rules/scenarios/new").status_code == 404
    assert client.get("/partials/rules/scenarios/nonexistent/edit").status_code == 404
    assert client.get("/partials/rules/url/nonexistent/edit").status_code == 404

    # 4. Scenario full-page builder parity (advanced matchers, Geo/ASN/CIDR, Auto-Expire)
    sc_new_html = client.get("/rules/scenarios/new").get_data(as_text=True)
    for field in ("match_query_regex", "include_countries", "include_asns", "include_cidrs", "expires_in_sec"):
        assert f'name="{field}"' in sc_new_html

    csrf = _extract_csrf(sc_new_html)
    resp = client.post(
        "/rules/scenarios",
        data={
            "csrf_token": csrf,
            "source": "page",
            "name": "Parity Scenario",
            "category": "behavioral",
            "kind": "404_probing",
            "group_by": "ip",
            "metric": "count",
            "action": "ban",
            "threshold": "10",
            "window_sec": "60",
            "ban_duration_sec": "3600",
            "match_query_regex": "token=bad",
            "include_countries": "RU, CN",
            "expires_in_sec": "7200",
        },
        headers={"X-CSRF-Token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code in (302, 303)
    with db.fairway_session() as session:
        sc_row = session.scalar(select(Scenario).where(Scenario.name == "Parity Scenario"))
        assert sc_row is not None
        assert "token=bad" in (sc_row.match_json or "")
        assert "RU" in (sc_row.include_countries_json or "")
        assert int(sc_row.expires_at or 0) > now_ts

    # 5. Native <dialog> modals on HTMX partials and static pages
    for partial_url in (
        "/partials/blocklists/new",
        "/partials/blocklists/catalog",
        "/partials/pow/policies/new",
        "/partials/rules/presets",
    ):
        phtml = client.get(partial_url).get_data(as_text=True)
        assert "<dialog" in phtml and 'class="modal"' in phtml, f"Missing native dialog in {partial_url}"

    # 6. Single-row Decision Revoke has hx-confirm; PoW YAML Editor tab inside tabs-border; Settings labels
    dec_html = client.get("/partials/decisions/table").get_data(as_text=True)
    assert "hx-confirm=" in dec_html

    pow_html = client.get("/pow").get_data(as_text=True)
    assert "YAML editor" in pow_html
    assert 'aria-selected="' in pow_html

    settings_notif = client.get("/settings?tab=notifications").get_data(as_text=True)
    assert 'for="smtp-host"' in settings_notif
    assert 'for="telegram-chat-id"' in settings_notif

    settings_gen = client.get("/settings?tab=general").get_data(as_text=True)
    assert 'data-confirm="' in settings_gen

    # 7. Sigaint Design System v3.0 compliance regression checks
    assert 'data-theme="sigaint-dark"' in root_html
    assert "sg-heading" in root_html
    assert "sg-subbrand" in root_html
    assert "stroke-[1.5]" in root_html
    assert "backdrop-blur" not in root_html
    assert "&#9654;" not in root_html

    static_dir = pathlib.Path(__file__).resolve().parents[1] / "fairway" / "static"
    for font_file in (
        "inter-latin-wght-normal.woff2",
        "plus-jakarta-sans-latin-wght-normal.woff2",
        "jetbrains-mono-latin-wght-normal.woff2",
    ):
        assert (static_dir / "fonts" / font_file).is_file(), f"Missing self-hosted font {font_file}"

    for tpl in templates_dir.rglob("*.html"):
        text = tpl.read_text(encoding="utf-8")
        assert "backdrop-blur" not in text, f"backdrop-blur found in {tpl.name}"
        assert "stroke-[1.75]" not in text, f"Legacy 1.75px icon stroke found in {tpl.name}"
        assert "&#9654;" not in text, f"Raw triangle entity found in {tpl.name}"
        assert "rounded-2xl" not in text, f"Oversized rounded-2xl found in {tpl.name}"
        assert not re.search(r"card card-border[^\n>]*bg-base-200", text), f"Inverted card bg-base-200 found in {tpl.name}"
        assert not re.search(r"modal-box[^\n>]*bg-base-200", text), f"Inverted modal-box bg-base-200 found in {tpl.name}"

    # True Primer Surface Elevation tokens in canonical sigaint-daisyui-plugin.css
    plugin_css = (static_dir / "sigaint-daisyui-plugin.css").read_text(encoding="utf-8")
    assert "--color-base-100: #131920;" in plugin_css
    assert "--color-base-200: #0B0F14;" in plugin_css
    assert "--color-base-100: #0C1117;" in plugin_css
    assert "--color-base-200: #030508;" in plugin_css
    assert "--root-bg: var(--color-base-200);" in plugin_css
    assert "--sg-surface-header: #1C242E;" in plugin_css
    assert "--sg-surface-header: #FAFBFD;" in plugin_css
    assert "--menu-active-bg:" in plugin_css


def test_sigaint_v3_primer_design_compliance(client, fairway_ctx):
    """Regression checks for Sigaint Design System v3.0 Primer alignment."""
    import pathlib

    from fairway.ui import fmt_compact, fmt_utc

    # 1. Timestamp and compact KPI filters
    assert fmt_utc(0) == "-"
    assert fmt_utc(1700000000) == "2023-11-14T22:13:20Z"
    assert fmt_compact(1_240_000) == "1.24M"
    assert fmt_compact(18_400) == "18.4K"
    assert fmt_compact(8_419) == "8,419"
    assert fmt_compact(0) == "0"

    # 2. Single <h1> inside Primer PageHeader across every console route
    for url in (
        "/",
        "/alerts",
        "/logs",
        "/decisions",
        "/blocklists",
        "/rules",
        "/pow",
        "/nodes",
        "/settings",
    ):
        html = client.get(url).get_data(as_text=True)
        assert len(re.findall(r"<h1\b", html)) == 1, f"Expected single <h1> on {url}"

    # 3. Critical error banner, Corvus-style side-nav shell (no desktop sticky header / max-w cap), & 4-theme selector
    root_html = client.get("/").get_data(as_text=True)
    assert 'id="fairway-system-error-banner"' in root_html
    assert "showsystemerror" in root_html
    assert "htmx:sendError" in root_html
    assert "sg-subbrand-divider" in root_html
    assert 'id="app-sidenav"' in root_html
    assert 'data-density="compact"' in root_html
    assert "px-4 sm:px-6 lg:px-8" in root_html
    assert "max-w-7xl" not in root_html
    assert "max-w-5xl" not in root_html

    settings_html = client.get("/settings?tab=general").get_data(as_text=True)
    assert "max-w-5xl" in settings_html
    for theme_id in ("sigaint-dark", "sigaint-light", "sigaint-dark-hc", "sigaint-light-hc"):
        assert f"'{theme_id}'" in settings_html, f"Missing theme option {theme_id} on Settings"

    # 4. Template & JS static invariants: zero hardcoded hex, zero sub-12px text, zero <16px icons
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    templates_dir = repo_root / "central" / "fairway" / "templates"
    hex_re = re.compile(r"#[0-9a-fA-F]{3,6}\b")

    yaml_editor_js = (repo_root / "central" / "fairway" / "static" / "yaml_editor.js").read_text(encoding="utf-8")
    assert not hex_re.search(yaml_editor_js), "Hardcoded hex literal found in yaml_editor.js"

    overview_tpl = (templates_dir / "overview.html").read_text(encoding="utf-8")
    assert not hex_re.search(overview_tpl), "Hardcoded hex literal found in overview.html"

    for tpl in templates_dir.rglob("*.html"):
        text = tpl.read_text(encoding="utf-8")
        assert "tab-active text-primary" not in text, f"tab-active text-primary found in {tpl.name}"
        assert "text-[10px]" not in text, f"Sub-12px text-[10px] found in {tpl.name}"
        assert "text-[11px]" not in text, f"Sub-12px text-[11px] found in {tpl.name}"
        assert "w-3 h-3" not in text, f"Sub-16px w-3 h-3 icon found in {tpl.name}"
        assert "w-3.5 h-3.5" not in text, f"Sub-16px w-3.5 h-3.5 icon found in {tpl.name}"
        assert "lg:top-20" not in text, f"Stale lg:top-20 offset found in {tpl.name}"

    # 5. Caddy edge interstitials remain OS-adaptive with font-sans & monochrome F-mark
    for edge_file in ("blockpage.html", "powpage.html"):
        edge_text = (repo_root / "caddy" / edge_file).read_text(encoding="utf-8")
        assert "font-sans" in edge_text, f"Missing font-sans in caddy/{edge_file}"
        assert "currentColor" in edge_text, f"Missing monochrome F-mark in caddy/{edge_file}"
        assert "data-theme=" not in edge_text, f"Hardcoded data-theme found in caddy/{edge_file}"



