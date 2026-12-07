"""Tests for built-in vs. custom rule/scenario catalog, grouped view, reset to default, and API origin filters."""

import re

from sqlalchemy import update

from fairway.mgmt_api import create_api_token
from fairway.models import Scenario, URLRule
from fairway.rule_catalog import get_builtin_catalog


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html_text)
    assert m is not None
    return m.group(1)


def test_builtin_catalog_classification_modification_and_reset(client, fairway_ctx):
    db = fairway_ctx["db"]
    seed_dir = fairway_ctx["config"].seed_dir
    catalog = get_builtin_catalog(seed_dir)
    assert "rule_env_probe" in catalog["url_rules"]
    assert "http_404_probing" in catalog["scenarios"]

    # Seed a custom URL rule and a custom Scenario
    with db.fairway_tx() as session:
        session.add(
            URLRule(
                id="rule_my_custom_trap",
                name="My Custom Admin Trap",
                category="custom",
                target="path",
                match_type="prefix",
                patterns_json='["/secret-admin"]',
                action="instant_ban",
                ban_duration_sec=3600,
                enabled=1,
                dry_run=0,
            )
        )
        session.add(
            Scenario(
                id="sc_my_custom_burst",
                name="My Custom Burst",
                category="custom",
                kind="404_probing",
                threshold=15,
                window_sec=60,
                action="ban",
                ban_duration_sec=1800,
                enabled=1,
                dry_run=0,
            )
        )

    # Default grouped view on /rules: Custom section open, Built-in packs collapsed
    html = client.get("/rules").get_data(as_text=True)
    assert 'data-group-key="custom"' in html
    assert "My Custom Admin Trap" in html
    assert "Instant ban (1h) when path starts with /secret-admin" in html
    assert "Built-in Pack" in html

    # Filter origin=custom shows only custom rules
    r_cust = client.get("/partials/rules/content?tab=url_rules&origin=custom")
    assert r_cust.status_code == 200
    c_html = r_cust.get_data(as_text=True)
    assert "My Custom Admin Trap" in c_html
    assert "rule_env_probe" not in c_html

    # Modify a built-in rule -> shows up in origin=modified -> reset restores it
    with db.fairway_tx() as session:
        session.execute(
            update(URLRule).where(URLRule.id == "rule_env_probe").values(dry_run=1)
        )

    r_mod = client.get("/partials/rules/content?tab=url_rules&origin=modified")
    assert r_mod.status_code == 200
    assert "rule_env_probe" in r_mod.get_data(as_text=True)

    csrf = _extract_csrf(client.get("/rules").get_data(as_text=True))
    hdrs = {"X-CSRF-Token": csrf}

    r_reset = client.post("/rules/url/rule_env_probe/reset", headers=hdrs)
    assert r_reset.status_code == 200
    with db.fairway_session() as session:
        assert session.get(URLRule, "rule_env_probe").dry_run == 0

    # Modify a built-in scenario -> reset restores it; bulk scenario disable/enable works
    with db.fairway_tx() as session:
        session.execute(
            update(Scenario).where(Scenario.id == "http_404_probing").values(threshold=99)
        )
    r_sc_mod = client.get("/partials/rules/content?tab=scenarios&origin=modified")
    assert "http_404_probing" in r_sc_mod.get_data(as_text=True)

    r_sc_reset = client.post("/rules/scenarios/http_404_probing/reset", headers=hdrs)
    assert r_sc_reset.status_code == 200
    with db.fairway_session() as session:
        assert session.get(Scenario, "http_404_probing").threshold == 20

    r_bulk_sc = client.post(
        "/rules/scenarios/bulk-action",
        data={"op": "disable", "ids": "sc_my_custom_burst"},
        headers=hdrs,
    )
    assert r_bulk_sc.status_code == 200
    with db.fairway_session() as session:
        assert session.get(Scenario, "sc_my_custom_burst").enabled == 0

    # Automation API exposes origin, pack_label, is_modified, summary & ?origin= filter
    _, api_tok = create_api_token(db, name="rules-origin-test", scopes=["read"])
    api_hdrs = {"Authorization": f"Bearer {api_tok}"}

    r_api_custom = client.get("/api/v1/rules?origin=custom", headers=api_hdrs)
    assert r_api_custom.status_code == 200
    items = r_api_custom.get_json()["items"]
    assert len(items) == 1
    assert items[0]["id"] == "rule_my_custom_trap"
    assert items[0]["origin"] == "custom"
    assert items[0]["summary"]

    r_api_builtin = client.get("/api/v1/rules/rule_env_probe", headers=api_hdrs)
    assert r_api_builtin.status_code == 200
    rule_obj = r_api_builtin.get_json()["rule"]
    assert rule_obj["origin"] == "builtin"
    assert rule_obj["pack_label"] == "Secrets & Recon"
    assert rule_obj["is_modified"] is False
    assert rule_obj["summary"]

    r_api_sc = client.get("/api/v1/scenarios?origin=custom", headers=api_hdrs)
    assert r_api_sc.status_code == 200
    sc_items = r_api_sc.get_json()["items"]
    assert len(sc_items) == 1
    assert sc_items[0]["id"] == "sc_my_custom_burst"
    assert sc_items[0]["origin"] == "custom"
