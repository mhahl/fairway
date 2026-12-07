"""Tests for Central-managed Security Engine config, Fleet Defaults, Details page, Wire API, REST API & YAML."""

import time

import pytest
from fairway.api import _hash_key
from fairway.mgmt_api import create_api_token
from fairway.models import Node
from fairway.node_config import (
    compute_config_etag,
    normalize_node_config,
    resolve_effective_node_config,
)
from fairway.yaml_io import export_engine_configs_yaml, import_yaml, validate_yaml_diff


def _csrf_headers(client):
    r = client.get("/settings")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    marker = 'name="csrf_token" value="'
    idx = html.find(marker)
    assert idx != -1
    start = idx + len(marker)
    end = html.find('"', start)
    token = html[start:end]
    return {"X-CSRF-Token": token}, token


def _seed_node(db, node_id="nd_cfg_1", name="edge-cfg-01", raw_key="sk_node_cfg_test_key"):
    now = int(time.time())
    with db.fairway_tx() as session:
        session.add(
            Node(
                id=node_id,
                name=name,
                api_key_hash=_hash_key(raw_key),
                status="active",
                caddy_version="2.11.0",
                plugin_version="0.1.0",
                last_seen=now,
                created_at=now,
            )
        )
    return raw_key


def test_node_config_validation_merge_and_replace():
    fleet = normalize_node_config(
        {
            "dry_run": False,
            "block_mode": "plain",
            "block_status": 429,
            "bypass_paths": ["/healthz", "metrics"],
            "ignore_log_paths": ["/api/ping"],
            "bypass_hosts": ["Internal.Example.COM."],
            "allow_log_sample_rate": 0.5,
            "event_batch_max": 500,
        },
        is_fleet=True,
    )
    assert fleet["bypass_paths"] == ["/healthz", "/metrics"]
    assert fleet["bypass_hosts"] == ["internal.example.com"]

    node_merge = normalize_node_config(
        {
            "dry_run": True,
            "bypass_paths": ["/webhooks/*", "/healthz"],
            "ignore_log_paths": ["/live/*"],
        },
        is_fleet=False,
    )
    eff_merge = resolve_effective_node_config(fleet, node_merge)
    assert eff_merge["dry_run"] is True
    assert eff_merge["block_mode"] == "plain"
    assert eff_merge["block_status"] == 429
    assert eff_merge["bypass_paths"] == ["/healthz", "/metrics", "/webhooks/*"]
    assert eff_merge["ignore_log_paths"] == ["/api/ping", "/live/*"]
    assert eff_merge["bypass_hosts"] == ["internal.example.com"]

    node_replace = normalize_node_config(
        {
            "replace_fleet_lists": True,
            "bypass_paths": ["/only-this"],
        },
        is_fleet=False,
    )
    eff_replace = resolve_effective_node_config(fleet, node_replace)
    assert eff_replace["bypass_paths"] == ["/only-this"]
    assert "ignore_log_paths" not in eff_replace
    assert "bypass_hosts" not in eff_replace
    assert "replace_fleet_lists" not in eff_replace

    assert compute_config_etag(eff_merge) != compute_config_etag(eff_replace)

    with pytest.raises(ValueError):
        normalize_node_config({"block_status": 200})
    with pytest.raises(ValueError):
        normalize_node_config({"allow_log_sample_rate": 1.5})
    with pytest.raises(ValueError):
        normalize_node_config({"event_batch_max": 2000})


def test_wire_sync_config_etag_and_me_config_endpoint(app_ctx):
    app = app_ctx["app"]
    db = app_ctx["db"]
    client = app.test_client()
    raw_key = _seed_node(db)
    node_hdrs = {"Authorization": f"Bearer {raw_key}"}

    # Initial sync returns X-Fairway-Config-ETag for empty config
    r_sync1 = client.get("/api/v1/sync", headers=node_hdrs)
    assert r_sync1.status_code == 200
    cfg_etag_1 = r_sync1.headers.get("X-Fairway-Config-ETag", "").strip('"')
    assert len(cfg_etag_1) == 16
    ruleset_etag = r_sync1.headers.get("ETag", "").strip('"')

    # Fetch /api/v1/nodes/me/config
    r_cfg1 = client.get("/api/v1/nodes/me/config", headers=node_hdrs)
    assert r_cfg1.status_code == 200
    assert r_cfg1.get_json()["config_etag"] == cfg_etag_1
    assert r_cfg1.get_json()["config"] == {}

    # Conditional 304 on /api/v1/nodes/me/config
    r_cfg_304 = client.get(
        "/api/v1/nodes/me/config",
        headers={**node_hdrs, "If-None-Match": f'"{cfg_etag_1}"'},
    )
    assert r_cfg_304.status_code == 304

    # Update via Web UI: Fleet Defaults + Per-Engine Config
    hdrs, csrf = _csrf_headers(client)
    r_fleet = client.post(
        "/settings/engine-defaults",
        data={
            "csrf_token": csrf,
            "action": "save",
            "bypass_paths": "/healthz\n/metrics",
            "log_static_assets": "false",
        },
        headers=hdrs,
    )
    assert r_fleet.status_code == 302

    r_node_cfg = client.post(
        "/nodes/nd_cfg_1/config",
        data={
            "csrf_token": csrf,
            "description": "Primary EU Edge",
            "dry_run": "true",
            "bypass_paths": "/webhooks/*",
            "ignore_log_paths": "/api/ping",
            "allow_log_sample_rate": "25",
            "event_batch_max": "500",
        },
        headers=hdrs,
    )
    assert r_node_cfg.status_code == 302

    # Next /api/v1/sync (even 304 for ruleset) reports new X-Fairway-Config-ETag
    r_sync2 = client.get(
        "/api/v1/sync",
        headers={
            **node_hdrs,
            "If-None-Match": f'"{ruleset_etag}"',
            "X-Fairway-Config-ETag": cfg_etag_1,
        },
    )
    assert r_sync2.status_code == 304
    cfg_etag_2 = r_sync2.headers.get("X-Fairway-Config-ETag", "").strip('"')
    assert cfg_etag_2 != cfg_etag_1

    # Fetch updated config
    r_cfg2 = client.get("/api/v1/nodes/me/config", headers=node_hdrs)
    assert r_cfg2.status_code == 200
    body = r_cfg2.get_json()
    assert body["config_etag"] == cfg_etag_2
    assert body["config"]["dry_run"] is True
    assert body["config"]["log_static_assets"] is False
    assert body["config"]["bypass_paths"] == ["/healthz", "/metrics", "/webhooks/*"]
    assert body["config"]["ignore_log_paths"] == ["/api/ping"]
    assert body["config"]["allow_log_sample_rate"] == 0.25
    assert body["config"]["event_batch_max"] == 500

    # Sync reporting new cfg_etag_2 marks config as synced on /nodes/nd_cfg_1
    r_sync3 = client.get(
        "/api/v1/sync",
        headers={
            **node_hdrs,
            "If-None-Match": f'"{ruleset_etag}"',
            "X-Fairway-Config-ETag": cfg_etag_2,
        },
    )
    assert r_sync3.status_code == 304

    r_page = client.get("/nodes/nd_cfg_1?tab=config")
    assert r_page.status_code == 200
    html = r_page.get_data(as_text=True)
    assert "Config: Synced" in html
    assert "Primary EU Edge" in html
    assert "/webhooks/*" in html

    # Reset per-engine overrides
    r_reset = client.post(
        "/nodes/nd_cfg_1/config/reset",
        data={"csrf_token": csrf},
        headers=hdrs,
    )
    assert r_reset.status_code == 302


def test_mgmt_api_and_yaml_engine_configs(app_ctx):
    app = app_ctx["app"]
    db = app_ctx["db"]
    client = app.test_client()
    _seed_node(db, node_id="nd_yaml_1", name="edge-yaml-01", raw_key="sk_node_yaml_1")

    _, api_tok = create_api_token(db, name="engine-cfg-api", scopes=["*"])
    hdrs = {"Authorization": f"Bearer {api_tok}"}

    # Update fleet_engine_config via PATCH /api/v1/settings
    r_set = client.patch(
        "/api/v1/settings",
        json={"fleet_engine_config": {"bypass_paths": ["/healthz"], "flush_interval_sec": 3}},
        headers=hdrs,
    )
    assert r_set.status_code == 200
    assert client.get("/api/v1/settings", headers=hdrs).get_json()["fleet_engine_config"]["bypass_paths"] == ["/healthz"]

    # Update per-node config via PUT /api/v1/nodes/<id>/config and PATCH /api/v1/nodes/<id>
    r_put = client.put(
        "/api/v1/nodes/nd_yaml_1/config",
        json={"ignore_log_paths": ["/api/heartbeat"], "block_status": 451},
        headers=hdrs,
    )
    assert r_put.status_code == 200
    n_json = r_put.get_json()["node"]
    assert n_json["config"]["block_status"] == 451
    assert n_json["effective_config"]["bypass_paths"] == ["/healthz"]
    assert n_json["effective_config"]["ignore_log_paths"] == ["/api/heartbeat"]

    r_patch = client.patch(
        "/api/v1/nodes/nd_yaml_1",
        json={"description": "DMZ Edge"},
        headers=hdrs,
    )
    assert r_patch.status_code == 200
    assert r_patch.get_json()["node"]["description"] == "DMZ Edge"

    # Export, validate & apply YAML scope=nodes
    r_exp = client.get("/api/v1/config/yaml?scope=nodes", headers=hdrs)
    assert r_exp.status_code == 200
    yaml_text = r_exp.get_data(as_text=True)
    assert "FairwayEngineConfig" in yaml_text
    assert "edge-yaml-01" in yaml_text

    diff = validate_yaml_diff(db, yaml_text, replace=False, sections={"engine_configs"})
    assert diff["engine_configs"]["fleet_updated"] is True
    assert diff["engine_configs"]["matched_nodes"] == 1

    counts = import_yaml(db, yaml_text, replace=False, sections={"engine_configs"})
    assert counts["engine_configs"] == 2
    assert "FairwayEngineConfig" in export_engine_configs_yaml(db)
