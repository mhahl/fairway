"""Integration tests for Fairway Central multi-engine (Web + Host/SSH) workflows.

Requires PostgreSQL + Redis test services (see conftest.py).
"""

from __future__ import annotations

import gzip
import json
import re
import time

from sqlalchemy import delete, select, update

from fairway.jobs import run_prune
from fairway.mgmt_api import create_api_token
from fairway.models import AccessLog, Alert, Allowlist, Blocklist, Decision, DecisionChangelog, Node, SecurityEvent


def _admin_headers(db) -> dict[str, str]:
    _, raw_token = create_api_token(db, name="pytest-admin", scopes=["*"])
    return {"Authorization": f"Bearer {raw_token}"}


def _sync_json(res) -> dict:
    raw = res.get_data()
    if (res.headers.get("Content-Encoding") or "").lower() == "gzip":
        raw = gzip.decompress(raw)
    return json.loads(raw.decode("utf-8"))


def _enroll_node(
    client,
    *,
    name: str,
    engine_type: str = "caddy",
    role: str | None = None,
    capabilities: dict | None = None,
    tags: list[str] | None = None,
) -> dict:
    payload = {
        "enroll_token": "enr_test_secret_token",
        "node_name": name,
        "engine_type": engine_type,
        "engine_version": "0.1.0",
    }
    if role is not None:
        payload["role"] = role
    if capabilities is not None:
        payload["capabilities"] = capabilities
    if tags is not None:
        payload["tags"] = tags
    res = client.post("/api/v1/nodes/enroll", json=payload)
    assert res.status_code == 200, res.get_data(as_text=True)
    return res.get_json()


def test_host_enrollment_sync_profiles_and_allow_only_subtraction(app, client):
    db = app.extensions["fairway"]["db"]
    cache = app.extensions["fairway"]["cache"]

    # Enroll both a Web (Caddy) engine and a Linux Host engine
    web_node = _enroll_node(client, name="caddy-edge-1", engine_type="caddy")
    host_node = _enroll_node(
        client,
        name="rhel10-ssh-1",
        engine_type="host",
        capabilities={"collectors": ["sshd"], "enforcer": "firewalld", "enforce_blocklists": True},
    )

    now = int(time.time())
    with db.fairway_tx() as s:
        # Explicit allowlist vs trusted_proxy (e.g. Cloudflare range)
        s.add(Allowlist(cidr="198.51.100.10/32", kind="allow", note="Ops bastion", created_at=now))
        s.add(Allowlist(cidr="173.245.48.0/20", kind="trusted_proxy", note="Cloudflare", created_at=now))

        # Decisions targeting: All engines, Web only, Host only, and one inside trusted_proxy
        s.add(
            Decision(
                target="203.0.113.5",
                scope="ip",
                action="ban",
                source="manual",
                reason="Global ban",
                target_engines_json="[]",
                created_at=now,
                expires_at=now + 3600,
            )
        )
        s.add(
            Decision(
                target="203.0.113.6",
                scope="ip",
                action="ban",
                source="manual",
                reason="Web only ban",
                target_engines_json='["http"]',
                created_at=now,
                expires_at=now + 3600,
            )
        )
        s.add(
            Decision(
                target="203.0.113.7",
                scope="ip",
                action="ban",
                source="manual",
                reason="Host only ban",
                target_engines_json='["host"]',
                created_at=now,
                expires_at=now + 3600,
            )
        )
        # IP inside trusted_proxy CIDR — subtracted for Web, KEPT for Host firewall!
        s.add(
            Decision(
                target="173.245.48.55",
                scope="ip",
                action="ban",
                source="manual",
                reason="Banned CF-range attacker on SSH",
                target_engines_json="[]",
                created_at=now,
                expires_at=now + 3600,
            )
        )
        # IP inside explicit allowlist — subtracted for BOTH Web and Host!
        s.add(
            Decision(
                target="198.51.100.10",
                scope="ip",
                action="ban",
                source="manual",
                reason="Should be masked by allowlist",
                target_engines_json="[]",
                created_at=now,
                expires_at=now + 3600,
            )
        )

    cache.mark_allowlists_dirty()
    cache.mark_decisions_dirty()

    # Web sync (scope=full)
    r_web = client.get("/api/v1/sync", headers={"Authorization": f"Bearer {web_node['api_key']}"})
    assert r_web.status_code == 200
    web_doc = _sync_json(r_web)
    web_ips = set(web_doc["decisions"]["ips"])
    assert "203.0.113.5" in web_ips
    assert "203.0.113.6" in web_ips
    assert "203.0.113.7" not in web_ips
    assert "173.245.48.55" not in web_ips  # subtracted by trusted_proxy on Web
    assert "198.51.100.10" not in web_ips  # subtracted by allow

    # Host sync (scope=decisions&include_blocklists=1)
    r_host = client.get(
        "/api/v1/sync?scope=decisions&include_blocklists=1",
        headers={"Authorization": f"Bearer {host_node['api_key']}"},
    )
    assert r_host.status_code == 200
    host_doc = _sync_json(r_host)
    assert host_doc["profile"] == "host"
    host_ips = set(host_doc["decisions"]["ips"])
    assert "203.0.113.5" in host_ips
    assert "203.0.113.6" not in host_ips
    assert "203.0.113.7" in host_ips
    assert "173.245.48.55" in host_ips  # NOT subtracted by trusted_proxy on Host!
    assert "198.51.100.10" not in host_ips  # subtracted by explicit allow


def test_ssh_events_trigger_cross_engine_ban_and_prune(app, client):
    db = app.extensions["fairway"]["db"]
    host_node = _enroll_node(client, name="ssh-bastion", engine_type="host")

    now = int(time.time())
    # Send 5 failed SSH password events (triggers default seeded `ssh_bruteforce` scenario)
    events = [
        {
            "ts": now + i,
            "engine": "ssh",
            "event_type": "ssh.auth_failed",
            "ip": "203.0.113.99",
            "username": "root",
            "service": "sshd",
            "action": "observed",
            "message": f"Failed password for root from 203.0.113.99 port {50000 + i} ssh2",
            "attributes": {"auth_method": "password"},
        }
        for i in range(6)
    ]
    r_ev = client.post(
        "/api/v1/events",
        headers={"Authorization": f"Bearer {host_node['api_key']}"},
        json={"events": events},
    )
    assert r_ev.status_code == 202

    # Stored in security_events, NOT access_logs
    with db.logs_session() as ls:
        se_rows = ls.execute(select(SecurityEvent).where(SecurityEvent.ip == "203.0.113.99")).scalars().all()
        al_rows = ls.execute(select(AccessLog).where(AccessLog.ip == "203.0.113.99")).scalars().all()
    assert len(se_rows) == 6
    assert len(al_rows) == 0

    # BehavioralEngine created an alert with engine="ssh" and a cross-engine ban decision
    with db.fairway_session() as s:
        alert = s.execute(select(Alert).where(Alert.ip == "203.0.113.99")).scalars().first()
        dec = s.execute(select(Decision).where(Decision.target == "203.0.113.99")).scalars().first()
    assert alert is not None
    assert alert.engine == "ssh"
    assert dec is not None
    assert dec.action == "ban"
    assert json.loads(dec.target_engines_json or "[]") == []

    # Management API endpoints return SSH events & dual verdicts
    hdrs = _admin_headers(db)
    r_se = client.get("/api/v1/security-events?engine=ssh&q=203.0.113.99", headers=hdrs)
    assert r_se.status_code == 200
    assert len(r_se.get_json()["items"]) == 6

    r_chk = client.get("/api/v1/decisions/check?ip=203.0.113.99", headers=hdrs)
    assert r_chk.status_code == 200
    chk_doc = r_chk.get_json()
    assert chk_doc["verdicts"]["http"] == "ban"
    assert chk_doc["verdicts"]["host"] == "ban"

    # Console pages render cleanly (including unified Activity & Detectors views)
    for url in (
        "/",
        "/logs",
        "/logs?source=ssh",
        "/logs?security_only=1",
        "/logs?tab=events",
        "/nodes",
        "/rules",
        "/rules?service=ssh",
        "/rules?tab=scenarios&engine=ssh",
        "/rules/scenarios/new",
        "/decisions",
        "/blocklists",
        "/alerts?engine=ssh",
    ):
        resp = client.get(url)
        assert resp.status_code == 200, f"{url} returned {resp.status_code}"

    # Age security_events and verify run_prune deletes them
    with db.logs_tx() as ls:
        for row in ls.execute(select(SecurityEvent)).scalars().all():
            row.ts = now - (40 * 86400)
    pruned = run_prune(db, app.extensions["fairway"]["redis"])
    assert pruned["security_events_deleted"] >= 6


def test_engine_tags_central_authoritative_and_sync_scoping(app, client):
    db = app.extensions["fairway"]["db"]
    cache = app.extensions["fairway"]["cache"]

    # Enroll host engine with initial seed tag ["bastion"] and untagged web engine
    bastion = _enroll_node(client, name="bastion-01", engine_type="host", tags=["bastion"])
    edge = _enroll_node(client, name="edge-01", engine_type="caddy")

    # Verify Central-authoritative tag ownership: edit tags via Management API, then re-enroll
    hdrs = _admin_headers(db)
    r_put = client.put(
        f"/api/v1/nodes/{bastion['node_id']}/tags",
        json={"tags": ["bastion", "prod"]},
        headers=hdrs,
    )
    assert r_put.status_code == 200
    assert r_put.get_json()["node"]["tags"] == ["bastion", "prod"]

    # Rotate key so bastion-01 re-enrolls with different local tags; Central's tags must persist!
    r_rot = client.post(f"/api/v1/nodes/{bastion['node_id']}/rotate-key", headers=hdrs)
    assert r_rot.status_code == 200
    bastion = _enroll_node(client, name="bastion-01", engine_type="host", tags=["staging"])
    r_list = client.get("/api/v1/nodes?tag=prod", headers=hdrs)
    assert r_list.status_code == 200
    nodes_prod = r_list.get_json()["items"]
    assert any(n["name"] == "bastion-01" and n["tags"] == ["bastion", "prod"] for n in nodes_prod)

    now = int(time.time())
    with db.fairway_tx() as s:
        s.add(
            Decision(
                target="198.51.100.77",
                scope="ip",
                action="ban",
                source="manual",
                reason="Bastion only ban",
                target_engines_json='["bastion"]',
                created_at=now,
                expires_at=now + 3600,
            )
        )
    cache.mark_decisions_dirty()

    r_bastion = client.get(
        "/api/v1/sync?scope=decisions&include_blocklists=1",
        headers={"Authorization": f"Bearer {bastion['api_key']}"},
    )
    assert r_bastion.status_code == 200
    assert "198.51.100.77" in set(_sync_json(r_bastion)["decisions"]["ips"])

    r_edge = client.get("/api/v1/sync", headers={"Authorization": f"Bearer {edge['api_key']}"})
    assert r_edge.status_code == 200
    assert "198.51.100.77" not in set(_sync_json(r_edge)["decisions"]["ips"])


def test_role_isolation_enforcer_and_sensor_enforcement(app, client):
    sensor = _enroll_node(
        client,
        name="log-sensor-01",
        engine_type="host",
        role="sensor",
        capabilities={"collectors": ["sshd"]},
    )
    assert sensor["role"] == "sensor"

    enforcer = _enroll_node(
        client,
        name="nft-enforcer-01",
        engine_type="nftables",
        role="enforcer",
        capabilities={"surface": "host", "sync_mode": "stream"},
    )
    assert enforcer["role"] == "enforcer"

    # Sensor cannot pull enforcement sync or enforcer stream
    r_s_sync = client.get(
        "/api/v1/sync?scope=decisions",
        headers={"Authorization": f"Bearer {sensor['api_key']}"},
    )
    assert r_s_sync.status_code == 403
    assert r_s_sync.get_json()["error"] == "forbidden_for_role"

    r_s_stream = client.get(
        "/api/v1/enforcer/decisions?startup=1",
        headers={"Authorization": f"Bearer {sensor['api_key']}"},
    )
    assert r_s_stream.status_code == 403
    assert r_s_stream.get_json()["error"] == "forbidden_for_role"

    # Sensor CAN fetch its own config and upload events
    r_s_cfg = client.get(
        "/api/v1/nodes/me/config",
        headers={"Authorization": f"Bearer {sensor['api_key']}"},
    )
    assert r_s_cfg.status_code == 200

    # Enforcer cannot upload telemetry events
    r_b_ev = client.post(
        "/api/v1/events",
        headers={"Authorization": f"Bearer {enforcer['api_key']}"},
        json={"events": [{"engine": "ssh", "event_type": "ssh.auth_failed", "ip": "203.0.113.10"}]},
    )
    assert r_b_ev.status_code == 403
    assert r_b_ev.get_json()["error"] == "forbidden_for_role"

    # Enforcer CAN poll the delta stream
    r_b_stream = client.get(
        "/api/v1/enforcer/decisions?startup=1",
        headers={"Authorization": f"Bearer {enforcer['api_key']}"},
    )
    assert r_b_stream.status_code == 200
    assert r_b_stream.get_json()["full_sync"] is True


def test_standalone_enforcer_provisioning_and_delta_stream_lifecycle(app, client):
    db = app.extensions["fairway"]["db"]
    hdrs = _admin_headers(db)

    # 1. Provision static standalone enforcer via Management API
    r_create = client.post(
        "/api/v1/enforcers",
        headers=hdrs,
        json={
            "name": "cf-enforcer-01",
            "engine_type": "cloudflare",
            "surface": "host",
            "sync_mode": "stream",
            "tags": ["edge-cf"],
        },
    )
    assert r_create.status_code == 201, r_create.get_data(as_text=True)
    e_doc = r_create.get_json()
    e_key = e_doc["api_key"]
    assert e_key.startswith("sk_node_")
    assert e_doc["node"]["role"] == "enforcer"
    assert e_doc["node"]["tags"] == ["edge-cf"]
    e_hdrs = {"Authorization": f"Bearer {e_key}"}

    # Also test Console UI unified 2-tab Enroll modal & enforcer key provisioning (nftables & firewalld only)
    nodes_html = client.get("/nodes").get_data(as_text=True)
    csrf_m = re.search(r'<meta name="csrf-token" content="([^"]+)"', nodes_html)
    assert csrf_m is not None
    csrf = csrf_m.group(1)
    assert "Web Edge (fairway-caddy)" in nodes_html
    assert "Linux Host (fairway-agent)" in nodes_html
    assert "Dedicated API key" in nodes_html
    assert "mikrotik" not in nodes_html.lower()
    r_ui = client.post(
        "/nodes/enforcers",
        data={
            "csrf_token": csrf,
            "name": "gw-nft-01",
            "engine_type": "nftables",
            "enforce_blocklists": "true",
            "local_allowlist": "10.0.0.0/8",
            "tags": "prod",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert r_ui.status_code == 200
    assert b"sk_node_" in r_ui.data
    assert b"gw-nft-01" in r_ui.data
    assert b'--backend "nftables"' in r_ui.data
    assert b'--allow "10.0.0.0/8"' in r_ui.data
    assert b"10-nftables.conf" in r_ui.data
    assert b"[enforcer.nftables]" in r_ui.data

    # Non-existent enforcer types are rejected on the Console UI form
    r_ui_bad = client.post(
        "/nodes/enforcers",
        data={
            "csrf_token": csrf,
            "name": "bad-cf-01",
            "engine_type": "cloudflare",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert r_ui_bad.status_code == 400

    # 2. Initial startup sync
    r_start = client.get("/api/v1/enforcer/decisions?startup=1", headers=e_hdrs)
    assert r_start.status_code == 200
    d_start = r_start.get_json()
    assert d_start["full_sync"] is True
    cursor = d_start["cursor"]

    # 3. Create one matching ban and one unrelated-tag ban via Management API
    r_d1 = client.post(
        "/api/v1/decisions",
        headers=hdrs,
        json={"target": "203.0.113.201", "action": "ban", "duration_sec": 3600, "reason": "global ban"},
    )
    assert r_d1.status_code == 201
    dec_id = r_d1.get_json()["decision"]["id"]

    r_d2 = client.post(
        "/api/v1/decisions",
        headers=hdrs,
        json={
            "target": "203.0.113.202",
            "action": "ban",
            "duration_sec": 3600,
            "reason": "other tag ban",
            "target_tags": ["bastion-only"],
        },
    )
    assert r_d2.status_code == 201

    # 4. Incremental delta poll sees only the matching ban
    r_delta1 = client.get(f"/api/v1/enforcer/decisions?since={cursor}", headers=e_hdrs)
    assert r_delta1.status_code == 200
    d1 = r_delta1.get_json()
    assert d1["full_sync"] is False
    new_targets = {item["target"] for item in d1["new"]}
    assert "203.0.113.201" in new_targets
    assert "203.0.113.202" not in new_targets
    assert "203.0.113.201" not in {item["target"] for item in d1["deleted"]}
    cursor2 = d1["cursor"]
    assert cursor2 > cursor

    # 5. Delete decision -> appears in `deleted` delta
    r_del = client.delete(f"/api/v1/decisions/{dec_id}", headers=hdrs)
    assert r_del.status_code == 200

    r_delta2 = client.get(f"/api/v1/enforcer/decisions?since={cursor2}", headers=e_hdrs)
    assert r_delta2.status_code == 200
    d2 = r_delta2.get_json()
    assert d2["full_sync"] is False
    del_targets = {item["target"] for item in d2["deleted"]}
    assert "203.0.113.201" in del_targets

    # 6. Pruned/stale cursor forces full_sync fallback
    with db.fairway_tx() as s:
        s.execute(delete(DecisionChangelog).where(DecisionChangelog.id <= cursor2))
    r_stale = client.get(f"/api/v1/enforcer/decisions?since={cursor}", headers=e_hdrs)
    assert r_stale.status_code == 200
    assert r_stale.get_json()["full_sync"] is True

    # Console nodes & detail pages render cleanly for enforcers
    assert client.get("/nodes?role=enforcer").status_code == 200
    assert client.get(f"/nodes/{e_doc['node']['id']}").status_code == 200
    assert client.get(f"/nodes/{e_doc['node']['id']}?tab=config").status_code == 200


def test_custom_service_mail_distinct_attr_e2e_and_services_discovery(app, client):
    db = app.extensions["fairway"]["db"]
    hdrs = _admin_headers(db)

    # 1. Apply a pure-YAML mail scenario using distinct_attr:recipient & mail.* wildcard
    mail_yaml = """
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: postfix-recipient-probe
spec:
  displayName: Postfix Recipient Probe
  category: mail
  sourceEngines: ["mail"]
  kind: custom
  groupBy: ip
  metric: distinct_attr:recipient
  threshold: 3
  windowSec: 300
  action: ban
  banDurationSec: 3600
  match:
    eventTypes: ["mail.*"]
    services: ["postfix"]
"""
    r_apply = client.post(
        "/api/v1/config/yaml/apply",
        headers=hdrs,
        json={"yaml": mail_yaml, "mode": "merge"},
    )
    assert r_apply.status_code == 200, r_apply.get_data(as_text=True)

    # 2. Enroll a pure sensor and stream 3 mail.auth_failed events with distinct recipients
    sensor = _enroll_node(
        client,
        name="mx-sensor-01",
        engine_type="host",
        role="sensor",
        capabilities={"collectors": ["postfix"]},
    )
    now = int(time.time())
    mail_events = [
        {
            "ts": now + i,
            "engine": "mail",
            "event_type": "mail.auth_failed",
            "ip": "203.0.113.144",
            "service": "postfix",
            "action": "observed",
            "attributes": {"recipient": f"user{i}@example.com"},
        }
        for i in range(3)
    ]
    r_ev = client.post(
        "/api/v1/events",
        headers={"Authorization": f"Bearer {sensor['api_key']}"},
        json={"events": mail_events},
    )
    assert r_ev.status_code == 202

    # 3. Verify mail alert + fleet-wide ban created
    with db.fairway_session() as s:
        alert = s.execute(select(Alert).where(Alert.ip == "203.0.113.144")).scalars().first()
        dec = s.execute(select(Decision).where(Decision.target == "203.0.113.144")).scalars().first()
    assert alert is not None
    assert alert.engine == "mail"
    assert dec is not None
    assert dec.action == "ban"

    # 4. Verify dynamic service discovery API & Console routes
    r_svcs = client.get("/api/v1/services", headers=hdrs)
    assert r_svcs.status_code == 200
    svc_ids = {s["id"] for s in r_svcs.get_json()["items"]}
    assert {"http", "ssh", "mail"}.issubset(svc_ids)

    for url in (
        "/logs?source=mail",
        "/rules?service=mail",
        "/nodes?role=sensor",
        f"/nodes/{sensor['node_id']}",
        "/rules/scenarios/postfix-recipient-probe",
    ):
        resp = client.get(url)
        assert resp.status_code == 200, f"{url} returned {resp.status_code}"


