"""Tests for Fairway Automation REST API (/api/v1/*) and API Token management."""

import re
import time

from fairway.app import create_app
from fairway.config import Config
from fairway.mgmt_api import create_api_token
from fairway.models import AccessLog, Alert, Node


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html_text)
    assert m is not None
    return m.group(1)


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_api_token_auth_scopes_isolation_and_ui_lifecycle(client, fairway_ctx):
    db = fairway_ctx["db"]
    csrf = _extract_csrf(client.get("/settings").get_data(as_text=True))
    ui_hdrs = {"X-CSRF-Token": csrf, "HX-Request": "true"}

    # 1. Unauthenticated and edge-node fwk_* keys are rejected
    assert client.get("/api/v1/status").status_code == 401
    assert client.get("/api/v1/status", headers=_bearer("fwk_edge_node_key")).status_code == 401
    assert client.get("/api/v1/status", headers=_bearer("fwt_nonexistent")).status_code == 401

    # 2. Create full-access token via Web Console Settings UI -> one-time reveal
    r_ui_create = client.post(
        "/settings/tokens",
        data={"name": "ui-automation", "scope_preset": "full", "expires_in_days": "30"},
        headers=ui_hdrs,
    )
    assert r_ui_create.status_code == 200
    ui_html = r_ui_create.get_data(as_text=True)
    m_tok = re.search(r'value="(fwt_[0-9a-f]+)"', ui_html)
    assert m_tok is not None, "Expected one-time plaintext fwt_* token in UI response"
    ui_token = m_tok.group(1)

    # Subsequent GET /settings?tab=tokens never reveals plaintext again
    settings_html = client.get("/settings?tab=tokens").get_data(as_text=True)
    assert "ui-automation" in settings_html
    assert ui_token[:12] in settings_html
    assert ui_token not in settings_html

    # Token authenticates via both Authorization: Bearer and X-API-Key and records last_used_at
    r_me = client.get("/api/v1/me", headers=_bearer(ui_token))
    assert r_me.status_code == 200
    me_tok = r_me.get_json()["token"]
    assert me_tok["name"] == "ui-automation"
    assert me_tok["scopes"] == ["*"]
    assert me_tok["last_used_at"] > 0

    assert client.get("/api/v1/status", headers={"X-API-Key": ui_token}).status_code == 200

    # 3. Read-only token can read & dry-run, blocked on writes (403)
    _, ro_token = create_api_token(db, name="ro-bot", scopes=["read"], created_by="test")
    assert client.get("/api/v1/status", headers=_bearer(ro_token)).status_code == 200
    assert client.get("/api/v1/decisions", headers=_bearer(ro_token)).status_code == 200
    assert client.post(
        "/api/v1/decisions",
        json={"target": "203.0.113.10", "action": "ban", "duration_sec": 3600},
        headers=_bearer(ro_token),
    ).status_code == 403
    assert client.get("/api/v1/tokens", headers=_bearer(ro_token)).status_code == 403

    # 4. Resource-scoped token (decisions:write) can manage decisions, blocked on rules/tokens
    _, dec_token = create_api_token(db, name="soar-ban", scopes=["decisions:write"], created_by="test")
    assert client.post(
        "/api/v1/decisions",
        json={"target": "203.0.113.20", "action": "ban", "duration_sec": 600},
        headers=_bearer(dec_token),
    ).status_code == 201
    assert client.post(
        "/api/v1/rules",
        json={"name": "Blocked Scope", "target": "path", "match_type": "exact", "patterns": ["/x"]},
        headers=_bearer(dec_token),
    ).status_code == 403

    # 5. Expired token is rejected (401)
    _, exp_token = create_api_token(
        db, name="expired-bot", scopes=["*"], expires_at=int(time.time()) - 10, created_by="test"
    )
    r_exp = client.get("/api/v1/status", headers=_bearer(exp_token))
    assert r_exp.status_code == 401
    assert r_exp.get_json()["error"] == "token_expired"

    # 6. Revoking token via UI immediately blocks API access, then delete cleans up
    tok_id = me_tok["id"]
    assert client.post(f"/settings/tokens/{tok_id}/revoke", headers=ui_hdrs).status_code == 200
    r_rev = client.get("/api/v1/me", headers=_bearer(ui_token))
    assert r_rev.status_code == 401
    assert r_rev.get_json()["error"] == "token_revoked"
    assert client.delete(f"/settings/tokens/{tok_id}", headers=ui_hdrs).status_code == 200


def test_mgmt_api_bypasses_oidc_guard_in_production_mode(clean_backend):
    cfg = Config.from_env(
        {
            "database_url": clean_backend["database_url"],
            "logs_database_url": clean_backend["logs_database_url"],
            "redis_url": clean_backend["redis_url"],
            "redis_prefix": clean_backend["redis_prefix"],
            "dev_no_auth": False,
            "disable_background": True,
        }
    )
    app = create_app(cfg, start_background=False)
    app.config["TESTING"] = True
    try:
        db = app.extensions["fairway"]["db"]
        _, tok = create_api_token(db, name="prod-ci", scopes=["*"], created_by="admin")
        c = app.test_client()
        # External IP with valid Bearer fwt_* token succeeds even when OIDC guard is enabled
        r_ok = c.get(
            "/api/v1/status",
            headers=_bearer(tok),
            environ_base={"REMOTE_ADDR": "203.0.113.50"},
        )
        assert r_ok.status_code == 200
        assert r_ok.get_json()["postgres"] == "ok"
    finally:
        ctx = app.extensions["fairway"]
        ctx["notifier"].stop()
        ctx["redis"].close()
        ctx["db"].close_all()


def test_mgmt_api_full_component_crud_and_yaml(client, fairway_ctx):
    db = fairway_ctx["db"]
    _, token = create_api_token(db, name="full-admin", scopes=["*"], created_by="test")
    hdrs = _bearer(token)
    now = int(time.time())

    # 1. Discovery & OpenAPI
    r_status = client.get("/api/v1/status", headers=hdrs)
    assert r_status.status_code == 200
    assert r_status.get_json()["postgres"] == "ok"

    r_oa = client.get("/api/v1/openapi.json", headers=hdrs)
    assert r_oa.status_code == 200
    oa = r_oa.get_json()
    assert oa["openapi"] == "3.1.0"
    assert "/api/v1/decisions" in oa["paths"]
    assert "/api/v1/rules" in oa["paths"]

    # 2. Decisions: create, list, check, bulk extend, delete by target
    r_dec = client.post(
        "/api/v1/decisions",
        json={"target": "198.51.100.42", "action": "ban", "duration_sec": 3600, "reason": "API test"},
        headers=hdrs,
    )
    assert r_dec.status_code == 201
    dec_id = r_dec.get_json()["decision"]["id"]

    r_chk = client.get("/api/v1/decisions/check?ip=198.51.100.42", headers=hdrs)
    assert r_chk.status_code == 200
    assert r_chk.get_json()["effective_action"] == "ban"

    r_bulk = client.post(
        "/api/v1/decisions/bulk",
        json={"op": "extend", "ids": [dec_id], "duration_sec": 7200},
        headers=hdrs,
    )
    assert r_bulk.status_code == 200
    assert r_bulk.get_json()["affected"] == 1

    r_del_t = client.delete("/api/v1/decisions/target?target=198.51.100.42", headers=hdrs)
    assert r_del_t.status_code == 200
    assert r_del_t.get_json()["deleted"] == 1

    # 3. Alerts, Logs & Timeline
    with db.fairway_tx() as session:
        al = Alert(ip="198.51.100.88", scenario="api_test_sc", node_name="edge-api", host="a.example.com", created_at=now)
        session.add(al)
        session.flush()
        alert_id = al.id
    with db.logs_tx() as session:
        session.add(
            AccessLog(
                ts=now,
                node_id="n_api",
                node_name="edge-api",
                ip="198.51.100.88",
                host="a.example.com",
                method="GET",
                path="/probe",
                status=403,
                latency_ms=4,
                action="blocked",
            )
        )
    assert client.get("/api/v1/alerts", headers=hdrs).get_json()["pagination"]["total"] >= 1
    assert client.get(f"/api/v1/alerts/{alert_id}", headers=hdrs).status_code == 200
    assert len(client.get("/api/v1/logs?ip=198.51.100.88", headers=hdrs).get_json()["items"]) >= 1
    assert len(client.get("/api/v1/overview/timeline?range=24h", headers=hdrs).get_json()["buckets"]) == 24

    # 4. URL Rules CRUD + RE2 validation + Live Rule Tester
    r_rule = client.post(
        "/api/v1/rules",
        json={
            "name": "API Trap Rule",
            "category": "custom",
            "target": "path",
            "match_type": "prefix",
            "patterns": ["/api-secret-trap"],
            "action": "instant_ban",
        },
        headers=hdrs,
    )
    assert r_rule.status_code == 201
    rule_id = r_rule.get_json()["rule"]["id"]

    r_rule_patch = client.patch(
        f"/api/v1/rules/{rule_id}", json={"dry_run": True}, headers=hdrs
    )
    assert r_rule_patch.status_code == 200
    assert r_rule_patch.get_json()["rule"]["dry_run"] is True

    r_test = client.post(
        "/api/v1/rules/test",
        json={"method": "GET", "host": "app.example.com", "url": "/api-secret-trap/foo"},
        headers=hdrs,
    )
    assert r_test.status_code == 200
    assert any(m["id"] == rule_id for m in r_test.get_json()["matches"])

    assert client.delete(f"/api/v1/rules/{rule_id}", headers=hdrs).status_code == 200

    # 5. Scenarios CRUD
    r_sc = client.post(
        "/api/v1/scenarios",
        json={
            "name": "API Burst Detector",
            "kind": "404_probing",
            "threshold": 15,
            "window_sec": 60,
        },
        headers=hdrs,
    )
    assert r_sc.status_code == 201
    sc_id = r_sc.get_json()["scenario"]["id"]
    assert client.patch(f"/api/v1/scenarios/{sc_id}", json={"threshold": 25}, headers=hdrs).get_json()["scenario"]["threshold"] == 25
    assert client.delete(f"/api/v1/scenarios/{sc_id}", headers=hdrs).status_code == 200

    # 6. Blocklists CRUD (secret auth_header masked on GET)
    r_bl = client.post(
        "/api/v1/blocklists",
        json={
            "name": "API Custom Feed",
            "kind": "http",
            "url": "https://feeds.example.com/list.txt",
            "format": "lines",
            "auth_header": "Authorization: Bearer supersecret",
        },
        headers=hdrs,
    )
    assert r_bl.status_code == 201
    bl_data = r_bl.get_json()["blocklist"]
    assert bl_data["has_auth"] is True
    assert "auth_header" not in bl_data
    assert client.delete(f"/api/v1/blocklists/{bl_data['id']}", headers=hdrs).status_code == 200

    # 7. Compute Challenge (PoW) Policies CRUD
    r_pow = client.post(
        "/api/v1/pow/policies",
        json={"name": "API PoW Policy", "difficulty": 5, "mode": "interactive", "include_hosts": ["api.example.com"]},
        headers=hdrs,
    )
    assert r_pow.status_code == 201
    pol_id = r_pow.get_json()["policy"]["id"]
    assert client.patch(f"/api/v1/pow/policies/{pol_id}", json={"difficulty": 6}, headers=hdrs).get_json()["policy"]["difficulty"] == 6
    assert client.delete(f"/api/v1/pow/policies/{pol_id}", headers=hdrs).status_code == 200

    # 8. Security Engines (Nodes)
    with db.fairway_tx() as session:
        session.add(
            Node(
                id="node_api_1",
                name="edge-api-1",
                api_key_hash="secret_hash_should_not_leak",
                status="pending",
                created_at=now,
            )
        )
    r_nodes = client.get("/api/v1/nodes", headers=hdrs)
    assert r_nodes.status_code == 200
    assert all("api_key_hash" not in n for n in r_nodes.get_json()["items"])
    assert client.post("/api/v1/nodes/approve-all", headers=hdrs).get_json()["approved"] == 1
    assert client.patch("/api/v1/nodes/node_api_1", json={"status": "revoked"}, headers=hdrs).get_json()["node"]["status"] == "revoked"
    assert client.post("/api/v1/nodes/node_api_1/reset-counters", headers=hdrs).status_code == 200
    assert client.post("/api/v1/nodes/node_api_1/rotate-key", headers=hdrs).status_code == 200
    assert client.delete("/api/v1/nodes/node_api_1", headers=hdrs).status_code == 200

    # 9. Allowlists CRUD
    r_al = client.post(
        "/api/v1/allowlists",
        json={"cidr": "198.51.100.0/24", "kind": "allow", "note": "API allow"},
        headers=hdrs,
    )
    assert r_al.status_code == 201
    al_id = r_al.get_json()["allowlist"]["id"]
    assert client.delete(f"/api/v1/allowlists/{al_id}", headers=hdrs).status_code == 200

    # 10. Declarative YAML export, validate & apply
    r_exp = client.get("/api/v1/config/yaml?scope=rules", headers=hdrs)
    assert r_exp.status_code == 200
    yaml_body = r_exp.get_data(as_text=True)
    r_val = client.post(
        "/api/v1/config/yaml/validate?scope=rules&replace=false",
        data=yaml_body,
        content_type="application/x-yaml",
        headers=hdrs,
    )
    assert r_val.status_code == 200
    assert r_val.get_json()["ok"] is True

    r_app = client.post(
        "/api/v1/config/yaml/apply?scope=rules&replace=false",
        data=yaml_body,
        content_type="application/x-yaml",
        headers=hdrs,
    )
    assert r_app.status_code == 200
    assert r_app.get_json()["applied"] is True

    # 11. Settings (secrets masked) & Cache Rebuild
    r_set = client.get("/api/v1/settings", headers=hdrs)
    assert r_set.status_code == 200
    s_json = r_set.get_json()
    for secret_k in ("enroll_token", "flask_secret_key", "pow_secret", "smtp_password", "telegram_bot_token"):
        assert secret_k not in s_json["settings"]
    assert client.patch("/api/v1/settings", json={"progressive_bans": False}, headers=hdrs).status_code == 200
    assert client.post("/api/v1/cache/rebuild", headers=hdrs).get_json()["rebuilt"] is True

    # 12. API Token CRUD via /api/v1/tokens
    r_t2 = client.post(
        "/api/v1/tokens",
        json={"name": "api-child-token", "scopes": ["read"], "expires_in_days": 7},
        headers=hdrs,
    )
    assert r_t2.status_code == 201
    t2_id = r_t2.get_json()["token"]["id"]
    assert r_t2.get_json()["plaintext_token"].startswith("fwt_")
    assert client.post(f"/api/v1/tokens/{t2_id}/revoke", headers=hdrs).status_code == 200
    assert client.delete(f"/api/v1/tokens/{t2_id}", headers=hdrs).status_code == 200
