"""Tests for CrowdSec-style Web Console UI, OIDC auth guard, CSRF, and zero-CDN invariant."""

import re
import time

from fairway.app import create_app
from fairway.config import Config


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html_text)
    assert m is not None, "CSRF meta tag not found in HTML"
    return m.group(1)


def test_oidc_auth_guard_rejects_spoofed_and_external_requests(tmp_data_dir):
    cfg = Config.from_env(
        {
            "data_dir": tmp_data_dir,
            "dev_no_auth": False,
            "disable_background": True,
        }
    )
    app = create_app(cfg, start_background=False)
    app.config["TESTING"] = True
    try:
        client = app.test_client()

        # Non-loopback client attempting to spoof X-Forwarded-User -> 401
        r_ext = client.get(
            "/",
            headers={"X-Forwarded-User": "attacker@evil.com"},
            environ_base={"REMOTE_ADDR": "203.0.113.5"},
        )
        assert r_ext.status_code == 401

        # Loopback without OIDC headers -> 401
        r_no_hdr = client.get("/", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        assert r_no_hdr.status_code == 401

        # Loopback WITH X-Forwarded-Email -> 200
        r_ok = client.get(
            "/",
            headers={"X-Forwarded-Email": "admin@example.com"},
            environ_base={"REMOTE_ADDR": "127.0.0.1"},
        )
        assert r_ok.status_code == 200
        assert b"admin@example.com" in r_ok.data

        # /healthz bypasses OIDC guard
        assert client.get("/healthz").status_code == 200
    finally:
        app.extensions["fairway"]["db"].close_all()


def test_all_pages_render_zero_cdn_and_csrf_enforced(client, fairway_ctx):
    pages = [
        "/",
        "/alerts",
        "/decisions",
        "/decisions?tab=blocklists",
        "/logs",
        "/nodes",
        "/blocklists",
        "/rules",
        "/rules?tab=scenarios",
        "/settings",
        "/partials/overview/kpis",
        "/partials/alerts/table",
        "/partials/decisions/table",
        "/partials/logs/table",
        "/partials/nodes/table",
        "/partials/blocklists/grid",
        "/partials/rules/content",
    ]
    cdn_re = re.compile(r'<(?:script|link)[^>]+(?:src|href)=["\']https?://', re.IGNORECASE)

    csrf_token = ""
    for path in pages:
        resp = client.get(path)
        assert resp.status_code == 200, f"{path} returned {resp.status_code}"
        text = resp.get_data(as_text=True)
        assert not cdn_re.search(text), f"External CDN link found in {path}"
        assert "sigaint" not in text.lower(), f"Sigaint branding found in {path}"
        if path == "/":
            csrf_token = _extract_csrf(text)
            assert "savedTheme = 'night'" in text

    # Timeline JSON endpoint
    r_tl = client.get("/api/ui/timeline?range=24h")
    assert r_tl.status_code == 200
    tl = r_tl.get_json()
    assert len(tl["labels"]) == 24

    # CSRF enforced on state-mutating POST
    r_no_csrf = client.post("/decisions", data={"target": "198.51.100.77", "duration_sec": "3600"})
    assert r_no_csrf.status_code == 403

    # Valid CSRF creates manual ban and revokes it
    r_ban = client.post(
        "/decisions",
        data={"target": "198.51.100.77", "duration_sec": "3600", "reason": "ui test"},
        headers={"X-CSRF-Token": csrf_token, "HX-Request": "true"},
    )
    assert r_ban.status_code == 200
    assert "198.51.100.77" in r_ban.get_data(as_text=True)

    dec_id = (
        fairway_ctx["db"]
        .get_fairway_conn()
        .execute("SELECT id FROM decisions WHERE target = '198.51.100.77'")
        .fetchone()["id"]
    )
    r_del = client.delete(
        f"/decisions/{dec_id}",
        headers={"X-CSRF-Token": csrf_token, "HX-Request": "true"},
    )
    assert r_del.status_code == 200
    assert "198.51.100.77" not in r_del.get_data(as_text=True)

    # Live URL Rule Tester decodes double-encoded traversal
    r_test = client.post(
        "/partials/rules/test",
        data={"host": "app.example.com", "url": "/%252e%252e/%252eenv", "ua": "curl/8"},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert r_test.status_code == 200
    body_test = r_test.get_data(as_text=True)
    assert "/.env" in body_test
    assert "Dotenv / Git Exposure Probe" in body_test

    # Alert drawer renders when alert exists
    now = int(time.time())
    with fairway_ctx["db"].fairway_tx() as conn:
        conn.execute(
            """
            INSERT INTO alerts(ip, country, asn_org, scenario, node_name, host, events_count, sample_urls_json, user_agent, ref_ids_json, created_at)
            VALUES ('198.51.100.88', 'US', 'AS15169 GOOGLE', 'rule_env_probe', 'edge-1', 'app.example.com', 1, '["/.env"]', 'curl/8', '["fw-1234abcd"]', ?)
            """,
            (now,),
        )
        alert_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    r_drawer = client.get(f"/partials/alerts/{alert_id}")
    assert r_drawer.status_code == 200
    assert "fw-1234abcd" in r_drawer.get_data(as_text=True)
