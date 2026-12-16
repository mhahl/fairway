"""Tests for atomic 0600 StateStore and stdlib HTTPS/gzip Wire API client."""

from __future__ import annotations

import gzip
import json
import stat
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from fairway_agent.client import AuthError, CentralClient, RevokedError
from fairway_agent.config import CentralConfig
from fairway_agent.state import NodeCredentials, StateStore


def test_state_store_atomic_0600_roundtrip(tmp_path: Path):
    store = StateStore(tmp_path / "state")
    creds = NodeCredentials(
        node_id="nd_123",
        node_name="host-01",
        api_key="sk_node_secret",
        central_url="https://fairway.example.com",
    )
    store.save_credentials(creds)
    assert stat.S_IMODE(store.credentials_path.stat().st_mode) == 0o600
    loaded = store.load_credentials()
    assert loaded == creds

    payload = {"profile": "host", "allowlist": [], "decisions": {"ips": ["203.0.113.5"], "cidrs": []}}
    store.save_snapshot("v7-abcd1234", payload)
    assert stat.S_IMODE(store.snapshot_path.stat().st_mode) == 0o600
    snap = store.load_snapshot()
    assert snap is not None
    assert snap.etag == "v7-abcd1234"
    assert snap.payload == payload


def test_central_client_enroll_sync_304_config_events_and_errors():
    received: dict[str, list] = {"enroll": [], "sync": [], "events": []}
    server_state = {"auth_mode": "ok", "etag": "v1-aaaabbbb", "config_etag": "cfg-1"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _read_json(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            if self.headers.get("Content-Encoding", "").lower() == "gzip":
                raw = gzip.decompress(raw)
            return json.loads(raw.decode("utf-8"))

        def _send_json(self, status: int, doc: dict, *, headers: dict[str, str] | None = None, use_gzip: bool = False):
            raw = json.dumps(doc).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            if use_gzip:
                raw = gzip.compress(raw)
                self.send_header("Content-Encoding", "gzip")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            body = self._read_json()
            if self.path == "/api/v1/nodes/enroll":
                received["enroll"].append(body)
                self._send_json(200, {"node_id": "nd_host_1", "name": body["node_name"], "api_key": "sk_host_abc"})
                return
            if self.path == "/api/v1/events":
                received["events"].append(body)
                self._send_json(202, {"accepted": len(body.get("events", []))})
                return
            self._send_json(404, {"error": "not found"})

        def do_GET(self):
            if server_state["auth_mode"] == "401":
                self._send_json(401, {"error": "invalid api key"})
                return
            if server_state["auth_mode"] == "403":
                self._send_json(403, {"error": "node revoked"})
                return
            if self.path.startswith("/api/v1/sync"):
                received["sync"].append((self.path, dict(self.headers)))
                if self.headers.get("If-None-Match") == server_state["etag"]:
                    self.send_response(304)
                    self.send_header("ETag", server_state["etag"])
                    self.send_header("X-Fairway-Config-ETag", server_state["config_etag"])
                    self.end_headers()
                    return
                self._send_json(
                    200,
                    {
                        "etag": server_state["etag"],
                        "profile": "host",
                        "include_blocklists": True,
                        "allowlist": ["192.0.2.10"],
                        "decisions": {"ips": ["203.0.113.5"], "cidrs": []},
                    },
                    headers={
                        "ETag": server_state["etag"],
                        "X-Fairway-Config-ETag": server_state["config_etag"],
                    },
                    use_gzip=True,
                )
                return
            if self.path == "/api/v1/nodes/me/config":
                self._send_json(
                    200,
                    {"config_etag": server_state["config_etag"], "config": {"dry_run": True}},
                    headers={"ETag": server_state["config_etag"]},
                )
                return
            self._send_json(404, {"error": "not found"})

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        client = CentralClient(CentralConfig(url=f"http://127.0.0.1:{port}"))

        enroll_res = client.enroll(
            node_name="ssh-01",
            enroll_token="enr_demo",
            capabilities={"collectors": ["sshd"], "enforcer": "firewalld"},
        )
        assert enroll_res["api_key"] == "sk_host_abc"
        assert received["enroll"][0]["engine_type"] == "host"

        sync1 = client.sync_decisions(
            api_key="sk_host_abc",
            include_blocklists=True,
            events_delta=12,
            dropped_events=1,
        )
        assert not sync1.not_modified
        assert sync1.etag == "v1-aaaabbbb"
        assert sync1.config_etag == "cfg-1"
        assert sync1.payload["decisions"]["ips"] == ["203.0.113.5"]
        assert "scope=decisions&include_blocklists=1" in received["sync"][0][0]
        assert received["sync"][0][1]["X-Fairway-Requests-Delta"] == "12"

        sync2 = client.sync_decisions(api_key="sk_host_abc", etag="v1-aaaabbbb")
        assert sync2.not_modified is True

        cfg_res = client.fetch_node_config(api_key="sk_host_abc")
        assert cfg_res.config == {"dry_run": True}

        ev_res = client.post_events(
            api_key="sk_host_abc",
            events=[{"ts": 1700000000, "engine": "ssh", "event_type": "ssh.auth_failed", "ip": "203.0.113.5"}],
        )
        assert ev_res["accepted"] == 1
        assert received["events"][0]["events"][0]["event_type"] == "ssh.auth_failed"

        server_state["auth_mode"] = "401"
        with pytest.raises(AuthError):
            client.sync_decisions(api_key="bad")

        server_state["auth_mode"] = "403"
        with pytest.raises(RevokedError):
            client.sync_decisions(api_key="revoked")
    finally:
        srv.shutdown()
        srv.server_close()
