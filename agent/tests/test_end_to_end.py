"""End-to-end daemon tests: fail-open startup, Central Node Config overrides (dry_run & enforce_blocklists), and SSH event flush."""

from __future__ import annotations

import gzip
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from fairway_agent.enforcers.noop import NoopEnforcer
from fairway_agent.config import parse_config_dict
from fairway_agent.daemon import FairwayAgentDaemon
from fairway_agent.state import StateStore


def test_daemon_sync_events_and_central_overrides(tmp_path: Path):
    srv_state = {
        "config_etag": "cfg-1",
        "remote_config": {},
        "sync_requests": [],
        "posted_events": [],
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _read_json(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if self.headers.get("Content-Encoding", "").lower() == "gzip":
                raw = gzip.decompress(raw)
            return json.loads(raw.decode("utf-8"))

        def _send_json(self, status: int, doc: dict, headers: dict[str, str] | None = None):
            raw = json.dumps(doc).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            body = self._read_json()
            if self.path == "/api/v1/nodes/enroll":
                self._send_json(200, {"node_id": "nd_e2e", "name": body["node_name"], "api_key": "sk_e2e"})
                return
            if self.path == "/api/v1/events":
                srv_state["posted_events"].extend(body.get("events", []))
                self._send_json(202, {"accepted": len(body.get("events", []))})
                return
            self._send_json(404, {"error": "not found"})

        def do_GET(self):
            if self.path.startswith("/api/v1/sync"):
                srv_state["sync_requests"].append(self.path)
                inc_bl = "include_blocklists=1" in self.path
                ips = ["203.0.113.5", "198.51.100.77"] if inc_bl else ["203.0.113.5"]
                etag = "v1-withbl" if inc_bl else "v2-nobl"
                self._send_json(
                    200,
                    {
                        "etag": etag,
                        "profile": "host" if inc_bl else "host_decisions_only",
                        "include_blocklists": inc_bl,
                        "allowlist": [],
                        "decisions": {"ips": ips, "cidrs": []},
                    },
                    headers={"ETag": etag, "X-Fairway-Config-ETag": srv_state["config_etag"]},
                )
                return
            if self.path == "/api/v1/nodes/me/config":
                self._send_json(
                    200,
                    {"config_etag": srv_state["config_etag"], "config": srv_state["remote_config"]},
                    headers={"ETag": srv_state["config_etag"]},
                )
                return
            self._send_json(404, {"error": "not found"})

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    try:
        cfg = parse_config_dict(
            {
                "central": {
                    "url": f"http://127.0.0.1:{port}",
                    "enroll_token": "enr_demo",
                },
                "node": {
                    "name": "host-e2e",
                    "state_dir": str(tmp_path / "state"),
                    "dry_run": False,
                },
                "collectors": {"sshd": {"enabled": False}},
                "enforcer": {
                    "backend": "noop",
                    "enforce_blocklists": True,
                    "local_allowlist": ["10.99.0.0/16"],
                },
            }
        )
        enforcer = NoopEnforcer(cfg.enforcer)
        store = StateStore(cfg.node.state_dir)
        daemon = FairwayAgentDaemon(cfg, store=store, enforcer=enforcer, collectors=[])
        enforcer.setup()

        # 1. Initial sync enrolls and applies full host profile (blocklists + decisions)
        daemon.sync_once()
        assert enforcer.last_v4 == ["198.51.100.77", "203.0.113.5"]
        assert store.load_credentials() is not None
        assert store.load_snapshot() is not None

        # 2. Central overrides enforce_blocklists=false -> immediately re-syncs host_decisions_only
        srv_state["config_etag"] = "cfg-2"
        srv_state["remote_config"] = {"enforce_blocklists": False}
        daemon.sync_once()
        assert daemon.effective_enforce_blocklists is False
        assert enforcer.last_v4 == ["203.0.113.5"]
        assert any("include_blocklists=0" in p for p in srv_state["sync_requests"])

        # 3. Central overrides dry_run=true -> immediately clears runtime sets!
        srv_state["config_etag"] = "cfg-3"
        srv_state["remote_config"] = {"enforce_blocklists": False, "dry_run": True}
        daemon.sync_once()
        assert daemon.effective_dry_run is True
        assert enforcer.cleared is True
        assert enforcer.last_v4 == []

        # 4. SSH events still flush even while dry_run=true
        daemon.enqueue_event(
            {
                "ts": 1700000000,
                "engine": "ssh",
                "event_type": "ssh.auth_failed",
                "ip": "203.0.113.88",
                "username": "root",
                "service": "sshd",
                "action": "observed",
                "message": "Failed password for root from 203.0.113.88 port 50000 ssh2",
                "attributes": {},
            }
        )
        flushed = daemon.flush_events_once()
        assert flushed == 1
        assert len(srv_state["posted_events"]) == 1
        assert srv_state["posted_events"][0]["ip"] == "203.0.113.88"

        # 5. Fail-open restart: fresh daemon loads state.json.gz before any network sync
        srv_state["remote_config"] = {}
        enforcer2 = NoopEnforcer(cfg.enforcer)
        daemon2 = FairwayAgentDaemon(cfg, store=store, enforcer=enforcer2, collectors=[])
        daemon2._load_startup_state()
        assert enforcer2.last_v4 == ["203.0.113.5"]
    finally:
        srv.shutdown()
        srv.server_close()
