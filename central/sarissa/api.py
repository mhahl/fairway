"""Wire API blueprint: /api/v1/nodes/enroll, /api/v1/sync, /api/v1/events."""

from collections import deque
import gzip
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request

NODE_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
MAX_EVENTS_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_EVENTS_PER_BATCH = 1000
ENROLL_WINDOW_SEC = 300
ENROLL_MAX_FAILURES = 10

api_bp = Blueprint("api", __name__, url_prefix="/api/v1")


class EnrollRateLimiter:
    """In-memory sliding-window rate limiter for failed enrollment attempts."""

    def __init__(self, max_failures: int = ENROLL_MAX_FAILURES, window_sec: int = ENROLL_WINDOW_SEC) -> None:
        self.max_failures = max_failures
        self.window_sec = window_sec
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}

    def is_limited(self, ip: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        cutoff = now - self.window_sec
        with self._lock:
            dq = self._failures.get(ip)
            if not dq:
                return False
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                self._failures.pop(ip, None)
                return False
            return len(dq) >= self.max_failures

    def record_failure(self, ip: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        cutoff = now - self.window_sec
        with self._lock:
            dq = self._failures.setdefault(ip, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)

    def clear(self, ip: str) -> None:
        with self._lock:
            self._failures.pop(ip, None)


class HeartbeatTracker:
    """Buffers node heartbeat timestamps and counter deltas in RAM before flushing to SQLite."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # node_id -> {"last_seen": int, "blocked": int, "requests": int}
        self._pending: dict[str, dict[str, int]] = {}

    def record(self, node_id: str, blocked_delta: int, requests_delta: int, now: int | None = None) -> None:
        ts = int(time.time()) if now is None else int(now)
        with self._lock:
            entry = self._pending.get(node_id)
            if entry is None:
                self._pending[node_id] = {
                    "last_seen": ts,
                    "blocked": max(0, blocked_delta),
                    "requests": max(0, requests_delta),
                }
            else:
                entry["last_seen"] = max(entry["last_seen"], ts)
                entry["blocked"] += max(0, blocked_delta)
                entry["requests"] += max(0, requests_delta)

    def get_overlay(self) -> dict[str, dict[str, int]]:
        with self._lock:
            return {nid: dict(vals) for nid, vals in self._pending.items()}

    def flush_to_db(self, db) -> int:
        with self._lock:
            if not self._pending:
                return 0
            batch = self._pending
            self._pending = {}

        with db.sarissa_tx() as conn:
            for node_id, vals in batch.items():
                conn.execute(
                    """
                    UPDATE nodes
                    SET last_seen = MAX(last_seen, ?),
                        total_blocked = total_blocked + ?,
                        total_requests = total_requests + ?,
                        offline_notified = 0
                    WHERE id = ?
                    """,
                    (vals["last_seen"], vals["blocked"], vals["requests"], node_id),
                )
        return len(batch)


def _ctx() -> dict[str, Any]:
    return current_app.extensions["sarissa"]


def _hash_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def _parse_int_header(name: str) -> int:
    raw = request.headers.get(name, "").strip()
    if not raw:
        return 0
    try:
        val = int(raw)
        return val if val > 0 else 0
    except ValueError:
        return 0


def _authenticate_node():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None, (jsonify({"error": "unauthorized"}), 401)
    token = auth[7:].strip()
    if not token:
        return None, (jsonify({"error": "unauthorized"}), 401)

    key_hash = _hash_key(token)
    db = _ctx()["db"]
    row = db.get_sarissa_conn().execute(
        "SELECT id, name, status FROM nodes WHERE api_key_hash = ?",
        (key_hash,),
    ).fetchone()
    if row is None:
        return None, (jsonify({"error": "unauthorized"}), 401)
    if row["status"] in ("pending", "revoked"):
        return None, (jsonify({"status": row["status"]}), 403)
    if row["status"] != "active":
        return None, (jsonify({"status": row["status"]}), 403)
    return row, None


@api_bp.post("/nodes/enroll")
def enroll_node():
    ctx = _ctx()
    db = ctx["db"]
    limiter: EnrollRateLimiter = ctx["enroll_limiter"]
    client_ip = request.remote_addr or "unknown"

    if limiter.is_limited(client_ip):
        return jsonify({"error": "too_many_requests"}), 429

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        limiter.record_failure(client_ip)
        return jsonify({"error": "invalid_json"}), 400

    enroll_token = str(payload.get("enroll_token", ""))
    node_name = str(payload.get("node_name", "")).strip()
    caddy_version = str(payload.get("caddy_version", ""))[:64]
    plugin_version = str(payload.get("plugin_version", ""))[:64]

    expected_token = db.get_setting("enroll_token", "")
    if not enroll_token or not expected_token or not hmac.compare_digest(enroll_token, expected_token):
        limiter.record_failure(client_ip)
        return jsonify({"error": "invalid_enroll_token"}), 401

    if not NODE_NAME_RE.match(node_name):
        return jsonify({"error": "invalid_node_name"}), 400

    limiter.clear(client_ip)
    auto_approve = db.get_setting("auto_approve_nodes", "true").lower() == "true"
    api_key = "sk_node_" + secrets.token_hex(24)
    api_key_hash = _hash_key(api_key)
    now = int(time.time())

    with db.sarissa_tx() as conn:
        existing = conn.execute(
            "SELECT id, status FROM nodes WHERE name = ?", (node_name,)
        ).fetchone()
        if existing is not None:
            node_id = existing["id"]
            if existing["status"] == "revoked":
                new_status = "active" if auto_approve else "pending"
            elif existing["status"] == "pending" and auto_approve:
                new_status = "active"
            else:
                new_status = existing["status"]
            conn.execute(
                """
                UPDATE nodes
                SET api_key_hash = ?,
                    status = ?,
                    caddy_version = ?,
                    plugin_version = ?,
                    last_seen = ?,
                    offline_notified = 0
                WHERE id = ?
                """,
                (api_key_hash, new_status, caddy_version, plugin_version, now, node_id),
            )
            status = new_status
        else:
            node_id = "nd_" + secrets.token_hex(12)
            status = "active" if auto_approve else "pending"
            conn.execute(
                """
                INSERT INTO nodes(
                    id, name, api_key_hash, status, caddy_version,
                    plugin_version, last_seen, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (node_id, node_name, api_key_hash, status, caddy_version, plugin_version, now, now),
            )

    return jsonify({"node_id": node_id, "api_key": api_key, "status": status}), 200


@api_bp.get("/sync")
def sync_state():
    node, err = _authenticate_node()
    if err is not None:
        return err

    ctx = _ctx()
    heartbeats: HeartbeatTracker = ctx["heartbeats"]
    blocked_delta = _parse_int_header("X-Sarissa-Blocked-Delta")
    requests_delta = _parse_int_header("X-Sarissa-Requests-Delta")
    heartbeats.record(node["id"], blocked_delta, requests_delta)

    snapshot = ctx["cache"].get_snapshot()
    inm = request.headers.get("If-None-Match", "").strip()
    if inm:
        if inm.startswith("W/"):
            inm = inm[2:].strip()
        inm_clean = inm.strip('"')
        if inm_clean == snapshot.etag:
            resp = Response(status=304)
            resp.headers["ETag"] = f'"{snapshot.etag}"'
            return resp

    resp = Response(snapshot.gzip_bytes, status=200, mimetype="application/json")
    resp.headers["Content-Encoding"] = "gzip"
    resp.headers["ETag"] = f'"{snapshot.etag}"'
    resp.headers["Vary"] = "Accept-Encoding"
    return resp


@api_bp.post("/events")
def ingest_events():
    node, err = _authenticate_node()
    if err is not None:
        return err

    if request.content_length is not None and request.content_length > MAX_EVENTS_BYTES:
        return jsonify({"error": "payload_too_large"}), 413

    raw_body = request.get_data(cache=False)
    if len(raw_body) > MAX_EVENTS_BYTES:
        return jsonify({"error": "payload_too_large"}), 413

    if request.headers.get("Content-Encoding", "").lower() == "gzip":
        try:
            raw_body = gzip.decompress(raw_body)
        except Exception:
            return jsonify({"error": "invalid_gzip"}), 400

    try:
        payload = json.loads(raw_body)
    except Exception:
        return jsonify({"error": "invalid_json"}), 400

    events = payload.get("events") if isinstance(payload, dict) else None
    if not isinstance(events, list):
        return jsonify({"error": "invalid_events_array"}), 400
    if len(events) > MAX_EVENTS_PER_BATCH:
        return jsonify({"error": "too_many_events", "max": MAX_EVENTS_PER_BATCH}), 400

    ctx = _ctx()
    db = ctx["db"]
    geoip = ctx.get("geoip")
    engine = ctx.get("engine")

    now = int(time.time())
    rows_to_insert: list[tuple] = []
    enriched_events: list[dict] = []

    for ev in events:
        if not isinstance(ev, dict):
            continue
        ip = str(ev.get("ip", "")).strip()[:64]
        if not ip:
            continue
        ts = int(ev.get("ts") or now)
        host = str(ev.get("host", ""))[:255]
        method = str(ev.get("method", "GET"))[:16]
        path = str(ev.get("path", "/"))[:2048]
        query = str(ev.get("query", ""))[:2048]
        status = int(ev.get("status") or 200)
        latency_ms = int(ev.get("latency_ms") or 0)
        ua = str(ev.get("ua", ""))[:512]
        rule_id = str(ev.get("rule_id", ""))[:128]
        action = str(ev.get("action", "allow"))[:32]
        ref_id = str(ev.get("ref_id", ""))[:32]

        country = ""
        asn_org = ""
        if geoip is not None:
            country, asn_org = geoip.lookup(ip)

        rows_to_insert.append(
            (
                ts,
                node["id"],
                node["name"],
                ip,
                country,
                host,
                method,
                path,
                query,
                status,
                latency_ms,
                ua,
                rule_id,
                action,
                ref_id,
            )
        )
        enriched_events.append(
            {
                "ts": ts,
                "ip": ip,
                "country": country,
                "asn_org": asn_org,
                "host": host,
                "method": method,
                "path": path,
                "query": query,
                "status": status,
                "latency_ms": latency_ms,
                "ua": ua,
                "rule_id": rule_id,
                "action": action,
                "ref_id": ref_id,
            }
        )

    if rows_to_insert:
        with db.logs_tx() as conn:
            conn.executemany(
                """
                INSERT INTO access_logs(
                    ts, node_id, node_name, ip, country, host, method, path,
                    query, status, latency_ms, ua, rule_id, action, ref_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows_to_insert,
            )

    if engine is not None and enriched_events:
        engine.process_batch(node["name"], enriched_events)

    return jsonify({"accepted": len(rows_to_insert)}), 202
