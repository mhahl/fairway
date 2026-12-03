"""Wire API blueprint: /api/v1/nodes/enroll, /api/v1/sync, /api/v1/events."""

from collections import deque
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import re
import secrets
import threading
import time
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request
from sqlalchemy import case, insert, select, update

from .db import scalar_max
from .models import AccessLog, Node

logger = logging.getLogger(__name__)

NODE_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
REF_ID_RE = re.compile(r"^fw-[0-9a-fA-F]{4,16}$")
MAX_EVENTS_BYTES = 2 * 1024 * 1024  # 2 MB compressed
MAX_EVENTS_UNCOMPRESSED_BYTES = 16 * 1024 * 1024  # 16 MB uncompressed cap (gzip bomb guard)
MAX_EVENTS_PER_BATCH = 1000
ENROLL_WINDOW_SEC = 300
ENROLL_MAX_FAILURES = 10
ENROLL_LIMITER_PRUNE_THRESHOLD = 1000

api_bp = Blueprint("api", __name__, url_prefix="/api/v1")


class _PayloadTooLargeError(ValueError):
    """Raised when a request or decompressed body exceeds safety limits."""


def _read_body_bounded(stream, max_bytes: int = MAX_EVENTS_BYTES) -> bytes:
    """Read request stream with a hard byte cap even for chunked transfer encoding."""
    out = bytearray()
    while True:
        remaining = max_bytes + 1 - len(out)
        chunk = stream.read(min(65536, remaining))
        if not chunk:
            break
        out.extend(chunk)
        if len(out) > max_bytes:
            raise _PayloadTooLargeError("request body exceeds limit")
    return bytes(out)


def _safe_int(
    val: Any,
    default: int,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        out = int(val)
    except (TypeError, ValueError):
        return default
    if min_val is not None and out < min_val:
        return min_val
    if max_val is not None and out > max_val:
        return max_val
    return out


def _decompress_gzip_bounded(raw: bytes, max_bytes: int = MAX_EVENTS_UNCOMPRESSED_BYTES) -> bytes:
    """Decompress gzip payload while enforcing a hard upper bound on uncompressed size."""
    out = bytearray()
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gz:
        while True:
            chunk = gz.read(65536)
            if not chunk:
                break
            if len(out) + len(chunk) > max_bytes:
                raise _PayloadTooLargeError("decompressed payload exceeds limit")
            out.extend(chunk)
    return bytes(out)


def _is_loopback_ip(raw: str) -> bool:
    try:
        return ipaddress.ip_address(raw.strip()).is_loopback
    except ValueError:
        return False


def _resolve_enroll_client_ip() -> str:
    """Resolve real client IP for enrollment rate limiting (handles local oauth2-proxy)."""
    remote = (request.remote_addr or "").strip()
    if remote and _is_loopback_ip(remote):
        xff = request.headers.get("X-Forwarded-For", "")
        if xff:
            for part in reversed(xff.split(",")):
                cand = part.strip()
                if not cand:
                    continue
                try:
                    addr = ipaddress.ip_address(cand)
                except ValueError:
                    continue
                if not addr.is_loopback:
                    return str(addr)
        xri = request.headers.get("X-Real-IP", "").strip()
        if xri:
            try:
                addr = ipaddress.ip_address(xri)
                if not addr.is_loopback:
                    return str(addr)
            except ValueError:
                pass
    return remote or "unknown"


class EnrollRateLimiter:
    """In-memory sliding-window rate limiter for failed enrollment attempts."""

    def __init__(self, max_failures: int = ENROLL_MAX_FAILURES, window_sec: int = ENROLL_WINDOW_SEC) -> None:
        self.max_failures = max_failures
        self.window_sec = window_sec
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}

    def _prune_locked(self, now: float) -> int:
        cutoff = now - self.window_sec
        removed = 0
        for key in list(self._failures.keys()):
            dq = self._failures[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                self._failures.pop(key, None)
                removed += 1
        return removed

    def prune(self, now: float | None = None) -> int:
        now = time.monotonic() if now is None else now
        with self._lock:
            return self._prune_locked(now)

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
            if len(self._failures) >= ENROLL_LIMITER_PRUNE_THRESHOLD:
                self._prune_locked(now)
            dq = self._failures.setdefault(ip, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)

    def clear(self, ip: str) -> None:
        with self._lock:
            self._failures.pop(ip, None)


class HeartbeatTracker:
    """Buffers node heartbeat timestamps, ETag, and counter deltas in RAM before flushing to SQLite."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # node_id -> {"last_seen": int, "blocked": int, "requests": int, "dropped": int, "synced_etag": str}
        self._pending: dict[str, dict[str, Any]] = {}

    def record(
        self,
        node_id: str,
        blocked_delta: int,
        requests_delta: int,
        now: int | None = None,
        *,
        challenged_delta: int = 0,
        dropped_delta: int = 0,
        synced_etag: str = "",
    ) -> None:
        ts = int(time.time()) if now is None else int(now)
        etag_clean = synced_etag.strip()[:64]
        with self._lock:
            entry = self._pending.get(node_id)
            if entry is None:
                self._pending[node_id] = {
                    "last_seen": ts,
                    "blocked": max(0, blocked_delta),
                    "challenged": max(0, challenged_delta),
                    "requests": max(0, requests_delta),
                    "dropped": max(0, dropped_delta),
                    "synced_etag": etag_clean,
                }
            else:
                entry["last_seen"] = max(entry["last_seen"], ts)
                entry["blocked"] += max(0, blocked_delta)
                entry["challenged"] += max(0, challenged_delta)
                entry["requests"] += max(0, requests_delta)
                entry["dropped"] += max(0, dropped_delta)
                if etag_clean:
                    entry["synced_etag"] = etag_clean

    def get_overlay(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {nid: dict(vals) for nid, vals in self._pending.items()}

    def discard(self, node_id: str) -> None:
        with self._lock:
            self._pending.pop(node_id, None)

    def reset_counters(self, node_id: str) -> None:
        with self._lock:
            entry = self._pending.get(node_id)
            if entry is not None:
                entry["blocked"] = 0
                entry["challenged"] = 0
                entry["requests"] = 0
                entry["dropped"] = 0

    def flush_to_db(self, db) -> int:
        with self._lock:
            if not self._pending:
                return 0
            batch = self._pending
            self._pending = {}

        try:
            with db.fairway_tx() as session:
                for node_id, vals in batch.items():
                    etag_val = vals["synced_etag"]
                    session.execute(
                        update(Node)
                        .where(Node.id == node_id)
                        .values(
                            last_seen=scalar_max(Node.last_seen, vals["last_seen"]),
                            total_blocked=Node.total_blocked + vals["blocked"],
                            total_challenged=Node.total_challenged + vals.get("challenged", 0),
                            total_requests=Node.total_requests + vals["requests"],
                            total_dropped=Node.total_dropped + vals["dropped"],
                            synced_etag=case(
                                (etag_val != "", etag_val), else_=Node.synced_etag
                            ),
                            offline_notified=0,
                        )
                    )
        except Exception:
            with self._lock:
                for node_id, vals in batch.items():
                    cur = self._pending.get(node_id)
                    if cur is None:
                        self._pending[node_id] = vals
                    else:
                        cur["last_seen"] = max(cur["last_seen"], vals["last_seen"])
                        cur["blocked"] += vals["blocked"]
                        cur["challenged"] = cur.get("challenged", 0) + vals.get("challenged", 0)
                        cur["requests"] += vals["requests"]
                        cur["dropped"] += vals["dropped"]
                        if not cur["synced_etag"] and vals["synced_etag"]:
                            cur["synced_etag"] = vals["synced_etag"]
            raise
        return len(batch)


def _ctx() -> dict[str, Any]:
    return current_app.extensions["fairway"]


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
    with db.fairway_session() as session:
        row = session.execute(
            select(Node.id, Node.name, Node.status).where(Node.api_key_hash == key_hash)
        ).mappings().first()
    if row is None:
        return None, (jsonify({"error": "unauthorized"}), 401)
    if row["status"] in ("pending", "revoked"):
        return None, (jsonify({"status": row["status"]}), 403)
    if row["status"] != "active":
        return None, (jsonify({"status": row["status"]}), 403)
    return dict(row), None


@api_bp.post("/nodes/enroll")
def enroll_node():
    ctx = _ctx()
    db = ctx["db"]
    limiter: EnrollRateLimiter = ctx["enroll_limiter"]
    client_ip = _resolve_enroll_client_ip()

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

    revoked_existing = False
    with db.fairway_tx() as session:
        existing = session.scalar(select(Node).where(Node.name == node_name))
        if existing is not None:
            if existing.status == "revoked":
                revoked_existing = True
            else:
                node_id = existing.id
                if existing.status == "pending" and auto_approve:
                    new_status = "active"
                else:
                    new_status = existing.status
                existing.api_key_hash = api_key_hash
                existing.status = new_status
                existing.caddy_version = caddy_version
                existing.plugin_version = plugin_version
                existing.last_seen = now
                existing.offline_notified = 0
                status = new_status
        else:
            node_id = "nd_" + secrets.token_hex(12)
            status = "active" if auto_approve else "pending"
            session.add(
                Node(
                    id=node_id,
                    name=node_name,
                    api_key_hash=api_key_hash,
                    status=status,
                    caddy_version=caddy_version,
                    plugin_version=plugin_version,
                    last_seen=now,
                    created_at=now,
                )
            )

    if revoked_existing:
        return jsonify({"status": "revoked"}), 403

    return jsonify({"node_id": node_id, "api_key": api_key, "status": status}), 200


@api_bp.get("/sync")
def sync_state():
    node, err = _authenticate_node()
    if err is not None:
        return err

    ctx = _ctx()
    heartbeats: HeartbeatTracker = ctx["heartbeats"]
    blocked_delta = _parse_int_header("X-Fairway-Blocked-Delta")
    challenged_delta = _parse_int_header("X-Fairway-Challenged-Delta")
    requests_delta = _parse_int_header("X-Fairway-Requests-Delta")
    dropped_delta = _parse_int_header("X-Fairway-Dropped-Events")

    inm = request.headers.get("If-None-Match", "").strip()
    inm_clean = ""
    if inm:
        if inm.startswith("W/"):
            inm = inm[2:].strip()
        inm_clean = inm.strip('"')

    reported_etag = (
        request.headers.get("X-Fairway-ETag", "").strip().strip('"') or inm_clean
    )
    heartbeats.record(
        node["id"],
        blocked_delta,
        requests_delta,
        challenged_delta=challenged_delta,
        dropped_delta=dropped_delta,
        synced_etag=reported_etag,
    )

    snapshot = ctx["cache"].get_snapshot()
    if inm_clean and inm_clean == snapshot.etag:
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

    try:
        raw_body = _read_body_bounded(request.stream, MAX_EVENTS_BYTES)
    except _PayloadTooLargeError:
        return jsonify({"error": "payload_too_large"}), 413

    if request.headers.get("Content-Encoding", "").lower() == "gzip":
        try:
            raw_body = _decompress_gzip_bounded(raw_body, MAX_EVENTS_UNCOMPRESSED_BYTES)
        except _PayloadTooLargeError:
            return jsonify({"error": "payload_too_large"}), 413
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
    rows_to_insert: list[dict[str, Any]] = []
    enriched_events: list[dict] = []

    for ev in events:
        if not isinstance(ev, dict):
            continue
        raw_ip = str(ev.get("ip") or "").strip()[:64]
        if not raw_ip:
            continue
        try:
            ip = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            continue

        raw_ts = ev.get("ts")
        ts = _safe_int(raw_ts, now) if raw_ts not in (None, "", 0) else now
        if ts <= 0:
            ts = now
        host = str(ev.get("host") or "")[:255]
        method = str(ev.get("method") or "GET")[:16]
        path = str(ev.get("path") or "/")[:2048]
        query = str(ev.get("query") or "")[:2048]
        raw_status = ev.get("status")
        status = (
            _safe_int(raw_status, 200, min_val=0, max_val=999)
            if raw_status not in (None, "", 0)
            else 200
        )
        latency_ms = _safe_int(ev.get("latency_ms"), 0, min_val=0)
        ua = str(ev.get("ua") or "")[:512]
        rule_id = str(ev.get("rule_id") or "")[:128]
        action = str(ev.get("action") or "allow")[:32]
        raw_ref_id = str(ev.get("ref_id") or "").strip()[:32]
        ref_id = raw_ref_id if REF_ID_RE.match(raw_ref_id) else ""

        country = ""
        asn_org = ""
        if geoip is not None:
            country, asn_org = geoip.lookup(ip)

        rows_to_insert.append(
            {
                "ts": ts,
                "node_id": node["id"],
                "node_name": node["name"],
                "ip": ip,
                "country": country,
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
        with db.logs_tx() as session:
            session.execute(insert(AccessLog), rows_to_insert)

    if engine is not None and enriched_events:
        engine.process_batch(node["name"], enriched_events)

    return jsonify({"accepted": len(rows_to_insert)}), 202
