"""Wire API blueprint: /api/v1/nodes/enroll, /api/v1/sync, /api/v1/events."""

import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import re
import secrets
import time
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request
from sqlalchemy import case, func, insert, or_, select, update
from sqlalchemy.exc import DataError, IntegrityError

from .cache import normalize_tags, normalize_target_selectors, selectors_match_node
from .db import scalar_max
from .changelog import get_changelog_bounds
from .engines import (
    ENGINE_TYPE_RE,
    SERVICE_NAME_RE,
    VALID_NODE_ROLES,
    normalize_node_role,
    normalize_service_name,
    resolve_node_capabilities,
    sanitize_capabilities_input,
)
from .models import AccessLog, Decision, DecisionChangelog, Node, SecurityEvent
from .node_config import (
    compute_config_etag,
    get_fleet_engine_config,
    parse_node_config_json,
    resolve_effective_node_config,
)

logger = logging.getLogger(__name__)

NODE_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
REF_ID_RE = re.compile(r"^fw-[0-9a-fA-F]{4,16}$")
EVENT_TYPE_RE = re.compile(r"^[a-z0-9._-]{1,64}$")
# Legacy aliases retained for backwards compatibility; open regex validation is enforced via engines.py
VALID_NODE_ENGINE_TYPES = frozenset({"caddy", "host", "enforcer", "sensor"})
VALID_EVENT_ENGINES = frozenset({"http", "ssh"})
MAX_EVENT_ATTRIBUTES = 20
MAX_EVENT_ATTRIBUTES_BYTES = 2048
MAX_EVENTS_BYTES = 2 * 1024 * 1024  # 2 MB compressed
MAX_EVENTS_UNCOMPRESSED_BYTES = 16 * 1024 * 1024  # 16 MB uncompressed cap (gzip bomb guard)
MAX_EVENTS_PER_BATCH = 1000
MAX_HEARTBEAT_DELTA = 10_000_000
ENROLL_WINDOW_SEC = 300
ENROLL_MAX_FAILURES = 10

api_bp = Blueprint("api", __name__, url_prefix="/api/v1")

_LUA_ENROLL_CHECK = """
local key = KEYS[1]
local cutoff = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
return redis.call('ZCARD', key)
"""

_LUA_ENROLL_RECORD = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
redis.call('ZADD', key, now, member)
redis.call('EXPIRE', key, ttl)
return redis.call('ZCARD', key)
"""

_LUA_HB_RECORD = """
local hkey = KEYS[1]
local dkey = KEYS[2]
local nid = ARGV[1]
local ts = tonumber(ARGV[2])
local blocked = tonumber(ARGV[3])
local challenged = tonumber(ARGV[4])
local requests = tonumber(ARGV[5])
local dropped = tonumber(ARGV[6])
local etag = ARGV[7]
local cfg_etag = ARGV[8] or ''

local cur_ts = tonumber(redis.call('HGET', hkey, 'last_seen') or '0')
if ts > cur_ts or cur_ts == 0 then
    redis.call('HSET', hkey, 'last_seen', tostring(ts))
end
redis.call('HINCRBY', hkey, 'blocked', blocked)
redis.call('HINCRBY', hkey, 'challenged', challenged)
redis.call('HINCRBY', hkey, 'requests', requests)
redis.call('HINCRBY', hkey, 'dropped', dropped)
if etag ~= '' then
    redis.call('HSET', hkey, 'synced_etag', etag)
elseif redis.call('HEXISTS', hkey, 'synced_etag') == 0 then
    redis.call('HSET', hkey, 'synced_etag', '')
end
if cfg_etag ~= '' then
    redis.call('HSET', hkey, 'synced_config_etag', cfg_etag)
elseif redis.call('HEXISTS', hkey, 'synced_config_etag') == 0 then
    redis.call('HSET', hkey, 'synced_config_etag', '')
end
redis.call('SADD', dkey, nid)
return 1
"""

_LUA_HB_REQUEUE = """
local hkey = KEYS[1]
local dkey = KEYS[2]
local nid = ARGV[1]
local ts = tonumber(ARGV[2])
local blocked = tonumber(ARGV[3])
local challenged = tonumber(ARGV[4])
local requests = tonumber(ARGV[5])
local dropped = tonumber(ARGV[6])
local etag = ARGV[7]
local cfg_etag = ARGV[8] or ''

local cur_ts = tonumber(redis.call('HGET', hkey, 'last_seen') or '0')
if ts > cur_ts or cur_ts == 0 then
    redis.call('HSET', hkey, 'last_seen', tostring(ts))
end
redis.call('HINCRBY', hkey, 'blocked', blocked)
redis.call('HINCRBY', hkey, 'challenged', challenged)
redis.call('HINCRBY', hkey, 'requests', requests)
redis.call('HINCRBY', hkey, 'dropped', dropped)
local cur_etag = redis.call('HGET', hkey, 'synced_etag')
if (not cur_etag or cur_etag == '') and etag ~= '' then
    redis.call('HSET', hkey, 'synced_etag', etag)
elseif not cur_etag then
    redis.call('HSET', hkey, 'synced_etag', '')
end
local cur_cfg_etag = redis.call('HGET', hkey, 'synced_config_etag')
if (not cur_cfg_etag or cur_cfg_etag == '') and cfg_etag ~= '' then
    redis.call('HSET', hkey, 'synced_config_etag', cfg_etag)
elseif not cur_cfg_etag then
    redis.call('HSET', hkey, 'synced_config_etag', '')
end
redis.call('SADD', dkey, nid)
return 1
"""

_LUA_HB_DRAIN = """
local hkey = KEYS[1]
local dkey = KEYS[2]
local nid = ARGV[1]
local data = redis.call('HGETALL', hkey)
redis.call('DEL', hkey)
redis.call('SREM', dkey, nid)
return data
"""

_LUA_HB_RESET_COUNTERS = """
local hkey = KEYS[1]
if redis.call('EXISTS', hkey) == 1 then
    redis.call('HSET', hkey, 'blocked', '0', 'challenged', '0', 'requests', '0', 'dropped', '0')
    return 1
end
return 0
"""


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
    """HA Redis ZSET sliding-window rate limiter for failed enrollment attempts."""

    def __init__(
        self,
        redis_store,
        max_failures: int = ENROLL_MAX_FAILURES,
        window_sec: int = ENROLL_WINDOW_SEC,
    ) -> None:
        self._redis = redis_store
        self.max_failures = max_failures
        self.window_sec = window_sec
        self._check_script = self._redis.register_script(_LUA_ENROLL_CHECK)
        self._record_script = self._redis.register_script(_LUA_ENROLL_RECORD)

    def _key(self, ip: str) -> str:
        return self._redis.key("rl", "enroll", ip)

    def prune(self, now: float | None = None) -> int:
        """No-op retained for backward compatibility; Redis key EXPIRE handles expiry."""
        return 0

    def is_limited(self, ip: str, now: float | None = None) -> bool:
        ts = time.time() if now is None else float(now)
        cutoff = ts - self.window_sec
        count = int(self._check_script(keys=[self._key(ip)], args=[cutoff]) or 0)
        return count >= self.max_failures

    def record_failure(self, ip: str, now: float | None = None) -> None:
        ts = time.time() if now is None else float(now)
        cutoff = ts - self.window_sec
        ttl = max(60, int(self.window_sec) + 60)
        member = f"{ts:.6f}:{secrets.token_hex(4)}"
        self._record_script(
            keys=[self._key(ip)],
            args=[ts, cutoff, ttl, member],
        )

    def clear(self, ip: str) -> None:
        self._redis.client.delete(self._key(ip))


def _parse_hb_hash(raw_map: dict[bytes, bytes] | list[Any]) -> dict[str, Any] | None:
    if not raw_map:
        return None
    if isinstance(raw_map, list):
        pairs = {
            (
                raw_map[i].decode("utf-8", errors="replace")
                if isinstance(raw_map[i], bytes)
                else str(raw_map[i])
            ): (
                raw_map[i + 1].decode("utf-8", errors="replace")
                if isinstance(raw_map[i + 1], bytes)
                else str(raw_map[i + 1])
            )
            for i in range(0, len(raw_map) - 1, 2)
        }
    else:
        pairs = {
            (k.decode("utf-8", errors="replace") if isinstance(k, bytes) else str(k)): (
                v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)
            )
            for k, v in raw_map.items()
        }
    if not pairs:
        return None
    return {
        "last_seen": _safe_int(pairs.get("last_seen"), 0, min_val=0),
        "blocked": _safe_int(pairs.get("blocked"), 0, min_val=0),
        "challenged": _safe_int(pairs.get("challenged"), 0, min_val=0),
        "requests": _safe_int(pairs.get("requests"), 0, min_val=0),
        "dropped": _safe_int(pairs.get("dropped"), 0, min_val=0),
        "synced_etag": pairs.get("synced_etag", ""),
        "synced_config_etag": pairs.get("synced_config_etag", ""),
    }


class HeartbeatTracker:
    """HA Redis-backed node heartbeat buffer flushed periodically to PostgreSQL."""

    def __init__(self, redis_store) -> None:
        self._redis = redis_store
        self._k_dirty = self._redis.key("hb", "dirty")
        self._record_script = self._redis.register_script(_LUA_HB_RECORD)
        self._requeue_script = self._redis.register_script(_LUA_HB_REQUEUE)
        self._drain_script = self._redis.register_script(_LUA_HB_DRAIN)
        self._reset_script = self._redis.register_script(_LUA_HB_RESET_COUNTERS)

    def _node_key(self, node_id: str) -> str:
        return self._redis.key("hb", "node", node_id)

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
        synced_config_etag: str = "",
    ) -> None:
        ts = int(time.time()) if now is None else int(now)
        etag_clean = synced_etag.strip()[:64]
        cfg_etag_clean = synced_config_etag.strip()[:64]
        self._record_script(
            keys=[self._node_key(node_id), self._k_dirty],
            args=[
                node_id,
                ts,
                max(0, int(blocked_delta)),
                max(0, int(challenged_delta)),
                max(0, int(requests_delta)),
                max(0, int(dropped_delta)),
                etag_clean,
                cfg_etag_clean,
            ],
        )

    def get_overlay(self) -> dict[str, dict[str, Any]]:
        raw_ids = self._redis.client.smembers(self._k_dirty)
        if not raw_ids:
            return {}
        node_ids = [
            nid.decode("utf-8", errors="replace") if isinstance(nid, bytes) else str(nid)
            for nid in raw_ids
        ]
        pipe = self._redis.client.pipeline(transaction=False)
        for nid in node_ids:
            pipe.hgetall(self._node_key(nid))
        results = pipe.execute()

        overlay: dict[str, dict[str, Any]] = {}
        for nid, raw_map in zip(node_ids, results):
            parsed = _parse_hb_hash(raw_map)
            if parsed is not None:
                overlay[nid] = parsed
        return overlay

    def discard(self, node_id: str) -> None:
        pipe = self._redis.client.pipeline(transaction=False)
        pipe.delete(self._node_key(node_id))
        pipe.srem(self._k_dirty, node_id)
        pipe.execute()

    def reset_counters(self, node_id: str) -> None:
        self._reset_script(keys=[self._node_key(node_id)], args=[])

    def flush_to_db(self, db) -> int:
        raw_ids = self._redis.client.smembers(self._k_dirty)
        if not raw_ids:
            return 0
        node_ids = [
            nid.decode("utf-8", errors="replace") if isinstance(nid, bytes) else str(nid)
            for nid in raw_ids
        ]

        batch: dict[str, dict[str, Any]] = {}
        for nid in node_ids:
            raw_list = self._drain_script(
                keys=[self._node_key(nid), self._k_dirty],
                args=[nid],
            )
            parsed = _parse_hb_hash(raw_list)
            if parsed is not None:
                batch[nid] = parsed

        if not batch:
            return 0

        flushed = 0
        unflushed = dict(batch)
        committed_nodes: set[str] = set()
        try:
            with db.fairway_tx() as session:
                for node_id, vals in batch.items():
                    etag_val = vals["synced_etag"]
                    cfg_etag_val = vals.get("synced_config_etag", "")
                    blocked = max(0, min(int(vals["blocked"]), MAX_HEARTBEAT_DELTA))
                    challenged = max(0, min(int(vals.get("challenged", 0)), MAX_HEARTBEAT_DELTA))
                    requests_n = max(0, min(int(vals["requests"]), MAX_HEARTBEAT_DELTA))
                    dropped = max(0, min(int(vals["dropped"]), MAX_HEARTBEAT_DELTA))
                    try:
                        with session.begin_nested():
                            session.execute(
                                update(Node)
                                .where(Node.id == node_id)
                                .values(
                                    last_seen=scalar_max(Node.last_seen, vals["last_seen"]),
                                    total_blocked=Node.total_blocked + blocked,
                                    total_challenged=Node.total_challenged + challenged,
                                    total_requests=Node.total_requests + requests_n,
                                    total_dropped=Node.total_dropped + dropped,
                                    synced_etag=case(
                                        (etag_val != "", etag_val), else_=Node.synced_etag
                                    ),
                                    synced_config_etag=case(
                                        (cfg_etag_val != "", cfg_etag_val),
                                        else_=Node.synced_config_etag,
                                    ),
                                    offline_notified=0,
                                )
                            )
                        flushed += 1
                        committed_nodes.add(node_id)
                    except DataError:
                        # Isolate poison-pill overflow/data errors to this single node so they
                        # never poison the fleet batch or get re-queued indefinitely.
                        logger.error(
                            "Discarding invalid heartbeat delta for node %s due to database DataError",
                            node_id,
                            exc_info=True,
                        )
                        unflushed.pop(node_id, None)
            # Only remove flushed nodes from unflushed AFTER the outer PG commit succeeds.
            for node_id in committed_nodes:
                unflushed.pop(node_id, None)
        except Exception:
            for node_id, vals in unflushed.items():
                try:
                    self._requeue_script(
                        keys=[self._node_key(node_id), self._k_dirty],
                        args=[
                            node_id,
                            vals["last_seen"],
                            vals["blocked"],
                            vals.get("challenged", 0),
                            vals["requests"],
                            vals["dropped"],
                            vals["synced_etag"],
                            vals.get("synced_config_etag", ""),
                        ],
                    )
                except Exception:
                    logger.exception("Failed to re-queue heartbeat delta for node %s", node_id)
            raise
        return flushed


def _ctx() -> dict[str, Any]:
    return current_app.extensions["fairway"]


def _hash_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def _parse_int_header(name: str, *, max_val: int = MAX_HEARTBEAT_DELTA) -> int:
    raw = request.headers.get(name, "").strip()
    if not raw:
        return 0
    try:
        val = int(raw)
        if val <= 0:
            return 0
        return min(val, max_val)
    except ValueError:
        return 0


def _sanitize_capabilities(
    raw: Any, *, engine_type: str = "caddy", role: str = "hybrid"
) -> dict[str, Any]:
    """Validate and bound optional node capabilities metadata submitted on enrollment."""
    return sanitize_capabilities_input(raw, engine_type=engine_type, role=role)


def _sanitize_event_attributes(raw: Any) -> dict[str, str | int | float | bool]:
    """Validate and bound structured non-HTTP security event attributes."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str | int | float | bool] = {}
    for k, v in raw.items():
        if len(out) >= MAX_EVENT_ATTRIBUTES:
            break
        key = str(k or "").strip()[:48]
        if not key:
            continue
        if isinstance(v, (bool, int, float)):
            out[key] = v
        elif v is not None:
            out[key] = str(v)[:256]
    if out:
        encoded = json.dumps(out, separators=(",", ":"), sort_keys=True)
        if len(encoded.encode("utf-8")) > MAX_EVENT_ATTRIBUTES_BYTES:
            trimmed: dict[str, str | int | float | bool] = {}
            for k, v in out.items():
                cand = dict(trimmed)
                cand[k] = v
                if len(json.dumps(cand, separators=(",", ":")).encode("utf-8")) > MAX_EVENT_ATTRIBUTES_BYTES:
                    break
                trimmed[k] = v
            return trimmed
    return out


def _parse_bool_arg(raw: str | None) -> bool | None:
    if raw is None:
        return None
    low = str(raw).strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    return None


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
            select(
                Node.id,
                Node.name,
                Node.status,
                Node.role,
                Node.engine_type,
                Node.capabilities_json,
                Node.config_json,
                Node.tags_json,
            ).where(Node.api_key_hash == key_hash)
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
    raw_engine_type = str(payload.get("engine_type") or "caddy").strip().lower()
    if not ENGINE_TYPE_RE.match(raw_engine_type):
        return jsonify({"error": "invalid_engine_type"}), 400
    engine_type = raw_engine_type
    raw_role = str(payload.get("role") or "").strip().lower()
    if raw_role and raw_role not in VALID_NODE_ROLES:
        return jsonify({"error": "invalid_role"}), 400
    role = normalize_node_role(raw_role, engine_type=engine_type)
    caddy_version = str(payload.get("caddy_version", ""))[:64]
    plugin_version = str(
        payload.get("plugin_version") or payload.get("engine_version") or ""
    )[:64]
    capabilities_json = json.dumps(
        _sanitize_capabilities(payload.get("capabilities"), engine_type=engine_type, role=role),
        sort_keys=True,
        separators=(",", ":"),
    )
    initial_tags_json = json.dumps(list(normalize_tags(payload.get("tags"))))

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
    already_active = False
    pending_conflict = False
    auth_header = request.headers.get("Authorization", "")
    supplied_bearer = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
    supplied_bearer_hash = _hash_key(supplied_bearer) if supplied_bearer else ""

    try:
        with db.fairway_tx() as session:
            existing = session.scalar(select(Node).where(Node.name == node_name))
            if existing is not None:
                if existing.status == "revoked":
                    revoked_existing = True
                elif existing.status == "active":
                    # Prevent active node takeover via leaked enroll_token: require either an
                    # explicit admin key rotation (api_key_hash prefixed with "rot_") or proof of
                    # the node's current active Bearer API key.
                    admin_rotated = str(existing.api_key_hash or "").startswith("rot_")
                    has_valid_current_key = bool(
                        supplied_bearer_hash
                        and existing.api_key_hash
                        and hmac.compare_digest(supplied_bearer_hash, existing.api_key_hash)
                    )
                    if not admin_rotated and not has_valid_current_key:
                        already_active = True
                    else:
                        node_id = existing.id
                        existing.api_key_hash = api_key_hash
                        existing.status = "active"
                        existing.role = role
                        existing.engine_type = engine_type
                        existing.capabilities_json = capabilities_json
                        if not normalize_tags(getattr(existing, "tags_json", "[]")) and initial_tags_json != "[]":
                            existing.tags_json = initial_tags_json
                        existing.caddy_version = caddy_version
                        existing.plugin_version = plugin_version
                        existing.last_seen = now
                        existing.offline_notified = 0
                        status = "active"
                else:
                    # Prevent unauthenticated takeover of a pending node's key before admin approval.
                    admin_rotated = str(existing.api_key_hash or "").startswith("rot_")
                    has_valid_current_key = bool(
                        supplied_bearer_hash
                        and existing.api_key_hash
                        and hmac.compare_digest(supplied_bearer_hash, existing.api_key_hash)
                    )
                    if not admin_rotated and not has_valid_current_key:
                        pending_conflict = True
                    else:
                        node_id = existing.id
                        if existing.status == "pending" and auto_approve:
                            new_status = "active"
                        else:
                            new_status = existing.status
                        existing.api_key_hash = api_key_hash
                        existing.status = new_status
                        existing.role = role
                        existing.engine_type = engine_type
                        existing.capabilities_json = capabilities_json
                        if not normalize_tags(getattr(existing, "tags_json", "[]")) and initial_tags_json != "[]":
                            existing.tags_json = initial_tags_json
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
                        role=role,
                        engine_type=engine_type,
                        capabilities_json=capabilities_json,
                        tags_json=initial_tags_json,
                        caddy_version=caddy_version,
                        plugin_version=plugin_version,
                        last_seen=now,
                        created_at=now,
                    )
                )
    except IntegrityError:
        return jsonify({"error": "node_already_exists"}), 409

    if revoked_existing:
        return jsonify({"status": "revoked"}), 403
    if already_active:
        return jsonify({"error": "node_already_active"}), 409
    if pending_conflict:
        return jsonify({"error": "node_pending_approval"}), 409

    return jsonify({"node_id": node_id, "api_key": api_key, "status": status, "role": role}), 200


@api_bp.get("/sync")
def sync_state():
    node, err = _authenticate_node()
    if err is not None:
        return err

    node_engine_type = str(node.get("engine_type") or "caddy").strip().lower()
    node_role = normalize_node_role(node.get("role"), engine_type=node_engine_type)
    if node_role == "sensor":
        return jsonify({"error": "forbidden_for_role", "role": node_role}), 403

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
    reported_config_etag = (
        request.headers.get("X-Fairway-Config-ETag", "").strip().strip('"')
    )
    heartbeats.record(
        node["id"],
        blocked_delta,
        requests_delta,
        challenged_delta=challenged_delta,
        dropped_delta=dropped_delta,
        synced_etag=reported_etag,
        synced_config_etag=reported_config_etag,
    )

    fleet_cfg = get_fleet_engine_config(ctx["db"])
    node_cfg = parse_node_config_json(node.get("config_json"))
    effective_cfg = resolve_effective_node_config(fleet_cfg, node_cfg)
    cfg_etag = compute_config_etag(effective_cfg)

    resolved_caps = resolve_node_capabilities(
        node.get("capabilities_json"), engine_type=node_engine_type, role=node_role
    )
    raw_scope = (request.args.get("scope") or "").strip().lower()
    if raw_scope not in ("full", "decisions"):
        raw_scope = "full" if resolved_caps["uses_full_snapshot"] else "decisions"

    node_tags = normalize_tags(node.get("tags_json"))
    if raw_scope == "decisions":
        # Central Node Config (enforce_blocklists) overrides local query/capability default when set.
        if "enforce_blocklists" in effective_cfg:
            include_bl = bool(effective_cfg["enforce_blocklists"])
        else:
            q_bl = _parse_bool_arg(request.args.get("include_blocklists"))
            if q_bl is not None:
                include_bl = q_bl
            else:
                include_bl = bool(resolved_caps.get("enforce_blocklists", True))
        snapshot = ctx["cache"].get_decisions_snapshot(
            include_blocklists=include_bl, node_tags=node_tags
        )
    else:
        snapshot = ctx["cache"].get_snapshot(node_tags=node_tags)

    if inm_clean and inm_clean == snapshot.etag:
        resp = Response(status=304)
        resp.headers["ETag"] = f'"{snapshot.etag}"'
        resp.headers["X-Fairway-Config-ETag"] = f'"{cfg_etag}"'
        resp.headers["Cache-Control"] = "no-store"
        return resp

    resp = Response(snapshot.gzip_bytes, status=200, mimetype="application/json")
    resp.headers["Content-Encoding"] = "gzip"
    resp.headers["ETag"] = f'"{snapshot.etag}"'
    resp.headers["X-Fairway-Config-ETag"] = f'"{cfg_etag}"'
    resp.headers["Vary"] = "Accept-Encoding"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@api_bp.get("/enforcer/decisions")
def enforcer_decisions_stream():
    """Incremental delta-stream endpoint for standalone enforcers (active decisions only).

    High-volume kernel/proxy enforcers wanting 20k+ blocklist CIDRs should use
    GET /api/v1/sync?scope=decisions&include_blocklists=1.
    """
    node, err = _authenticate_node()
    if err is not None:
        return err

    node_engine_type = str(node.get("engine_type") or "enforcer").strip().lower()
    node_role = normalize_node_role(node.get("role"), engine_type=node_engine_type)
    if node_role == "sensor":
        return jsonify({"error": "forbidden_for_role", "role": node_role}), 403

    ctx = _ctx()
    db = ctx["db"]
    cache = ctx["cache"]
    heartbeats: HeartbeatTracker = ctx["heartbeats"]
    resolved_caps = resolve_node_capabilities(
        node.get("capabilities_json"), engine_type=node_engine_type, role=node_role
    )
    surface = resolved_caps["surface"]
    include_trusted_proxies = surface == "http"
    node_tags = normalize_tags(node.get("tags_json"))

    default_actions = (
        {"ban", "challenge"} if "challenge" in (resolved_caps.get("enforces") or []) else {"ban"}
    )
    raw_actions = (request.args.get("actions") or "").strip().lower()
    if raw_actions:
        allowed_actions = {
            tok.strip()
            for tok in raw_actions.split(",")
            if tok.strip() in ("ban", "challenge")
        } or default_actions
    else:
        allowed_actions = default_actions

    startup = _parse_bool_arg(request.args.get("startup"))
    raw_since = request.args.get("since")
    since_provided = raw_since is not None and str(raw_since).strip() != ""
    since = _safe_int(raw_since, 0, min_val=0)
    limit = _safe_int(request.args.get("limit"), 5000, min_val=1, max_val=10000)

    now = int(time.time())
    fleet_cfg = get_fleet_engine_config(db)
    node_cfg = parse_node_config_json(node.get("config_json"))
    effective_cfg = resolve_effective_node_config(fleet_cfg, node_cfg)
    cfg_etag = compute_config_etag(effective_cfg)

    def _is_masked(target_str: str, scope_str: str) -> bool:
        if scope_str == "ip":
            return cache.is_allowlisted(
                target_str, include_trusted_proxies=include_trusted_proxies
            )
        try:
            net = ipaddress.ip_network(target_str, strict=False)
            return cache.subnet_overlaps_allowlist(
                net, include_trusted_proxies=include_trusted_proxies
            )
        except ValueError:
            return False

    def _serialize_item(obj: Any, *, dec_id: int | None) -> dict[str, Any]:
        exp = int(obj.expires_at or 0)
        ttl_sec = max(0, exp - now) if exp > 0 else 0
        return {
            "id": dec_id,
            "target": obj.target,
            "scope": obj.scope,
            "action": obj.action,
            "challenge_difficulty": int(obj.challenge_difficulty or 0),
            "source": obj.source,
            "scenario": obj.scenario,
            "reason": obj.reason,
            "expires_at": exp,
            "ttl_sec": ttl_sec,
        }

    with db.fairway_session() as session:
        min_id, max_id, high_water = get_changelog_bounds(session)

        stale_cursor = (
            (min_id > 0 and since < min_id - 1)
            or (min_id == 0 and since != high_water)
            or (since > high_water)
        )
        need_full = bool(startup is True or not since_provided or stale_cursor)
        new_items: list[dict[str, Any]] = []
        deleted_items: list[dict[str, Any]] = []
        has_more = False
        cursor_out = high_water

        if need_full:
            rows = session.scalars(
                select(Decision)
                .where(
                    Decision.action.in_(tuple(allowed_actions)),
                    or_(Decision.expires_at == 0, Decision.expires_at > now),
                )
                .order_by(Decision.id.asc())
                .limit(limit + 1)
            ).all()
            if len(rows) > limit:
                has_more = True
                rows = rows[:limit]
            for d in rows:
                sels = normalize_target_selectors(d.target_engines_json)
                if not selectors_match_node(sels, surface=surface, node_tags=node_tags):
                    continue
                if _is_masked(d.target, d.scope):
                    continue
                new_items.append(_serialize_item(d, dec_id=int(d.id)))
        else:
            cl_rows = session.scalars(
                select(DecisionChangelog)
                .where(DecisionChangelog.id > since)
                .order_by(DecisionChangelog.id.asc())
                .limit(limit + 1)
            ).all()
            if len(cl_rows) > limit:
                has_more = True
                cl_rows = cl_rows[:limit]
            cursor_out = int(cl_rows[-1].id) if cl_rows else since

            latest_by_target: dict[str, DecisionChangelog] = {}
            for row in cl_rows:
                latest_by_target[row.target] = row

            for row in latest_by_target.values():
                if row.op == "delete":
                    deleted_items.append(
                        {
                            "id": int(row.decision_id) if row.decision_id is not None else None,
                            "target": row.target,
                            "scope": row.scope,
                            "action": row.action,
                        }
                    )
                else:
                    sels = normalize_target_selectors(row.target_engines_json)
                    matches = (
                        row.action in allowed_actions
                        and selectors_match_node(sels, surface=surface, node_tags=node_tags)
                        and (int(row.expires_at or 0) == 0 or int(row.expires_at or 0) > now)
                        and not _is_masked(row.target, row.scope)
                    )
                    if matches:
                        new_items.append(
                            _serialize_item(
                                row,
                                dec_id=int(row.decision_id) if row.decision_id is not None else None,
                            )
                        )
                    else:
                        # Decision was re-scoped away from this enforcer or allowlisted -> tell enforcer to drop it
                        deleted_items.append(
                            {
                                "id": int(row.decision_id) if row.decision_id is not None else None,
                                "target": row.target,
                                "scope": row.scope,
                                "action": row.action,
                            }
                        )

    blocked_delta = _parse_int_header("X-Fairway-Blocked-Delta")
    challenged_delta = _parse_int_header("X-Fairway-Challenged-Delta")
    requests_delta = _parse_int_header("X-Fairway-Requests-Delta")
    reported_config_etag = (
        request.headers.get("X-Fairway-Config-ETag", "").strip().strip('"')
    )
    heartbeats.record(
        node["id"],
        blocked_delta,
        requests_delta,
        challenged_delta=challenged_delta,
        synced_etag=f"stream:{cursor_out}",
        synced_config_etag=reported_config_etag,
    )

    resp = jsonify(
        {
            "full_sync": need_full,
            "cursor": cursor_out,
            "has_more": has_more,
            "server_time": now,
            "surface": surface,
            "tags": list(node_tags),
            "new": new_items,
            "deleted": deleted_items,
        }
    )
    resp.headers["X-Fairway-Config-ETag"] = f'"{cfg_etag}"'
    resp.headers["Cache-Control"] = "no-store"
    return resp


@api_bp.get("/nodes/me/config")
def get_my_node_config():
    node, err = _authenticate_node()
    if err is not None:
        return err

    ctx = _ctx()
    node_engine_type = str(node.get("engine_type") or "caddy").strip().lower()
    node_role = normalize_node_role(node.get("role"), engine_type=node_engine_type)
    fleet_cfg = get_fleet_engine_config(ctx["db"])
    node_cfg = parse_node_config_json(node.get("config_json"))
    effective_cfg = resolve_effective_node_config(fleet_cfg, node_cfg)
    cfg_etag = compute_config_etag(effective_cfg)

    if node_role == "sensor":
        reported_cfg = request.headers.get("X-Fairway-Config-ETag", "").strip().strip('"') or cfg_etag
        ctx["heartbeats"].record(node["id"], 0, 0, synced_config_etag=reported_cfg)

    inm = request.headers.get("If-None-Match", "").strip()
    if inm.startswith("W/"):
        inm = inm[2:].strip()
    inm_clean = inm.strip('"')
    if inm_clean and inm_clean == cfg_etag:
        resp = Response(status=304)
        resp.headers["ETag"] = f'"{cfg_etag}"'
        resp.headers["X-Fairway-Config-ETag"] = f'"{cfg_etag}"'
        resp.headers["Cache-Control"] = "no-store"
        return resp

    resp = jsonify({"config_etag": cfg_etag, "config": effective_cfg})
    resp.headers["ETag"] = f'"{cfg_etag}"'
    resp.headers["X-Fairway-Config-ETag"] = f'"{cfg_etag}"'
    resp.headers["Cache-Control"] = "no-store"
    return resp


@api_bp.post("/events")
def ingest_events():
    node, err = _authenticate_node()
    if err is not None:
        return err

    node_engine_type = str(node.get("engine_type") or "caddy").strip().lower()
    node_role = normalize_node_role(node.get("role"), engine_type=node_engine_type)
    if node_role == "enforcer":
        return jsonify({"error": "forbidden_for_role", "role": node_role}), 403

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
    resolved_caps = resolve_node_capabilities(
        node.get("capabilities_json"), engine_type=node_engine_type, role=node_role
    )
    default_collects = resolved_caps.get("collects") or []
    default_engine = (
        default_collects[0]
        if default_collects
        else ("http" if node_engine_type == "caddy" else "ssh")
    )
    http_rows_to_insert: list[dict[str, Any]] = []
    sec_rows_to_insert: list[dict[str, Any]] = []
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

        ev_engine = normalize_service_name(ev.get("engine") or default_engine)
        if not ev_engine or not SERVICE_NAME_RE.match(ev_engine):
            continue

        raw_ts = ev.get("ts")
        ts = _safe_int(raw_ts, now) if raw_ts not in (None, "", 0) else now
        if ts <= 0:
            ts = now
        # Clamp clock-skewed event timestamps so a skewed node cannot wipe Redis sliding windows
        # or insert far-future telemetry rows that evade retention pruning.
        if ts < now - 300:
            ts = now - 300
        elif ts > now + 60:
            ts = now + 60

        raw_ref_id = str(ev.get("ref_id") or "").strip()[:32]
        ref_id = raw_ref_id if REF_ID_RE.match(raw_ref_id) else ""

        country = ""
        asn_org = ""
        if geoip is not None:
            country, asn_org = geoip.lookup(ip)

        if ev_engine == "http":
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
            latency_ms = _safe_int(ev.get("latency_ms"), 0, min_val=0, max_val=2_147_483_647)
            ua = str(ev.get("ua") or "")[:512]
            rule_id = str(ev.get("rule_id") or "")[:128]
            action = str(ev.get("action") or "allow")[:32]

            http_rows_to_insert.append(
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
                    "engine": "http",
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
        else:
            raw_ev_type = str(ev.get("event_type") or "").strip().lower()
            if not EVENT_TYPE_RE.match(raw_ev_type):
                continue
            host = str(ev.get("host") or node["name"])[:255]
            service = str(ev.get("service") or ("sshd" if ev_engine == "ssh" else ev_engine))[:64]
            username = str(ev.get("username") or "").strip()[:128]
            port = _safe_int(ev.get("port"), 0, min_val=0, max_val=65535)
            action = str(ev.get("action") or "observed").strip().lower()[:32] or "observed"
            rule_id = str(ev.get("rule_id") or "")[:128]
            message = re.sub(r"[\x00-\x1f\x7f]+", " ", str(ev.get("message") or "")).strip()[:512]
            attributes = _sanitize_event_attributes(ev.get("attributes"))
            attributes_json = json.dumps(attributes, sort_keys=True, separators=(",", ":"))

            sec_rows_to_insert.append(
                {
                    "ts": ts,
                    "node_id": node["id"],
                    "node_name": node["name"],
                    "engine": ev_engine,
                    "event_type": raw_ev_type,
                    "ip": ip,
                    "country": country,
                    "asn_org": asn_org,
                    "service": service,
                    "username": username,
                    "port": port,
                    "action": action,
                    "rule_id": rule_id,
                    "message": message,
                    "attributes_json": attributes_json,
                    "ref_id": ref_id,
                }
            )
            enriched_events.append(
                {
                    "engine": ev_engine,
                    "event_type": raw_ev_type,
                    "ts": ts,
                    "ip": ip,
                    "country": country,
                    "asn_org": asn_org,
                    "host": host,
                    "service": service,
                    "username": username,
                    "port": port,
                    "action": action,
                    "rule_id": rule_id,
                    "message": message,
                    "attributes": attributes,
                    "ref_id": ref_id,
                }
            )

    if http_rows_to_insert or sec_rows_to_insert:
        with db.logs_tx() as session:
            if http_rows_to_insert:
                session.execute(insert(AccessLog), http_rows_to_insert)
            if sec_rows_to_insert:
                session.execute(insert(SecurityEvent), sec_rows_to_insert)

    if engine is not None and enriched_events:
        engine.process_batch(node["name"], enriched_events)

    accepted = len(http_rows_to_insert) + len(sec_rows_to_insert)
    if node_role == "sensor" and accepted > 0:
        ctx["heartbeats"].record(node["id"], 0, accepted)

    return jsonify({"accepted": accepted}), 202
