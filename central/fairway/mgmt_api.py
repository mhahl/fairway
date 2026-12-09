"""Automation REST API (/api/v1/*) authenticated via DB-managed Bearer API tokens (fwt_*)."""

from concurrent.futures import ThreadPoolExecutor
from functools import wraps
import hashlib
import ipaddress
import json
import posixpath
import re
import secrets
import time
from typing import Any

from flask import Blueprint, Response, current_app, g, jsonify, request
from sqlalchemy import case, delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
import yaml

from .db import DEDICATED_SETTING_ENV_VARS
from .engine import host_matches_patterns
from .feeds import (
    VALID_FEED_FORMATS,
    VALID_FEED_KINDS,
    lookup_ip_in_blocklists,
    preview_feed_impact,
    refresh_blocklist,
)
from .models import (
    AccessLog,
    Alert,
    Allowlist,
    ApiToken,
    Blocklist,
    BlocklistEntry,
    Decision,
    Node,
    PowPolicy,
    Scenario,
    URLRule,
)
from .node_config import (
    compute_config_etag,
    dump_node_config_json,
    get_fleet_engine_config,
    normalize_node_config,
    parse_node_config_json,
    resolve_effective_node_config,
)
from .rule_catalog import (
    classify_scenario,
    classify_url_rule,
    get_builtin_catalog,
)
from .yaml_io import (
    export_blocklists_yaml,
    export_engine_configs_yaml,
    export_pow_yaml,
    export_rules_yaml,
    export_yaml,
    import_yaml,
    upsert_blocklist_from_yaml,
    upsert_pow_policy_from_yaml,
    upsert_scenario_from_yaml,
    upsert_url_rule_from_yaml,
    validate_yaml_diff,
)

mgmt_api_bp = Blueprint("mgmt_api", __name__, url_prefix="/api/v1")

TOKEN_PREFIX = "fwt_"
ALL_API_SCOPES: tuple[str, ...] = (
    "*",
    "read",
    "write",
    "decisions:read",
    "decisions:write",
    "rules:read",
    "rules:write",
    "scenarios:read",
    "scenarios:write",
    "blocklists:read",
    "blocklists:write",
    "pow:read",
    "pow:write",
    "nodes:read",
    "nodes:write",
    "allowlists:read",
    "allowlists:write",
    "yaml:read",
    "yaml:write",
    "settings:read",
    "settings:write",
    "alerts:read",
    "logs:read",
    "tokens:admin",
)
VALID_API_SCOPES = frozenset(ALL_API_SCOPES)
SECRET_SETTING_KEYS = frozenset(DEDICATED_SETTING_ENV_VARS.keys())
EDITABLE_SETTINGS_ALLOWLIST = frozenset(
    {
        "auto_approve_nodes",
        "log_retention_days",
        "alert_retention_days",
        "progressive_bans",
        "subnet_escalation_enabled",
        "pow_default_difficulty",
        "pow_cookie_ttl_sec",
        "pow_exempt_paths",
        "pow_exempt_static_assets",
        "smtp_host",
        "smtp_port",
        "smtp_username",
        "smtp_password",
        "smtp_from_addr",
        "smtp_to_addrs",
        "smtp_use_tls",
        "telegram_bot_token",
        "telegram_chat_id",
        "notify_on_ban",
        "notify_on_node_offline",
        "fleet_engine_config",
    }
)
RANGE_SECONDS = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
_LAST_USED_THROTTLE_SEC = 60
_REF_ID_RE = re.compile(r"^fw-[0-9a-fA-F]{4,16}$")


def _ctx() -> dict[str, Any]:
    return current_app.extensions["fairway"]


def _err(code: str, message: str, status: int = 400):
    return jsonify({"error": code, "message": message}), status


def _parse_int(
    raw: Any,
    default: int,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    try:
        val = int(raw)
    except (TypeError, ValueError):
        val = default
    if min_val is not None and val < min_val:
        val = min_val
    if max_val is not None and val > max_val:
        val = max_val
    return val


def _parse_paging(default_per_page: int = 50, max_per_page: int = 200) -> tuple[int, int]:
    page = _parse_int(request.args.get("p") or request.args.get("page"), 1, min_val=1)
    per_page = _parse_int(
        request.args.get("per_page") or request.args.get("limit"),
        default_per_page,
        min_val=1,
        max_val=max_per_page,
    )
    return page, per_page


def _exact_pagination(page: int, per_page: int, total: int) -> dict[str, Any]:
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(page, total_pages))
    return {
        "page": page,
        "per_page": per_page,
        "total": total,
        "total_pages": total_pages,
        "has_prev": page > 1,
        "has_next": page < total_pages,
    }


def _lookahead_pagination(page: int, per_page: int, has_next: bool) -> dict[str, Any]:
    return {
        "page": page,
        "per_page": per_page,
        "total": None,
        "total_pages": None,
        "has_prev": page > 1,
        "has_next": bool(has_next),
    }


def _model_dict(obj: Any) -> dict[str, Any]:
    return {c.name: getattr(obj, c.name) for c in obj.__table__.columns}


def _json_body() -> dict[str, Any] | None:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


# ---------------------------------------------------------------------------
# Token Management Helpers (shared with ui.py Settings page)
# ---------------------------------------------------------------------------


def hash_api_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def normalize_api_scopes(raw_scopes: Any) -> list[str]:
    if raw_scopes is None:
        raise ValueError("At least one scope is required")
    if isinstance(raw_scopes, str):
        items = [s.strip() for s in re.split(r"[\s,]+", raw_scopes) if s.strip()]
    elif isinstance(raw_scopes, list):
        items = [str(s).strip() for s in raw_scopes if str(s).strip()]
    else:
        raise ValueError("scopes must be a list of scope strings")
    if not items:
        raise ValueError("At least one scope is required")
    unknown = [s for s in items if s not in VALID_API_SCOPES]
    if unknown:
        raise ValueError(f"Unknown scope(s): {', '.join(sorted(set(unknown)))}")
    if "*" in items:
        return ["*"]
    return list(dict.fromkeys(items))


def token_has_scope(scopes: list[str], required: str) -> bool:
    if "*" in scopes:
        return True
    if required == "read":
        return "read" in scopes or "write" in scopes
    if required.endswith(":read"):
        res = required.split(":", 1)[0]
        return (
            "read" in scopes
            or "write" in scopes
            or required in scopes
            or f"{res}:write" in scopes
        )
    if required.endswith(":write"):
        return "write" in scopes or required in scopes
    return required in scopes


def serialize_api_token(row: ApiToken | dict[str, Any], *, now: int | None = None) -> dict[str, Any]:
    now_ts = int(time.time()) if now is None else now
    d = _model_dict(row) if isinstance(row, ApiToken) else dict(row)
    try:
        scopes = json.loads(d.get("scopes_json") or '["*"]')
    except (TypeError, ValueError):
        scopes = ["*"]
    revoked = bool(d.get("revoked"))
    expires_at = int(d.get("expires_at") or 0)
    expired = bool(expires_at > 0 and expires_at <= now_ts)
    status = "revoked" if revoked else ("expired" if expired else "active")
    return {
        "id": d["id"],
        "name": d["name"],
        "token_prefix": d["token_prefix"],
        "scopes": scopes,
        "created_by": d.get("created_by") or "",
        "created_at": int(d.get("created_at") or 0),
        "expires_at": expires_at,
        "last_used_at": int(d.get("last_used_at") or 0),
        "last_used_ip": d.get("last_used_ip") or "",
        "revoked": revoked,
        "status": status,
    }


def create_api_token(
    db,
    *,
    name: str,
    scopes: Any = None,
    expires_in_days: int | None = None,
    expires_at: int | None = None,
    created_by: str = "",
) -> tuple[dict[str, Any], str]:
    clean_name = (name or "").strip()
    if not clean_name:
        raise ValueError("Token name is required")
    if len(clean_name) > 80:
        raise ValueError("Token name must be 80 characters or fewer")
    clean_scopes = normalize_api_scopes(scopes)
    now = int(time.time())
    if expires_at is not None:
        exp_ts = max(0, int(expires_at))
    elif expires_in_days is not None and int(expires_in_days) > 0:
        exp_ts = now + int(expires_in_days) * 86400
    else:
        exp_ts = 0

    raw_token = f"{TOKEN_PREFIX}{secrets.token_hex(24)}"
    tok_id = f"tok_{secrets.token_hex(8)}"
    row = ApiToken(
        id=tok_id,
        name=clean_name,
        token_prefix=raw_token[:12],
        token_hash=hash_api_token(raw_token),
        scopes_json=json.dumps(clean_scopes),
        created_by=(created_by or "")[:120],
        created_at=now,
        expires_at=exp_ts,
        last_used_at=0,
        last_used_ip="",
        revoked=0,
    )
    with db.fairway_tx() as session:
        session.add(row)
    return serialize_api_token(row, now=now), raw_token


def _extract_bearer_token() -> str:
    auth = request.headers.get("Authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.headers.get("X-API-Key", "").strip()


def _client_ip() -> str:
    xff = request.headers.get("X-Forwarded-For", "").strip()
    if xff:
        return xff.split(",")[0].strip()[:64]
    return (request.remote_addr or "")[:64]


def require_api_token(required_scope: str = "read"):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            raw = _extract_bearer_token()
            if not raw:
                return _err("unauthorized", "Missing Bearer API token", 401)
            if not raw.startswith(TOKEN_PREFIX):
                return _err(
                    "invalid_token",
                    "Invalid API token prefix (expected fwt_* automation token)",
                    401,
                )
            tok_hash = hash_api_token(raw)
            now = int(time.time())
            db = _ctx()["db"]
            with db.fairway_session() as session:
                tok_obj = session.scalar(
                    select(ApiToken).where(ApiToken.token_hash == tok_hash)
                )
                if tok_obj is None:
                    return _err("invalid_token", "API token not found", 401)
                tok_data = serialize_api_token(tok_obj, now=now)

            if tok_data["revoked"]:
                return _err("token_revoked", "API token has been revoked", 401)
            if tok_data["status"] == "expired":
                return _err("token_expired", "API token has expired", 401)
            if not token_has_scope(tok_data["scopes"], required_scope):
                return _err(
                    "insufficient_scope",
                    f"Token lacks required scope '{required_scope}'",
                    403,
                )

            if now - tok_data["last_used_at"] >= _LAST_USED_THROTTLE_SEC:
                ip_addr = _client_ip()
                try:
                    with db.fairway_tx() as session:
                        session.execute(
                            update(ApiToken)
                            .where(ApiToken.id == tok_data["id"])
                            .values(last_used_at=now, last_used_ip=ip_addr)
                        )
                    tok_data["last_used_at"] = now
                    tok_data["last_used_ip"] = ip_addr
                except Exception:
                    pass

            g.api_token = tok_data
            return fn(*args, **kwargs)

        return wrapper

    return decorator


# ---------------------------------------------------------------------------
# Serializers
# ---------------------------------------------------------------------------


def _serialize_url_rule(r: URLRule | dict[str, Any]) -> dict[str, Any]:
    d = _model_dict(r) if isinstance(r, URLRule) else dict(r)
    return {
        "id": d["id"],
        "name": d["name"],
        "category": d["category"],
        "target": d["target"],
        "header_name": d["header_name"],
        "match_type": d["match_type"],
        "negate": bool(d["negate"]),
        "patterns": json.loads(d.get("patterns_json") or "[]"),
        "methods": json.loads(d.get("methods_json") or "[]"),
        "include_hosts": json.loads(d.get("include_hosts_json") or "[]"),
        "exclude_hosts": json.loads(d.get("exclude_hosts_json") or "[]"),
        "include_paths": json.loads(d.get("include_paths_json") or "[]"),
        "exclude_paths": json.loads(d.get("exclude_paths_json") or "[]"),
        "include_countries": json.loads(d.get("include_countries_json") or "[]"),
        "exclude_countries": json.loads(d.get("exclude_countries_json") or "[]"),
        "include_asns": json.loads(d.get("include_asns_json") or "[]"),
        "exclude_asns": json.loads(d.get("exclude_asns_json") or "[]"),
        "include_cidrs": json.loads(d.get("include_cidrs_json") or "[]"),
        "exclude_cidrs": json.loads(d.get("exclude_cidrs_json") or "[]"),
        "action": d["action"],
        "block_status": int(d.get("block_status") or 0),
        "challenge_difficulty": int(d.get("challenge_difficulty") or 0),
        "rate_limit_requests": int(d.get("rate_limit_requests") or 0),
        "rate_limit_window_sec": int(d.get("rate_limit_window_sec") or 0),
        "count_threshold": int(d.get("count_threshold") or 3),
        "count_window_sec": int(d.get("count_window_sec") or 300),
        "ban_duration_sec": int(d.get("ban_duration_sec") or 86400),
        "expires_at": int(d.get("expires_at") or 0),
        "enabled": bool(d.get("enabled")),
        "dry_run": bool(d.get("dry_run")),
    }


def _serialize_scenario(r: Scenario | dict[str, Any]) -> dict[str, Any]:
    d = _model_dict(r) if isinstance(r, Scenario) else dict(r)
    return {
        "id": d["id"],
        "name": d["name"],
        "category": d["category"],
        "kind": d["kind"],
        "group_by": d["group_by"],
        "metric": d["metric"],
        "match": json.loads(d.get("match_json") or "{}"),
        "threshold": int(d["threshold"]),
        "window_sec": int(d["window_sec"]),
        "distinct_paths": bool(d.get("distinct_paths")),
        "ignore_static_assets": bool(d.get("ignore_static_assets")),
        "methods": json.loads(d.get("methods_json") or "[]"),
        "include_hosts": json.loads(d.get("include_hosts_json") or "[]"),
        "exclude_hosts": json.loads(d.get("exclude_hosts_json") or "[]"),
        "include_paths": json.loads(d.get("include_paths_json") or "[]"),
        "exclude_paths": json.loads(d.get("exclude_paths_json") or "[]"),
        "include_countries": json.loads(d.get("include_countries_json") or "[]"),
        "exclude_countries": json.loads(d.get("exclude_countries_json") or "[]"),
        "include_asns": json.loads(d.get("include_asns_json") or "[]"),
        "exclude_asns": json.loads(d.get("exclude_asns_json") or "[]"),
        "include_cidrs": json.loads(d.get("include_cidrs_json") or "[]"),
        "exclude_cidrs": json.loads(d.get("exclude_cidrs_json") or "[]"),
        "action": d["action"],
        "challenge_difficulty": int(d.get("challenge_difficulty") or 0),
        "ban_duration_sec": int(d.get("ban_duration_sec") or 14400),
        "cooldown_sec": int(d.get("cooldown_sec") or 0),
        "expires_at": int(d.get("expires_at") or 0),
        "enabled": bool(d.get("enabled")),
        "dry_run": bool(d.get("dry_run")),
    }


def _serialize_blocklist(r: Blocklist | dict[str, Any]) -> dict[str, Any]:
    d = _model_dict(r) if isinstance(r, Blocklist) else dict(r)
    return {
        "id": d["id"],
        "name": d["name"],
        "kind": d["kind"],
        "url": d["url"],
        "format": d["format"],
        "has_auth": bool(d.get("auth_header")),
        "action": d["action"],
        "enabled": bool(d.get("enabled")),
        "refresh_minutes": int(d.get("refresh_minutes") or 60),
        "min_score": int(d.get("min_score") or 0),
        "entry_count": int(d.get("entry_count") or 0),
        "last_fetched": int(d.get("last_fetched") or 0),
        "last_error": d.get("last_error") or "",
    }


def _serialize_pow_policy(r: PowPolicy | dict[str, Any]) -> dict[str, Any]:
    d = _model_dict(r) if isinstance(r, PowPolicy) else dict(r)
    return {
        "id": d["id"],
        "name": d["name"],
        "difficulty": int(d.get("difficulty") or 4),
        "mode": d.get("mode") or "auto",
        "include_hosts": json.loads(d.get("include_hosts_json") or "[]"),
        "exclude_hosts": json.loads(d.get("exclude_hosts_json") or "[]"),
        "exempt_paths": json.loads(d.get("exempt_paths_json") or "[]"),
        "exempt_user_agents": json.loads(d.get("exempt_user_agents_json") or "[]"),
        "exempt_static_assets": bool(d.get("exempt_static_assets")),
        "enabled": bool(d.get("enabled")),
        "dry_run": bool(d.get("dry_run")),
    }


def _serialize_node(
    r: Node | dict[str, Any],
    *,
    overlay: dict[str, dict[str, Any]],
    fleet_etag: str,
    now: int,
    fleet_engine_cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    d = _model_dict(r) if isinstance(r, Node) else dict(r)
    d.pop("api_key_hash", None)
    raw_cfg_json = d.pop("config_json", "{}")
    d["description"] = str(d.get("description") or "")
    d["synced_config_etag"] = str(d.get("synced_config_etag") or "")
    ov = overlay.get(d["id"])
    if ov:
        d["last_seen"] = max(int(d.get("last_seen") or 0), int(ov.get("last_seen") or 0))
        d["total_blocked"] = int(d.get("total_blocked") or 0) + int(ov.get("blocked") or 0)
        d["total_challenged"] = int(d.get("total_challenged") or 0) + int(ov.get("challenged") or 0)
        d["total_requests"] = int(d.get("total_requests") or 0) + int(ov.get("requests") or 0)
        d["total_dropped"] = int(d.get("total_dropped") or 0) + int(ov.get("dropped") or 0)
        if ov.get("synced_etag"):
            d["synced_etag"] = ov["synced_etag"]
        if ov.get("synced_config_etag"):
            d["synced_config_etag"] = str(ov["synced_config_etag"])
    node_cfg = parse_node_config_json(raw_cfg_json)
    effective_cfg = resolve_effective_node_config(fleet_engine_cfg or {}, node_cfg)
    cfg_etag = compute_config_etag(effective_cfg)
    d["config"] = node_cfg
    d["effective_config"] = effective_cfg
    d["config_etag"] = cfg_etag
    if not d["synced_config_etag"]:
        d["config_sync_state"] = "initial"
    elif d["synced_config_etag"] == cfg_etag:
        d["config_sync_state"] = "synced"
    else:
        d["config_sync_state"] = "pending"
    age = now - int(d["last_seen"]) if int(d["last_seen"]) > 0 else None
    if d["status"] == "pending":
        health = "pending"
    elif d["status"] == "revoked":
        health = "revoked"
    elif age is None or age >= 300:
        health = "offline"
    elif age >= 60:
        health = "stale"
    else:
        health = "online"
    d["health"] = health
    d["last_seen_age_sec"] = age
    d["in_sync"] = bool(fleet_etag and d.get("synced_etag") == fleet_etag)
    return d


# ---------------------------------------------------------------------------
# 1. Meta & Discovery
# ---------------------------------------------------------------------------


@mgmt_api_bp.get("/me")
@require_api_token("read")
def api_me():
    return jsonify({"token": g.api_token})


@mgmt_api_bp.get("/status")
@require_api_token("read")
def api_status():
    from . import __version__

    ctx = _ctx()
    db = ctx["db"]
    now = int(time.time())
    with db.fairway_session() as session:
        counts = {
            "alerts_24h": int(
                session.scalar(
                    select(func.count()).select_from(Alert).where(Alert.created_at >= now - 86400)
                )
                or 0
            ),
            "active_decisions": int(
                session.scalar(
                    select(func.count())
                    .select_from(Decision)
                    .where(
                        Decision.action.in_(("ban", "challenge")),
                        or_(Decision.expires_at == 0, Decision.expires_at > now),
                    )
                )
                or 0
            ),
            "url_rules": int(session.scalar(select(func.count()).select_from(URLRule)) or 0),
            "scenarios": int(session.scalar(select(func.count()).select_from(Scenario)) or 0),
            "blocklists": int(session.scalar(select(func.count()).select_from(Blocklist)) or 0),
            "pow_policies": int(session.scalar(select(func.count()).select_from(PowPolicy)) or 0),
            "allowlists": int(session.scalar(select(func.count()).select_from(Allowlist)) or 0),
            "nodes": int(session.scalar(select(func.count()).select_from(Node)) or 0),
        }
    return jsonify(
        {
            "version": __version__,
            "fleet_etag": ctx["cache"].get_etag(rebuild=False),
            "postgres": "ok" if db.ping() else "error",
            "redis": "ok" if ctx["redis"].ping() else "error",
            "counts": counts,
            "timestamp": now,
        }
    )


@mgmt_api_bp.get("/openapi.json")
@require_api_token("read")
def api_openapi():
    from . import __version__

    paths: dict[str, Any] = {}
    for rule in sorted(current_app.url_map.iter_rules(), key=lambda r: r.rule):
        if not rule.rule.startswith("/api/v1/"):
            continue
        oa_path = re.sub(r"<(?:[^:>]+:)?([^>]+)>", r"{\1}", rule.rule)
        methods = sorted(m.lower() for m in rule.methods if m not in ("HEAD", "OPTIONS"))
        entry = paths.setdefault(oa_path, {})
        for m in methods:
            tag = rule.rule.split("/")[3] if len(rule.rule.split("/")) > 3 else "meta"
            entry[m] = {
                "operationId": f"{rule.endpoint}_{m}",
                "tags": [tag],
                "security": [{"bearerAuth": []}],
                "responses": {
                    "200": {"description": "OK"},
                    "401": {"description": "Unauthorized"},
                    "403": {"description": "Insufficient scope"},
                },
            }
    return jsonify(
        {
            "openapi": "3.1.0",
            "info": {
                "title": "Fairway Automation API",
                "version": __version__,
                "description": "Programmatic REST API for managing all Fairway Central components.",
            },
            "components": {
                "securitySchemes": {
                    "bearerAuth": {
                        "type": "http",
                        "scheme": "bearer",
                        "bearerFormat": "fwt_*",
                    }
                }
            },
            "paths": paths,
        }
    )


# ---------------------------------------------------------------------------
# 2. Decisions
# ---------------------------------------------------------------------------


@mgmt_api_bp.get("/decisions")
@require_api_token("decisions:read")
def api_list_decisions():
    ctx = _ctx()
    db = ctx["db"]
    cache = ctx["cache"]
    now = int(time.time())
    page, per_page = _parse_paging(default_per_page=50)
    action_filter = (request.args.get("action") or "all").strip().lower()
    source_filter = (request.args.get("source") or "all").strip().lower()
    q = (request.args.get("q") or "").strip()

    conditions = [
        Decision.action.in_(("ban", "challenge")),
        or_(Decision.expires_at == 0, Decision.expires_at > now),
    ]
    if action_filter in ("ban", "challenge"):
        conditions.append(Decision.action == action_filter)
    if source_filter in ("manual", "url_rule", "scenario"):
        conditions.append(Decision.source == source_filter)
    if q:
        like = f"%{q}%"
        conditions.append(
            or_(
                Decision.target.ilike(like),
                Decision.scenario.ilike(like),
                Decision.reason.ilike(like),
            )
        )

    with db.fairway_session() as session:
        total = int(session.scalar(select(func.count(Decision.id)).where(*conditions)) or 0)
        pg = _exact_pagination(page, per_page, total)
        offset = (pg["page"] - 1) * per_page
        objs = session.scalars(
            select(Decision)
            .where(*conditions)
            .order_by(Decision.created_at.desc(), Decision.id.desc())
            .limit(per_page)
            .offset(offset)
        ).all()

    items = []
    for d in objs:
        item = _model_dict(d)
        if item.get("scope") == "ip":
            item["allowlisted"] = cache.is_allowlisted(item["target"])
        else:
            try:
                item["allowlisted"] = cache.subnet_overlaps_allowlist(
                    ipaddress.ip_network(item["target"], strict=False)
                )
            except ValueError:
                item["allowlisted"] = False
        items.append(item)
    return jsonify({"items": items, "pagination": pg})


@mgmt_api_bp.post("/decisions")
@require_api_token("decisions:write")
def api_create_decision():
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    raw_target = str(body.get("target") or "").strip()
    decision_action = str(body.get("action") or "ban").strip().lower()
    if decision_action not in ("ban", "challenge"):
        return _err("invalid_action", "action must be 'ban' or 'challenge'", 400)
    duration_sec = _parse_int(body.get("duration_sec"), 86400, min_val=0)
    default_reason = (
        "API Compute Challenge" if decision_action == "challenge" else "API ban"
    )
    scenario_tag = str(body.get("scenario") or "").strip() or (
        "manual_challenge" if decision_action == "challenge" else "manual_ban"
    )
    reason = str(body.get("reason") or "").strip() or default_reason

    try:
        net = ipaddress.ip_network(raw_target, strict=False)
    except ValueError:
        return _err("invalid_target", "Invalid IP or CIDR target", 400)
    if (net.version == 4 and net.prefixlen < 8) or (net.version == 6 and net.prefixlen < 24):
        return _err(
            "prefix_too_broad",
            f"Prefix /{net.prefixlen} is too broad (minimum /8 IPv4, /24 IPv6)",
            400,
        )

    if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
        target = str(net.network_address)
        scope = "ip"
    else:
        target = str(net)
        scope = "cidr"

    ctx = _ctx()
    db = ctx["db"]
    cache = ctx["cache"]
    geoip = ctx.get("geoip")
    now = int(time.time())
    expires_at = 0 if duration_sec <= 0 else now + duration_sec
    country, asn_org = geoip.lookup(str(net.network_address)) if geoip else ("", "")

    with db.fairway_tx() as session:
        stmt = db.upsert(Decision).values(
            target=target,
            scope=scope,
            action=decision_action,
            reason=reason,
            scenario=scenario_tag,
            source="manual",
            country=country,
            asn_org=asn_org,
            offense_count=1,
            created_at=now,
            expires_at=expires_at,
        )
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=[Decision.target],
                set_={
                    "scope": stmt.excluded.scope,
                    "action": stmt.excluded.action,
                    "reason": stmt.excluded.reason,
                    "scenario": stmt.excluded.scenario,
                    "source": "manual",
                    "country": stmt.excluded.country,
                    "asn_org": stmt.excluded.asn_org,
                    "created_at": stmt.excluded.created_at,
                    "expires_at": stmt.excluded.expires_at,
                },
            )
        )
        row = session.scalar(select(Decision).where(Decision.target == target))
        item = _model_dict(row) if row else {}
    cache.mark_decisions_dirty()
    item["allowlisted"] = (
        cache.is_allowlisted(target) if scope == "ip" else cache.subnet_overlaps_allowlist(net)
    )
    return jsonify({"decision": item}), 201


@mgmt_api_bp.post("/decisions/bulk")
@require_api_token("decisions:write")
def api_bulk_decisions():
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    op = str(body.get("op") or "").strip().lower()
    if op not in ("revoke", "extend", "ban", "challenge"):
        return _err("invalid_op", "op must be revoke, extend, ban, or challenge", 400)
    raw_ids = body.get("ids") or []
    if not isinstance(raw_ids, list):
        return _err("invalid_ids", "ids must be a list of integers", 400)
    dec_ids: list[int] = []
    for x in raw_ids:
        try:
            did = int(x)
            if did > 0 and did not in dec_ids:
                dec_ids.append(did)
        except (TypeError, ValueError):
            continue
        if len(dec_ids) >= 500:
            break
    if not dec_ids:
        return _err("empty_ids", "No valid decision IDs provided", 400)

    duration_sec = _parse_int(body.get("duration_sec"), 86400, min_val=0)
    now = int(time.time())
    expires_at = 0 if duration_sec <= 0 else now + duration_sec
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        if op == "revoke":
            res = session.execute(delete(Decision).where(Decision.id.in_(dec_ids)))
        elif op == "extend":
            res = session.execute(
                update(Decision).where(Decision.id.in_(dec_ids)).values(expires_at=expires_at)
            )
        else:
            res = session.execute(
                update(Decision)
                .where(Decision.id.in_(dec_ids))
                .values(action=op, expires_at=expires_at)
            )
        affected = int(res.rowcount or 0)
    ctx["cache"].mark_decisions_dirty()
    return jsonify({"op": op, "affected": affected})


@mgmt_api_bp.delete("/decisions/<int:decision_id>")
@require_api_token("decisions:write")
def api_delete_decision(decision_id: int):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        dec = session.get(Decision, decision_id)
        if dec is None:
            return _err("not_found", f"Decision {decision_id} not found", 404)
        target = dec.target
        session.delete(dec)
    ctx["cache"].mark_decisions_dirty()
    return jsonify({"deleted": True, "id": decision_id, "target": target})


@mgmt_api_bp.delete("/decisions/target")
@require_api_token("decisions:write")
def api_delete_decision_by_target():
    raw_target = (request.args.get("target") or "").strip()
    if not raw_target:
        body = _json_body()
        if body:
            raw_target = str(body.get("target") or "").strip()
    if not raw_target:
        return _err("missing_target", "target query param or JSON field is required", 400)
    normalized = raw_target
    try:
        net = ipaddress.ip_network(raw_target, strict=False)
        if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
            normalized = str(net.network_address)
        else:
            normalized = str(net)
    except ValueError:
        pass
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            delete(Decision).where(or_(Decision.target == normalized, Decision.target == raw_target))
        )
        deleted = int(res.rowcount or 0)
    ctx["cache"].mark_decisions_dirty()
    return jsonify({"deleted": deleted, "target": normalized})


@mgmt_api_bp.get("/decisions/check")
@require_api_token("decisions:read")
def api_check_ip():
    ip_str = (request.args.get("ip") or "").strip()
    if not ip_str:
        return _err("missing_ip", "ip query parameter is required", 400)
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return _err("invalid_ip", f"Invalid IP address: {ip_str}", 400)
    ctx = _ctx()
    db = ctx["db"]
    cache = ctx["cache"]
    now = int(time.time())
    norm_ip = str(addr)
    allowlisted = cache.is_allowlisted(norm_ip)
    bl_result = lookup_ip_in_blocklists(db, cache, norm_ip)

    active_matches: list[dict[str, Any]] = []
    with db.fairway_session() as session:
        rows = session.scalars(
            select(Decision).where(
                Decision.action.in_(("ban", "challenge")),
                or_(Decision.expires_at == 0, Decision.expires_at > now),
            )
        ).all()
        for d in rows:
            if d.scope == "ip" and d.target == norm_ip:
                active_matches.append(_model_dict(d))
            elif d.scope == "cidr":
                try:
                    if addr in ipaddress.ip_network(d.target, strict=False):
                        active_matches.append(_model_dict(d))
                except ValueError:
                    continue

    return jsonify(
        {
            "ip": norm_ip,
            "allowlisted": allowlisted,
            "active_decisions": active_matches,
            "blocklist_matches": bl_result.get("matches", []),
            "effective_action": (
                "allow"
                if allowlisted
                else (
                    active_matches[0]["action"]
                    if active_matches
                    else (bl_result["matches"][0].get("action", "ban") if bl_result.get("matches") else "allow")
                )
            ),
        }
    )


# ---------------------------------------------------------------------------
# 3. Alerts, Access Logs & Overview Timeline
# ---------------------------------------------------------------------------


@mgmt_api_bp.get("/alerts")
@require_api_token("alerts:read")
def api_list_alerts():
    db = _ctx()["db"]
    now = int(time.time())
    page, per_page = _parse_paging(default_per_page=50)
    q = (request.args.get("q") or "").strip()
    node = (request.args.get("node") or "").strip()
    range_key = (request.args.get("range") or "24h").strip()
    active_only = (request.args.get("active_only") or "").lower() in ("1", "true", "yes")

    conditions = []
    if range_key in RANGE_SECONDS:
        conditions.append(Alert.created_at >= now - RANGE_SECONDS[range_key])
    if node:
        conditions.append(Alert.node_name == node)
    if q:
        like = f"%{q}%"
        conditions.append(
            or_(
                Alert.ip.ilike(like),
                Alert.host.ilike(like),
                Alert.scenario.ilike(like),
                Alert.ref_ids_json.ilike(like),
                Alert.asn_org.ilike(like),
            )
        )
    if active_only:
        conditions.append(Decision.id.is_not(None))
        conditions.append(or_(Decision.expires_at == 0, Decision.expires_at > now))

    count_stmt = (
        select(func.count(Alert.id))
        .select_from(Alert)
        .outerjoin(Decision, Decision.id == Alert.decision_id)
    )
    stmt = (
        select(Alert, Decision.expires_at.label("dec_exp"), Decision.action.label("dec_action"))
        .outerjoin(Decision, Decision.id == Alert.decision_id)
        .order_by(Alert.created_at.desc(), Alert.id.desc())
    )
    if conditions:
        count_stmt = count_stmt.where(*conditions)
        stmt = stmt.where(*conditions)

    with db.fairway_session() as session:
        total = int(session.scalar(count_stmt) or 0)
        pg = _exact_pagination(page, per_page, total)
        offset = (pg["page"] - 1) * per_page
        rows = session.execute(stmt.limit(per_page).offset(offset)).all()

    items = []
    for alert_obj, dec_exp, dec_action in rows:
        item = _model_dict(alert_obj)
        item["sample_urls"] = json.loads(item.pop("sample_urls_json", "[]") or "[]")
        item["ref_ids"] = json.loads(item.pop("ref_ids_json", "[]") or "[]")
        item["decision_expires_at"] = dec_exp
        item["decision_action"] = dec_action
        items.append(item)
    return jsonify({"items": items, "pagination": pg})


@mgmt_api_bp.get("/alerts/<int:alert_id>")
@require_api_token("alerts:read")
def api_get_alert(alert_id: int):
    db = _ctx()["db"]
    with db.fairway_session() as session:
        alert_obj = session.get(Alert, alert_id)
        if alert_obj is None:
            return _err("not_found", f"Alert {alert_id} not found", 404)
        item = _model_dict(alert_obj)
        item["sample_urls"] = json.loads(item.pop("sample_urls_json", "[]") or "[]")
        item["ref_ids"] = json.loads(item.pop("ref_ids_json", "[]") or "[]")
        dec = session.get(Decision, alert_obj.decision_id) if alert_obj.decision_id else None
        item["decision"] = _model_dict(dec) if dec else None
    return jsonify({"alert": item})


@mgmt_api_bp.get("/logs")
@require_api_token("logs:read")
def api_list_logs():
    db = _ctx()["db"]
    page, per_page = _parse_paging(default_per_page=50)
    offset = (page - 1) * per_page
    q = (request.args.get("q") or "").strip()
    host = (request.args.get("host") or "").strip()
    node = (request.args.get("node") or "").strip()
    status_grp = (request.args.get("status") or "all").strip().lower()
    action = (request.args.get("action") or "all").strip().lower()
    since = _parse_int(request.args.get("since"), 0, min_val=0)
    until = _parse_int(request.args.get("until"), 0, min_val=0)

    stmt = select(AccessLog)
    if since > 0:
        stmt = stmt.where(AccessLog.ts >= since)
    if until > 0:
        stmt = stmt.where(AccessLog.ts <= until)
    if q:
        if _REF_ID_RE.match(q):
            stmt = stmt.where(AccessLog.ref_id == q.lower())
        else:
            exact_ip = None
            try:
                exact_ip = str(ipaddress.ip_address(q))
            except ValueError:
                pass
            if exact_ip is not None:
                stmt = stmt.where(AccessLog.ip == exact_ip)
            else:
                like = f"%{q}%"
                stmt = stmt.where(
                    or_(
                        AccessLog.ip.ilike(like),
                        AccessLog.path.ilike(like),
                        AccessLog.query.ilike(like),
                        AccessLog.ref_id.ilike(like),
                        AccessLog.host.ilike(like),
                        AccessLog.rule_id.ilike(like),
                    )
                )
    if host:
        stmt = stmt.where(AccessLog.host == host)
    if node:
        stmt = stmt.where(AccessLog.node_name == node)
    if status_grp == "2xx":
        stmt = stmt.where(AccessLog.status.between(200, 299))
    elif status_grp == "4xx":
        stmt = stmt.where(AccessLog.status.between(400, 499))
    elif status_grp == "5xx":
        stmt = stmt.where(AccessLog.status.between(500, 599))
    elif status_grp.isdigit():
        stmt = stmt.where(AccessLog.status == int(status_grp))
    if action != "all":
        if action == "dry_run":
            stmt = stmt.where(
                AccessLog.action.in_(("dry_run_block", "dry_run_rule", "dry_run_challenge"))
            )
        else:
            stmt = stmt.where(AccessLog.action == action)

    with db.logs_session() as l_session:
        rows = l_session.scalars(
            stmt.order_by(AccessLog.ts.desc(), AccessLog.id.desc())
            .limit(per_page + 1)
            .offset(offset)
        ).all()
    has_next = len(rows) > per_page
    items = [_model_dict(r) for r in rows[:per_page]]
    return jsonify(
        {"items": items, "pagination": _lookahead_pagination(page, per_page, has_next)}
    )


@mgmt_api_bp.get("/overview/timeline")
@require_api_token("read")
def api_overview_timeline():
    db = _ctx()["db"]
    range_key = (request.args.get("range") or "24h").strip()
    if range_key not in ("1h", "24h", "7d"):
        range_key = "24h"
    bucket_sec = 300 if range_key == "1h" else (3600 if range_key == "24h" else 21600)
    num_buckets = 12 if range_key == "1h" else (24 if range_key == "24h" else 28)
    now = int(time.time())
    end_bucket = (now // bucket_sec) * bucket_sec
    start_ts = end_bucket - (num_buckets - 1) * bucket_sec

    bucket_expr = (AccessLog.ts / bucket_sec) * bucket_sec
    with db.logs_session() as l_session:
        rows = l_session.execute(
            select(
                bucket_expr.label("b"),
                func.count().label("total"),
                func.sum(case((AccessLog.action == "blocked", 1), else_=0)).label("blocked"),
                func.sum(
                    case(
                        (
                            AccessLog.action.in_(
                                ("challenge_issued", "challenge_passed", "challenge_failed")
                            ),
                            1,
                        ),
                        else_=0,
                    )
                ).label("challenged"),
            )
            .where(AccessLog.ts >= start_ts)
            .group_by(bucket_expr)
        ).all()
    by_bucket = {
        int(r.b): (int(r.total or 0), int(r.blocked or 0), int(r.challenged or 0))
        for r in rows
    }
    buckets = []
    for i in range(num_buckets):
        ts_b = start_ts + i * bucket_sec
        tot, blk, chg = by_bucket.get(ts_b, (0, 0, 0))
        buckets.append({"ts": ts_b, "total": tot, "blocked": blk, "challenged": chg})
    return jsonify({"range": range_key, "bucket_sec": bucket_sec, "buckets": buckets})


# ---------------------------------------------------------------------------
# 4. URL Rules
# ---------------------------------------------------------------------------


@mgmt_api_bp.get("/rules")
@require_api_token("rules:read")
def api_list_rules():
    ctx = _ctx()
    db = ctx["db"]
    catalog = get_builtin_catalog(ctx["config"].seed_dir)
    page, per_page = _parse_paging(default_per_page=25)
    q = (request.args.get("q") or "").strip().lower()
    category = (request.args.get("category") or "").strip()
    status = (request.args.get("status") or "all").strip().lower()
    origin = (request.args.get("origin") or "all").strip().lower()

    with db.fairway_session() as session:
        all_rows = [
            classify_url_rule(_serialize_url_rule(r), catalog)
            for r in session.scalars(select(URLRule).order_by(URLRule.category, URLRule.id))
        ]
    filtered = []
    for item in all_rows:
        if category and item["category"] != category:
            continue
        if origin == "custom" and item["origin"] != "custom":
            continue
        if origin == "builtin" and item["origin"] != "builtin":
            continue
        if origin == "modified" and not item["is_modified"]:
            continue
        if status == "enabled" and (not item["enabled"] or item["dry_run"]):
            continue
        if status == "dry_run" and (not item["enabled"] or not item["dry_run"]):
            continue
        if status == "disabled" and item["enabled"]:
            continue
        if q:
            hay = " ".join(
                [
                    item["id"],
                    item["name"],
                    item["category"],
                    item.get("pack_label") or "",
                    item.get("summary") or "",
                    item["target"],
                    *item["patterns"],
                ]
            ).lower()
            if q not in hay:
                continue
        filtered.append(item)

    pg = _exact_pagination(page, per_page, len(filtered))
    offset = (pg["page"] - 1) * per_page
    return jsonify({"items": filtered[offset : offset + per_page], "pagination": pg})


@mgmt_api_bp.get("/rules/<rule_id>")
@require_api_token("rules:read")
def api_get_rule(rule_id: str):
    ctx = _ctx()
    catalog = get_builtin_catalog(ctx["config"].seed_dir)
    with ctx["db"].fairway_session() as session:
        row = session.get(URLRule, rule_id)
        if row is None:
            return _err("not_found", f"URL rule '{rule_id}' not found", 404)
        return jsonify({"rule": classify_url_rule(_serialize_url_rule(row), catalog)})


@mgmt_api_bp.post("/rules")
@require_api_token("rules:write")
def api_create_rule():
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    ctx = _ctx()
    payload = dict(body)
    if not payload.get("id") and not ("apiVersion" in payload and "kind" in payload):
        slug = re.sub(r"[^a-z0-9]+", "_", str(payload.get("name", "rule")).lower()).strip("_") or "rule"
        payload["id"] = f"rule_{slug}_{secrets.token_hex(2)}"
    try:
        names = upsert_url_rule_from_yaml(
            ctx["db"], yaml.safe_dump(payload, sort_keys=False), cache=ctx["cache"]
        )
    except Exception as exc:
        return _err("validation_error", str(exc), 400)
    rule_id = payload.get("id")
    with ctx["db"].fairway_session() as session:
        row = (
            session.get(URLRule, rule_id)
            if rule_id
            else session.scalar(select(URLRule).where(URLRule.name == names[0]))
        )
        item = _serialize_url_rule(row) if row else {"name": names[0]}
    return jsonify({"rule": item}), 201


@mgmt_api_bp.route("/rules/<rule_id>", methods=["PUT", "PATCH"])
@require_api_token("rules:write")
def api_update_rule(rule_id: str):
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        existing = session.get(URLRule, rule_id)
        if existing is None:
            return _err("not_found", f"URL rule '{rule_id}' not found", 404)
        merged = _serialize_url_rule(existing) if request.method == "PATCH" else {}
    merged.update(body)
    merged["id"] = rule_id
    try:
        upsert_url_rule_from_yaml(
            ctx["db"],
            yaml.safe_dump(merged, sort_keys=False),
            expected_id=rule_id,
            cache=ctx["cache"],
        )
    except Exception as exc:
        return _err("validation_error", str(exc), 400)
    with ctx["db"].fairway_session() as session:
        updated = session.get(URLRule, rule_id)
        return jsonify({"rule": _serialize_url_rule(updated)})


@mgmt_api_bp.delete("/rules/<rule_id>")
@require_api_token("rules:write")
def api_delete_rule(rule_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        res = session.execute(delete(URLRule).where(URLRule.id == rule_id))
        if (res.rowcount or 0) == 0:
            return _err("not_found", f"URL rule '{rule_id}' not found", 404)
    ctx["cache"].mark_rules_dirty()
    return jsonify({"deleted": True, "id": rule_id})


@mgmt_api_bp.post("/rules/test")
@require_api_token("rules:read")
def api_test_rules():
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    method = str(body.get("method") or "GET").strip().upper()
    host = str(body.get("host") or "app.example.com").strip().lower()
    raw_url = str(body.get("url") or "/").strip() or "/"
    ua = str(body.get("ua") or "Mozilla/5.0").strip()
    raw_headers = body.get("headers")
    if raw_headers is not None and not isinstance(raw_headers, dict):
        return _err("validation_error", "headers must be a JSON object", 400)
    headers = {
        str(k).strip().lower(): str(v)
        for k, v in (raw_headers or {}).items()
    }
    raw_path, raw_query = raw_url.split("?", 1) if "?" in raw_url else (raw_url, "")
    if not raw_path.startswith("/"):
        raw_path = "/" + raw_path
    clean_path = posixpath.normpath(raw_path.replace("\\", "/"))
    if not clean_path.startswith("/"):
        clean_path = "/" + clean_path

    now = int(time.time())
    with _ctx()["db"].fairway_session() as session:
        rules = [
            _serialize_url_rule(r)
            for r in session.scalars(
                select(URLRule).where(URLRule.enabled == 1).order_by(URLRule.id)
            )
        ]

    matched = []
    for r in rules:
        if r["expires_at"] > 0 and r["expires_at"] <= now:
            continue
        if r["methods"] and method not in [m.upper() for m in r["methods"]]:
            continue
        if r["include_hosts"] and not host_matches_patterns(host, r["include_hosts"]):
            continue
        if r["exclude_hosts"] and host_matches_patterns(host, r["exclude_hosts"]):
            continue

        tgt = r["target"]
        if tgt == "path":
            candidates = [raw_path, clean_path]
        elif tgt == "query":
            candidates = [raw_query]
        elif tgt == "path_and_query":
            candidates = [f"{raw_path}?{raw_query}" if raw_query else raw_path]
        elif tgt == "user_agent":
            candidates = [ua]
        elif tgt == "header":
            hval = headers.get((r["header_name"] or "").lower(), "")
            candidates = [hval] if hval else []
        else:
            candidates = []

        mt = r["match_type"]
        hit = False
        if mt == "missing":
            hit = not any(candidates)
        else:
            for c in candidates:
                c_low = c.lower()
                for p in r["patterns"]:
                    if mt == "exact" and c == p:
                        hit = True
                    elif mt == "prefix" and c_low.startswith(p.lower()):
                        hit = True
                    elif mt == "contains_ci" and p.lower() in c_low:
                        hit = True
                    elif mt == "regex":
                        try:
                            if re.search(p, c):
                                hit = True
                        except re.error:
                            pass
                    if hit:
                        break
                if hit:
                    break
        if r["negate"]:
            hit = not hit
        if hit:
            matched.append(
                {
                    "id": r["id"],
                    "name": r["name"],
                    "category": r["category"],
                    "action": r["action"],
                    "dry_run": r["dry_run"],
                }
            )
    return jsonify({"matched_count": len(matched), "matches": matched})


# ---------------------------------------------------------------------------
# 5. Behavioral Scenarios
# ---------------------------------------------------------------------------


@mgmt_api_bp.get("/scenarios")
@require_api_token("scenarios:read")
def api_list_scenarios():
    ctx = _ctx()
    db = ctx["db"]
    catalog = get_builtin_catalog(ctx["config"].seed_dir)
    page, per_page = _parse_paging(default_per_page=25)
    q = (request.args.get("q") or "").strip().lower()
    category = (request.args.get("category") or "").strip()
    status = (request.args.get("status") or "all").strip().lower()
    origin = (request.args.get("origin") or "all").strip().lower()

    with db.fairway_session() as session:
        all_rows = [
            classify_scenario(_serialize_scenario(r), catalog)
            for r in session.scalars(select(Scenario).order_by(Scenario.id))
        ]
    filtered = []
    for sc in all_rows:
        if category and sc["category"] != category:
            continue
        if origin == "custom" and sc["origin"] != "custom":
            continue
        if origin == "builtin" and sc["origin"] != "builtin":
            continue
        if origin == "modified" and not sc["is_modified"]:
            continue
        if status == "enabled" and (not sc["enabled"] or sc["dry_run"]):
            continue
        if status == "dry_run" and (not sc["enabled"] or not sc["dry_run"]):
            continue
        if status == "disabled" and sc["enabled"]:
            continue
        if (
            q
            and q
            not in f"{sc['id']} {sc['name']} {sc['kind']} {sc['category']} {sc.get('pack_label') or ''} {sc.get('summary') or ''}".lower()
        ):
            continue
        filtered.append(sc)
    pg = _exact_pagination(page, per_page, len(filtered))
    offset = (pg["page"] - 1) * per_page
    return jsonify({"items": filtered[offset : offset + per_page], "pagination": pg})


@mgmt_api_bp.get("/scenarios/<scenario_id>")
@require_api_token("scenarios:read")
def api_get_scenario(scenario_id: str):
    ctx = _ctx()
    catalog = get_builtin_catalog(ctx["config"].seed_dir)
    with ctx["db"].fairway_session() as session:
        row = session.get(Scenario, scenario_id)
        if row is None:
            return _err("not_found", f"Scenario '{scenario_id}' not found", 404)
        return jsonify({"scenario": classify_scenario(_serialize_scenario(row), catalog)})


@mgmt_api_bp.post("/scenarios")
@require_api_token("scenarios:write")
def api_create_scenario():
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    ctx = _ctx()
    payload = dict(body)
    if not payload.get("id") and not ("apiVersion" in payload and "kind" in payload):
        slug = re.sub(r"[^a-z0-9]+", "_", str(payload.get("name", "scenario")).lower()).strip("_") or "scenario"
        payload["id"] = f"sc_{slug}_{secrets.token_hex(2)}"
    try:
        names = upsert_scenario_from_yaml(
            ctx["db"], yaml.safe_dump(payload, sort_keys=False), cache=ctx["cache"]
        )
    except Exception as exc:
        return _err("validation_error", str(exc), 400)
    sc_id = payload.get("id")
    with ctx["db"].fairway_session() as session:
        row = (
            session.get(Scenario, sc_id)
            if sc_id
            else session.scalar(select(Scenario).where(Scenario.name == names[0]))
        )
        item = _serialize_scenario(row) if row else {"name": names[0]}
    return jsonify({"scenario": item}), 201


@mgmt_api_bp.route("/scenarios/<scenario_id>", methods=["PUT", "PATCH"])
@require_api_token("scenarios:write")
def api_update_scenario(scenario_id: str):
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        existing = session.get(Scenario, scenario_id)
        if existing is None:
            return _err("not_found", f"Scenario '{scenario_id}' not found", 404)
        merged = _serialize_scenario(existing) if request.method == "PATCH" else {}
    merged.update(body)
    merged["id"] = scenario_id
    try:
        upsert_scenario_from_yaml(
            ctx["db"],
            yaml.safe_dump(merged, sort_keys=False),
            expected_id=scenario_id,
            cache=ctx["cache"],
        )
    except Exception as exc:
        return _err("validation_error", str(exc), 400)
    with ctx["db"].fairway_session() as session:
        updated = session.get(Scenario, scenario_id)
        return jsonify({"scenario": _serialize_scenario(updated)})


@mgmt_api_bp.delete("/scenarios/<scenario_id>")
@require_api_token("scenarios:write")
def api_delete_scenario(scenario_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        res = session.execute(delete(Scenario).where(Scenario.id == scenario_id))
        if (res.rowcount or 0) == 0:
            return _err("not_found", f"Scenario '{scenario_id}' not found", 404)
    ctx["cache"].mark_rules_dirty()
    return jsonify({"deleted": True, "id": scenario_id})


# ---------------------------------------------------------------------------
# 6. Blocklists & Feeds
# ---------------------------------------------------------------------------


@mgmt_api_bp.get("/blocklists")
@require_api_token("blocklists:read")
def api_list_blocklists():
    with _ctx()["db"].fairway_session() as session:
        items = [
            _serialize_blocklist(r)
            for r in session.scalars(select(Blocklist).order_by(Blocklist.name.asc()))
        ]
    return jsonify({"items": items, "total": len(items)})


@mgmt_api_bp.get("/blocklists/<feed_id>")
@require_api_token("blocklists:read")
def api_get_blocklist(feed_id: str):
    with _ctx()["db"].fairway_session() as session:
        row = session.get(Blocklist, feed_id)
        if row is None:
            return _err("not_found", f"Blocklist '{feed_id}' not found", 404)
        return jsonify({"blocklist": _serialize_blocklist(row)})


@mgmt_api_bp.post("/blocklists")
@require_api_token("blocklists:write")
def api_create_blocklist():
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    ctx = _ctx()
    payload = dict(body)
    sync_now = bool(payload.pop("sync_now", False))
    try:
        created = upsert_blocklist_from_yaml(
            ctx["db"], yaml.safe_dump(payload, sort_keys=False), cache=ctx["cache"]
        )
    except IntegrityError:
        return _err("conflict", "A blocklist with that name already exists", 409)
    except Exception as exc:
        return _err("validation_error", str(exc), 400)
    feed_id = created[0][0]
    if sync_now:
        refresh_blocklist(
            ctx["db"],
            ctx["cache"],
            feed_id,
            notifier=ctx.get("notifier"),
            geoip=ctx.get("geoip"),
            force=True,
        )
    with ctx["db"].fairway_session() as session:
        row = session.get(Blocklist, feed_id)
        return jsonify({"blocklist": _serialize_blocklist(row)}), 201


@mgmt_api_bp.route("/blocklists/<feed_id>", methods=["PUT", "PATCH"])
@require_api_token("blocklists:write")
def api_update_blocklist(feed_id: str):
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        existing = session.get(Blocklist, feed_id)
        if existing is None:
            return _err("not_found", f"Blocklist '{feed_id}' not found", 404)
        existing_auth = existing.auth_header or ""
        merged = _serialize_blocklist(existing) if request.method == "PATCH" else {}
        merged.pop("has_auth", None)
    clear_auth = bool(body.get("clear_auth_header"))
    payload = {k: v for k, v in body.items() if k not in ("clear_auth_header", "sync_now")}
    merged.update(payload)
    merged["id"] = feed_id
    if not clear_auth and "auth_header" not in payload and existing_auth:
        merged["auth_header"] = existing_auth
    try:
        upsert_blocklist_from_yaml(
            ctx["db"],
            yaml.safe_dump(merged, sort_keys=False),
            expected_id=feed_id,
            cache=ctx["cache"],
        )
    except IntegrityError:
        return _err("conflict", "A blocklist with that name already exists", 409)
    except Exception as exc:
        return _err("validation_error", str(exc), 400)
    if bool(body.get("sync_now")):
        refresh_blocklist(
            ctx["db"],
            ctx["cache"],
            feed_id,
            notifier=ctx.get("notifier"),
            geoip=ctx.get("geoip"),
            force=True,
        )
    with ctx["db"].fairway_session() as session:
        row = session.get(Blocklist, feed_id)
        return jsonify({"blocklist": _serialize_blocklist(row)})


@mgmt_api_bp.delete("/blocklists/<feed_id>")
@require_api_token("blocklists:write")
def api_delete_blocklist(feed_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        res = session.execute(delete(Blocklist).where(Blocklist.id == feed_id))
        if (res.rowcount or 0) == 0:
            return _err("not_found", f"Blocklist '{feed_id}' not found", 404)
    ctx["cache"].mark_blocklists_dirty()
    return jsonify({"deleted": True, "id": feed_id})


@mgmt_api_bp.post("/blocklists/<feed_id>/sync")
@require_api_token("blocklists:write")
def api_sync_blocklist(feed_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        if session.get(Blocklist, feed_id) is None:
            return _err("not_found", f"Blocklist '{feed_id}' not found", 404)
    ok, msg = refresh_blocklist(
        ctx["db"],
        ctx["cache"],
        feed_id,
        notifier=ctx.get("notifier"),
        geoip=ctx.get("geoip"),
        force=True,
    )
    with ctx["db"].fairway_session() as session:
        row = session.get(Blocklist, feed_id)
        bl = _serialize_blocklist(row) if row else None
    return jsonify({"ok": ok, "message": msg, "blocklist": bl}), (200 if ok else 502)


@mgmt_api_bp.post("/blocklists/sync-all")
@require_api_token("blocklists:write")
def api_sync_all_blocklists():
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        feed_ids = list(
            session.scalars(select(Blocklist.id).where(Blocklist.enabled == 1)).all()
        )
    results: dict[str, dict[str, Any]] = {}
    if feed_ids:
        with ThreadPoolExecutor(max_workers=min(4, len(feed_ids))) as pool:
            futs = {
                fid: pool.submit(
                    refresh_blocklist,
                    ctx["db"],
                    ctx["cache"],
                    fid,
                    notifier=ctx.get("notifier"),
                    geoip=ctx.get("geoip"),
                    force=True,
                )
                for fid in feed_ids
            }
            for fid, fut in futs.items():
                ok, msg = fut.result()
                results[fid] = {"ok": ok, "message": msg}
    return jsonify({"synced": len(results), "results": results})


@mgmt_api_bp.post("/blocklists/preview")
@require_api_token("blocklists:write")
def api_preview_blocklist():
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    kind = str(body.get("kind") or "http").strip().lower()
    fmt = str(body.get("format") or "lines").strip().lower()
    if kind not in VALID_FEED_KINDS:
        return _err("invalid_kind", f"Unsupported kind: {kind}", 400)
    if fmt not in VALID_FEED_FORMATS:
        return _err("invalid_format", f"Unsupported format: {fmt}", 400)
    ctx = _ctx()
    res = preview_feed_impact(
        ctx["db"],
        ctx["cache"],
        kind=kind,
        url=str(body.get("url") or "").strip(),
        fmt=fmt,
        min_score=_parse_int(body.get("min_score"), 0, min_val=0),
        auth_header=str(body.get("auth_header") or "").strip(),
        geoip=ctx.get("geoip"),
    )
    return jsonify(res), (200 if res.get("ok") else 400)


@mgmt_api_bp.get("/blocklists/entries")
@require_api_token("blocklists:read")
def api_list_blocklist_entries():
    db = _ctx()["db"]
    page, per_page = _parse_paging(default_per_page=50)
    offset = (page - 1) * per_page
    feed = (request.args.get("feed") or "").strip()
    q = (request.args.get("q") or "").strip()

    base_cond = Blocklist.id == feed if feed else Blocklist.enabled == 1
    stmt = (
        select(
            BlocklistEntry.target,
            BlocklistEntry.scope,
            Blocklist.id.label("blocklist_id"),
            Blocklist.name.label("blocklist_name"),
        )
        .join(Blocklist, Blocklist.id == BlocklistEntry.blocklist_id)
        .where(base_cond)
    )
    if q:
        stmt = stmt.where(BlocklistEntry.target.ilike(f"%{q}%"))
    with db.fairway_session() as session:
        rows = [
            dict(r)
            for r in session.execute(
                stmt.order_by(BlocklistEntry.target.asc())
                .limit(per_page + 1)
                .offset(offset)
            ).mappings().all()
        ]
    has_next = len(rows) > per_page
    return jsonify(
        {
            "items": rows[:per_page],
            "pagination": _lookahead_pagination(page, per_page, has_next),
        }
    )


# ---------------------------------------------------------------------------
# 7. Compute Challenge (PoW) Policies
# ---------------------------------------------------------------------------


@mgmt_api_bp.get("/pow/policies")
@require_api_token("pow:read")
def api_list_pow_policies():
    page, per_page = _parse_paging(default_per_page=25)
    with _ctx()["db"].fairway_session() as session:
        all_items = [
            _serialize_pow_policy(r)
            for r in session.scalars(select(PowPolicy).order_by(PowPolicy.id.asc()))
        ]
    pg = _exact_pagination(page, per_page, len(all_items))
    offset = (pg["page"] - 1) * per_page
    return jsonify({"items": all_items[offset : offset + per_page], "pagination": pg})


@mgmt_api_bp.get("/pow/policies/<policy_id>")
@require_api_token("pow:read")
def api_get_pow_policy(policy_id: str):
    with _ctx()["db"].fairway_session() as session:
        row = session.get(PowPolicy, policy_id)
        if row is None:
            return _err("not_found", f"PoW policy '{policy_id}' not found", 404)
        return jsonify({"policy": _serialize_pow_policy(row)})


@mgmt_api_bp.post("/pow/policies")
@require_api_token("pow:write")
def api_create_pow_policy():
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    ctx = _ctx()
    payload = dict(body)
    if not payload.get("id") and not ("apiVersion" in payload and "kind" in payload):
        slug = re.sub(r"[^a-z0-9]+", "_", str(payload.get("name", "policy")).lower()).strip("_") or "policy"
        payload["id"] = f"pow_{slug}_{secrets.token_hex(2)}"
    try:
        names = upsert_pow_policy_from_yaml(
            ctx["db"], yaml.safe_dump(payload, sort_keys=False), cache=ctx["cache"]
        )
    except Exception as exc:
        return _err("validation_error", str(exc), 400)
    pol_id = payload.get("id")
    with ctx["db"].fairway_session() as session:
        row = (
            session.get(PowPolicy, pol_id)
            if pol_id
            else session.scalar(select(PowPolicy).where(PowPolicy.name == names[0]))
        )
        return jsonify({"policy": _serialize_pow_policy(row)}), 201


@mgmt_api_bp.route("/pow/policies/<policy_id>", methods=["PUT", "PATCH"])
@require_api_token("pow:write")
def api_update_pow_policy(policy_id: str):
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        existing = session.get(PowPolicy, policy_id)
        if existing is None:
            return _err("not_found", f"PoW policy '{policy_id}' not found", 404)
        merged = _serialize_pow_policy(existing) if request.method == "PATCH" else {}
    merged.update(body)
    merged["id"] = policy_id
    try:
        upsert_pow_policy_from_yaml(
            ctx["db"],
            yaml.safe_dump(merged, sort_keys=False),
            expected_id=policy_id,
            cache=ctx["cache"],
        )
    except Exception as exc:
        return _err("validation_error", str(exc), 400)
    with ctx["db"].fairway_session() as session:
        return jsonify({"policy": _serialize_pow_policy(session.get(PowPolicy, policy_id))})


@mgmt_api_bp.delete("/pow/policies/<policy_id>")
@require_api_token("pow:write")
def api_delete_pow_policy(policy_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        res = session.execute(delete(PowPolicy).where(PowPolicy.id == policy_id))
        if (res.rowcount or 0) == 0:
            return _err("not_found", f"PoW policy '{policy_id}' not found", 404)
    ctx["cache"].mark_pow_dirty()
    return jsonify({"deleted": True, "id": policy_id})


# ---------------------------------------------------------------------------
# 8. Security Engines (Nodes)
# ---------------------------------------------------------------------------


@mgmt_api_bp.get("/nodes")
@require_api_token("nodes:read")
def api_list_nodes():
    ctx = _ctx()
    page, per_page = _parse_paging(default_per_page=25)
    health_filter = (request.args.get("health") or "").strip().lower()
    q = (request.args.get("q") or "").strip().lower()
    overlay = ctx["heartbeats"].get_overlay()
    fleet_etag = ctx["cache"].get_etag(rebuild=False)
    now = int(time.time())

    fleet_engine_cfg = get_fleet_engine_config(ctx["db"])
    with ctx["db"].fairway_session() as session:
        rows = session.scalars(select(Node).order_by(Node.created_at.desc())).all()
    items = []
    for n in rows:
        item = _serialize_node(
            n,
            overlay=overlay,
            fleet_etag=fleet_etag,
            now=now,
            fleet_engine_cfg=fleet_engine_cfg,
        )
        if health_filter and item["health"] != health_filter:
            continue
        if q and q not in f"{item['id']} {item['name']}".lower():
            continue
        items.append(item)
    pg = _exact_pagination(page, per_page, len(items))
    offset = (pg["page"] - 1) * per_page
    return jsonify(
        {
            "fleet_etag": fleet_etag,
            "items": items[offset : offset + per_page],
            "pagination": pg,
        }
    )


@mgmt_api_bp.get("/nodes/<node_id>")
@require_api_token("nodes:read")
def api_get_node(node_id: str):
    ctx = _ctx()
    fleet_engine_cfg = get_fleet_engine_config(ctx["db"])
    with ctx["db"].fairway_session() as session:
        row = session.get(Node, node_id)
        if row is None:
            return _err("not_found", f"Node '{node_id}' not found", 404)
        item = _serialize_node(
            row,
            overlay=ctx["heartbeats"].get_overlay(),
            fleet_etag=ctx["cache"].get_etag(rebuild=False),
            now=int(time.time()),
            fleet_engine_cfg=fleet_engine_cfg,
        )
    return jsonify({"node": item})


@mgmt_api_bp.patch("/nodes/<node_id>")
@require_api_token("nodes:write")
def api_update_node(node_id: str):
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    updates: dict[str, Any] = {}
    if "status" in body:
        new_status = str(body.get("status") or "").strip().lower()
        if new_status not in ("active", "revoked"):
            return _err("invalid_status", "status must be 'active' or 'revoked'", 400)
        updates["status"] = new_status
        updates["offline_notified"] = 0
    if "description" in body:
        updates["description"] = str(body.get("description") or "").strip()[:255]
    if "config" in body:
        try:
            clean_cfg = normalize_node_config(body.get("config"), is_fleet=False)
        except ValueError as exc:
            return _err("validation_error", str(exc), 400)
        updates["config_json"] = dump_node_config_json(clean_cfg)
    if not updates:
        return _err(
            "validation_error",
            "Provide at least one of: status, description, config",
            400,
        )
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            update(Node).where(Node.id == node_id).values(**updates)
        )
        if (res.rowcount or 0) == 0:
            return _err("not_found", f"Node '{node_id}' not found", 404)
    return api_get_node(node_id)


@mgmt_api_bp.put("/nodes/<node_id>/config")
@require_api_token("nodes:write")
def api_replace_node_config(node_id: str):
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    raw_cfg = body.get("config") if "config" in body and isinstance(body.get("config"), dict) else body
    try:
        clean_cfg = normalize_node_config(raw_cfg, is_fleet=False)
    except ValueError as exc:
        return _err("validation_error", str(exc), 400)
    with _ctx()["db"].fairway_tx() as session:
        res = session.execute(
            update(Node)
            .where(Node.id == node_id)
            .values(config_json=dump_node_config_json(clean_cfg))
        )
        if (res.rowcount or 0) == 0:
            return _err("not_found", f"Node '{node_id}' not found", 404)
    return api_get_node(node_id)


@mgmt_api_bp.post("/nodes/approve-all")
@require_api_token("nodes:write")
def api_approve_all_nodes():
    with _ctx()["db"].fairway_tx() as session:
        res = session.execute(
            update(Node)
            .where(Node.status == "pending")
            .values(status="active", offline_notified=0)
        )
        approved = int(res.rowcount or 0)
    return jsonify({"approved": approved})


@mgmt_api_bp.post("/nodes/<node_id>/reset-counters")
@require_api_token("nodes:write")
def api_reset_node_counters(node_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            update(Node)
            .where(Node.id == node_id)
            .values(total_blocked=0, total_challenged=0, total_requests=0, total_dropped=0)
        )
        if (res.rowcount or 0) == 0:
            return _err("not_found", f"Node '{node_id}' not found", 404)
    ctx["heartbeats"].reset_counters(node_id)
    return jsonify({"reset": True, "id": node_id})


@mgmt_api_bp.post("/nodes/<node_id>/rotate-key")
@require_api_token("nodes:write")
def api_rotate_node_key(node_id: str):
    invalidated = "rot_" + secrets.token_hex(32)
    with _ctx()["db"].fairway_tx() as session:
        res = session.execute(
            update(Node).where(Node.id == node_id).values(api_key_hash=invalidated)
        )
        if (res.rowcount or 0) == 0:
            return _err("not_found", f"Node '{node_id}' not found", 404)
    return jsonify({"rotated": True, "id": node_id})


@mgmt_api_bp.delete("/nodes/<node_id>")
@require_api_token("nodes:write")
def api_delete_node(node_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        res = session.execute(delete(Node).where(Node.id == node_id))
        if (res.rowcount or 0) == 0:
            return _err("not_found", f"Node '{node_id}' not found", 404)
    ctx["heartbeats"].discard(node_id)
    return jsonify({"deleted": True, "id": node_id})


# ---------------------------------------------------------------------------
# 9. Allowlists & Trusted Proxies
# ---------------------------------------------------------------------------


@mgmt_api_bp.get("/allowlists")
@require_api_token("allowlists:read")
def api_list_allowlists():
    page, per_page = _parse_paging(default_per_page=25)
    with _ctx()["db"].fairway_session() as session:
        all_rows = [
            _model_dict(r)
            for r in session.scalars(select(Allowlist).order_by(Allowlist.kind, Allowlist.id))
        ]
    pg = _exact_pagination(page, per_page, len(all_rows))
    offset = (pg["page"] - 1) * per_page
    return jsonify({"items": all_rows[offset : offset + per_page], "pagination": pg})


@mgmt_api_bp.post("/allowlists")
@require_api_token("allowlists:write")
def api_create_allowlist():
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    raw_cidr = str(body.get("cidr") or "").strip()
    kind = str(body.get("kind") or "allow").strip().lower()
    note = str(body.get("note") or "").strip()
    if kind not in ("allow", "trusted_proxy"):
        return _err("invalid_kind", "kind must be 'allow' or 'trusted_proxy'", 400)
    try:
        norm = str(ipaddress.ip_network(raw_cidr, strict=False))
    except ValueError:
        return _err("invalid_cidr", "Invalid IP or CIDR", 400)
    ctx = _ctx()
    now = int(time.time())
    with ctx["db"].fairway_tx() as session:
        stmt = ctx["db"].upsert(Allowlist).values(
            cidr=norm, kind=kind, note=note, created_at=now
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=[Allowlist.cidr],
            set_={"kind": stmt.excluded.kind, "note": stmt.excluded.note},
        )
        session.execute(stmt)
        row = session.scalar(select(Allowlist).where(Allowlist.cidr == norm))
        item = _model_dict(row) if row else {"cidr": norm, "kind": kind, "note": note}
    ctx["cache"].mark_allowlists_dirty()
    return jsonify({"allowlist": item}), 201


@mgmt_api_bp.delete("/allowlists/<int:entry_id>")
@require_api_token("allowlists:write")
def api_delete_allowlist(entry_id: int):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        res = session.execute(delete(Allowlist).where(Allowlist.id == entry_id))
        if (res.rowcount or 0) == 0:
            return _err("not_found", f"Allowlist entry {entry_id} not found", 404)
    ctx["cache"].mark_allowlists_dirty()
    return jsonify({"deleted": True, "id": entry_id})


# ---------------------------------------------------------------------------
# 10. Declarative YAML (GitOps / CRD)
# ---------------------------------------------------------------------------


def _extract_yaml_payload() -> tuple[str, str, bool]:
    scope = (request.args.get("scope") or "").strip().lower()
    replace_raw = request.args.get("replace")
    if request.is_json:
        body = _json_body() or {}
        yaml_text = str(body.get("yaml_text") or body.get("yaml") or "")
        scope = str(body.get("scope") or scope or "rules").strip().lower()
        replace = bool(body.get("replace", True))
    else:
        yaml_text = request.get_data(as_text=True) or ""
        scope = scope or "rules"
        replace = (
            str(replace_raw).lower() in ("1", "true", "yes")
            if replace_raw is not None
            else True
        )
    return yaml_text, scope, replace


def _sections_for_scope(scope: str) -> set[str] | None:
    if scope == "rules":
        return {"url_rules", "scenarios"}
    if scope == "blocklists":
        return {"blocklists"}
    if scope == "pow":
        return {"pow_policies", "pow"}
    if scope == "nodes":
        return {"engine_configs"}
    if scope == "full":
        return None
    raise ValueError("scope must be one of: rules, blocklists, pow, nodes, full")


@mgmt_api_bp.get("/config/yaml")
@require_api_token("yaml:read")
def api_export_yaml():
    scope = (request.args.get("scope") or "rules").strip().lower()
    db = _ctx()["db"]
    if scope == "rules":
        text_out = export_rules_yaml(db)
    elif scope == "blocklists":
        text_out = export_blocklists_yaml(db, include_secrets=False)
    elif scope == "pow":
        text_out = export_pow_yaml(db)
    elif scope == "nodes":
        text_out = export_engine_configs_yaml(db)
    elif scope == "full":
        text_out = export_yaml(db, include_secrets=False)
    else:
        return _err("invalid_scope", "scope must be rules, blocklists, pow, nodes, or full", 400)
    return Response(text_out, mimetype="application/x-yaml")


@mgmt_api_bp.post("/config/yaml/validate")
@require_api_token("yaml:read")
def api_validate_yaml():
    yaml_text, scope, replace = _extract_yaml_payload()
    try:
        sections = _sections_for_scope(scope)
        diff = validate_yaml_diff(
            _ctx()["db"], yaml_text, replace=replace, sections=sections
        )
    except Exception as exc:
        return _err("validation_error", str(exc), 400)
    return jsonify({"ok": True, "scope": scope, "replace": replace, "diff": diff})


@mgmt_api_bp.post("/config/yaml/apply")
@require_api_token("yaml:write")
def api_apply_yaml():
    yaml_text, scope, replace = _extract_yaml_payload()
    ctx = _ctx()
    try:
        sections = _sections_for_scope(scope)
        diff = validate_yaml_diff(
            ctx["db"], yaml_text, replace=replace, sections=sections
        )
        counts = import_yaml(
            ctx["db"],
            yaml_text,
            cache=ctx["cache"],
            replace=replace,
            sections=sections,
        )
    except Exception as exc:
        return _err("validation_error", str(exc), 400)
    return jsonify(
        {
            "ok": True,
            "applied": True,
            "scope": scope,
            "replace": replace,
            "diff": diff,
            "counts": counts,
        }
    )


# ---------------------------------------------------------------------------
# 11. Settings & Cache Maintenance
# ---------------------------------------------------------------------------


@mgmt_api_bp.get("/settings")
@require_api_token("settings:read")
def api_get_settings():
    db = _ctx()["db"]
    all_settings = db.get_all_settings()
    managed = sorted(db.managed_setting_keys())
    safe_settings = {
        k: v for k, v in all_settings.items() if k not in SECRET_SETTING_KEYS
    }
    configured_secrets = sorted(
        k for k in SECRET_SETTING_KEYS if bool(all_settings.get(k))
    )
    return jsonify(
        {
            "settings": safe_settings,
            "fleet_engine_config": get_fleet_engine_config(db),
            "configured_secrets": configured_secrets,
            "managed_keys": managed,
        }
    )


@mgmt_api_bp.patch("/settings")
@require_api_token("settings:write")
def api_update_settings():
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    ctx = _ctx()
    db = ctx["db"]
    managed = db.managed_setting_keys()
    updates: dict[str, str] = {}
    for k, v in body.items():
        if k not in EDITABLE_SETTINGS_ALLOWLIST:
            return _err("invalid_setting", f"Setting '{k}' is not editable via API", 400)
        if k in managed:
            return _err(
                "managed_setting",
                f"Setting '{k}' is managed via environment/ConfigMap",
                409,
            )
        if k == "fleet_engine_config":
            try:
                clean_fleet = normalize_node_config(v, is_fleet=True)
            except ValueError as exc:
                return _err("validation_error", str(exc), 400)
            updates[k] = dump_node_config_json(clean_fleet)
        elif isinstance(v, bool):
            updates[k] = "true" if v else "false"
        else:
            updates[k] = str(v)
    if updates:
        db.set_settings_bulk(updates)
        if any(k.startswith("pow_") for k in updates):
            ctx["cache"].mark_pow_dirty()
    return jsonify({"updated": sorted(updates.keys())})


@mgmt_api_bp.post("/cache/rebuild")
@require_api_token("settings:write")
def api_rebuild_cache():
    cache = _ctx()["cache"]
    cache.mark_dirty()
    etag = cache.get_etag(rebuild=True)
    return jsonify({"rebuilt": True, "fleet_etag": etag})


# ---------------------------------------------------------------------------
# 12. API Tokens CRUD
# ---------------------------------------------------------------------------


@mgmt_api_bp.get("/tokens")
@require_api_token("tokens:admin")
def api_list_tokens():
    now = int(time.time())
    with _ctx()["db"].fairway_session() as session:
        rows = session.scalars(
            select(ApiToken).order_by(ApiToken.created_at.desc(), ApiToken.id.desc())
        ).all()
    items = [serialize_api_token(r, now=now) for r in rows]
    return jsonify({"items": items, "total": len(items)})


@mgmt_api_bp.post("/tokens")
@require_api_token("tokens:admin")
def api_create_token():
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    expires_in_days = body.get("expires_in_days")
    expires_at = body.get("expires_at")
    try:
        requested_scopes = normalize_api_scopes(body.get("scopes"))
    except ValueError as exc:
        return _err("validation_error", str(exc), 400)

    caller_scopes = list(g.api_token.get("scopes") or [])
    if "*" not in caller_scopes:
        unauthorized = [
            s for s in requested_scopes if s == "*" or not token_has_scope(caller_scopes, s)
        ]
        if unauthorized:
            return _err(
                "forbidden",
                f"Caller token cannot grant scope(s) it does not hold: {', '.join(unauthorized)}",
                403,
            )

    try:
        tok_meta, raw_token = create_api_token(
            _ctx()["db"],
            name=str(body.get("name") or ""),
            scopes=requested_scopes,
            expires_in_days=int(expires_in_days) if expires_in_days is not None else None,
            expires_at=int(expires_at) if expires_at is not None else None,
            created_by=f"token:{g.api_token['name']}",
        )
    except (TypeError, ValueError) as exc:
        return _err("validation_error", str(exc), 400)
    return jsonify({"token": tok_meta, "plaintext_token": raw_token}), 201


@mgmt_api_bp.post("/tokens/<token_id>/revoke")
@require_api_token("tokens:admin")
def api_revoke_token(token_id: str):
    with _ctx()["db"].fairway_tx() as session:
        res = session.execute(
            update(ApiToken).where(ApiToken.id == token_id).values(revoked=1)
        )
        if (res.rowcount or 0) == 0:
            return _err("not_found", f"Token '{token_id}' not found", 404)
    return jsonify({"revoked": True, "id": token_id})


@mgmt_api_bp.delete("/tokens/<token_id>")
@require_api_token("tokens:admin")
def api_delete_token(token_id: str):
    with _ctx()["db"].fairway_tx() as session:
        res = session.execute(delete(ApiToken).where(ApiToken.id == token_id))
        if (res.rowcount or 0) == 0:
            return _err("not_found", f"Token '{token_id}' not found", 404)
    return jsonify({"deleted": True, "id": token_id})
