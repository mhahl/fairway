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

from ..cache import (
    normalize_source_engines,
    normalize_tags,
    normalize_target_engines,
    normalize_target_selectors,
    target_matches_surface,
)
from ..db import DEDICATED_SETTING_ENV_VARS
from ..engine import host_matches_patterns
from ..engines import normalize_node_role, resolve_node_capabilities
from ..feeds import (
    VALID_FEED_FORMATS,
    VALID_FEED_KINDS,
    lookup_ip_in_blocklists,
    preview_feed_impact,
    refresh_blocklist,
)
from ..models import (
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
    SecurityEvent,
    URLRule,
)
from ..node_config import (
    compute_config_etag,
    dump_node_config_json,
    get_fleet_engine_config,
    normalize_node_config,
    parse_node_config_json,
    resolve_effective_node_config,
)
from ..rule_catalog import (
    classify_scenario,
    classify_url_rule,
    get_builtin_catalog,
)
from ..yaml_io import (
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
    default_src = ("ssh",) if str(d.get("kind") or "").startswith("ssh_") else ("http",)
    src_engines = list(
        normalize_source_engines(d.get("source_engines_json"), default=default_src)
    )
    tgt_engines = list(normalize_target_selectors(d.get("target_engines_json")))
    return {
        "id": d["id"],
        "name": d["name"],
        "category": d["category"],
        "kind": d["kind"],
        "source_engines": src_engines,
        "target_engines": tgt_engines,
        "target_tags": tgt_engines,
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
    act = d.get("action") or "ban"
    tgt_engines = list(normalize_target_selectors(d.get("target_engines_json")))
    return {
        "id": d["id"],
        "name": d["name"],
        "kind": d["kind"],
        "url": d["url"],
        "format": d["format"],
        "has_auth": bool(d.get("auth_header")),
        "action": act,
        "target_engines": tgt_engines,
        "target_tags": tgt_engines,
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
    cache=None,
) -> dict[str, Any]:
    d = _model_dict(r) if isinstance(r, Node) else dict(r)
    d.pop("api_key_hash", None)
    raw_cfg_json = d.pop("config_json", "{}")
    raw_caps_json = d.pop("capabilities_json", "{}")
    raw_tags_json = d.pop("tags_json", "[]")
    engine_type = str(d.get("engine_type") or "caddy").strip().lower()
    d["engine_type"] = engine_type
    role = normalize_node_role(d.get("role"), engine_type=engine_type)
    d["role"] = role
    node_tags = list(normalize_tags(raw_tags_json))
    d["tags"] = node_tags
    try:
        caps = json.loads(raw_caps_json or "{}")
        if not isinstance(caps, dict):
            caps = {}
    except Exception:
        caps = {}
    d["capabilities"] = caps
    resolved_caps = resolve_node_capabilities(caps, engine_type=engine_type, role=role)
    d["resolved_capabilities"] = resolved_caps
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
    if "enforce_blocklists" in effective_cfg:
        eff_enf_bl = bool(effective_cfg["enforce_blocklists"])
    else:
        eff_enf_bl = bool(resolved_caps.get("enforce_blocklists", True))
    d["enforce_blocklists"] = eff_enf_bl
    if cache is not None:
        expected_etag = cache.get_expected_etag_for_node(
            engine_type,
            role=role,
            uses_full_snapshot=resolved_caps["uses_full_snapshot"],
            enforce_blocklists=eff_enf_bl,
            node_tags=node_tags,
            rebuild=False,
        )
    else:
        expected_etag = "" if role == "sensor" else fleet_etag
    d["expected_etag"] = expected_etag
    d["in_sync"] = (
        True
        if role == "sensor"
        else bool(expected_etag and d.get("synced_etag") == expected_etag)
    )
    return d


