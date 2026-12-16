from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import ipaddress
import json
import posixpath
import re
import secrets
import time
from typing import Any

from flask import Response, g, jsonify, request
from sqlalchemy import case, delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
import yaml

from ..api import NODE_NAME_RE
from ..cache import (
    normalize_source_engines,
    normalize_tags,
    normalize_target_engines,
    normalize_target_selectors,
    target_matches_surface,
)
from ..changelog import record_decision_delete, record_decision_upsert
from ..db import DEDICATED_SETTING_ENV_VARS, scalar_max
from ..engine import host_matches_patterns
from ..engines import (
    ENGINE_TYPE_RE,
    VALID_NODE_ROLES,
    format_service_label,
    normalize_node_role,
    resolve_node_capabilities,
    sanitize_capabilities_input,
)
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
    load_and_validate_yaml,
    upsert_blocklist_from_yaml,
    upsert_pow_policy_from_yaml,
    upsert_scenario_from_yaml,
    upsert_url_rule_from_yaml,
    validate_yaml_diff,
)
from .auth import (
    ALL_API_SCOPES,
    EDITABLE_SETTINGS_ALLOWLIST,
    RANGE_SECONDS,
    SECRET_SETTING_KEYS,
    TOKEN_PREFIX,
    VALID_API_SCOPES,
    _REF_ID_RE,
    _client_ip,
    _ctx,
    _err,
    _exact_pagination,
    _json_body,
    _lookahead_pagination,
    _model_dict,
    _parse_int,
    _parse_paging,
    _serialize_blocklist,
    _serialize_node,
    _serialize_pow_policy,
    _serialize_scenario,
    _serialize_url_rule,
    create_api_token,
    hash_api_token,
    mgmt_api_bp,
    normalize_api_scopes,
    require_api_token,
    serialize_api_token,
    token_has_scope,
)



@mgmt_api_bp.get("/nodes")
@require_api_token("nodes:read")
def api_list_nodes():
    ctx = _ctx()
    page, per_page = _parse_paging(default_per_page=25)
    health_filter = (request.args.get("health") or "").strip().lower()
    engine_type_filter = (request.args.get("engine_type") or "").strip().lower()
    role_filter = (request.args.get("role") or "").strip().lower()
    tag_filter = (request.args.get("tag") or "").strip().lower()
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
            cache=ctx["cache"],
        )
        if health_filter and item["health"] != health_filter:
            continue
        if engine_type_filter and engine_type_filter != "all" and item["engine_type"] != engine_type_filter:
            continue
        if role_filter in VALID_NODE_ROLES and item["role"] != role_filter:
            continue
        if tag_filter and tag_filter not in item.get("tags", []):
            continue
        if q and q not in f"{item['id']} {item['name']} {item['role']} {item['engine_type']} {' '.join(item.get('tags', []))}".lower():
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


@mgmt_api_bp.post("/enforcers")
@require_api_token("nodes:write")
def api_create_enforcer():
    """Pre-provision a standalone enforcer engine and mint a one-time Bearer API key."""
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    name = str(body.get("name") or "").strip()
    if not NODE_NAME_RE.match(name):
        return _err(
            "invalid_name",
            "Enforcer name must be 1-64 characters matching [a-zA-Z0-9._-]",
            400,
        )
    engine_type = str(body.get("engine_type") or body.get("enforcer_type") or "enforcer").strip().lower()
    if not ENGINE_TYPE_RE.match(engine_type):
        return _err("invalid_engine_type", "Invalid enforcer engine_type", 400)
    surface = str(body.get("surface") or "host").strip().lower()
    if surface not in ("http", "host"):
        return _err("invalid_surface", "surface must be 'host' or 'http'", 400)
    sync_mode = str(body.get("sync_mode") or "stream").strip().lower()
    if sync_mode not in ("stream", "snapshot"):
        return _err("invalid_sync_mode", "sync_mode must be 'stream' or 'snapshot'", 400)
    description = str(body.get("description") or "").strip()[:255]
    try:
        tags = list(normalize_tags(body.get("tags"), strict=True))
    except ValueError as exc:
        return _err("validation_error", str(exc), 400)

    enforces = ["ban", "challenge"] if surface == "http" else ["ban"]
    raw_caps = {
        "surface": surface,
        "enforces": enforces,
        "sync_mode": sync_mode,
        "enforcer": engine_type,
        "enforce_blocklists": bool(body.get("enforce_blocklists", sync_mode == "snapshot")),
    }
    caps = sanitize_capabilities_input(raw_caps, engine_type=engine_type, role="enforcer")

    node_id = "nd_" + secrets.token_hex(12)
    api_key = "sk_node_" + secrets.token_hex(24)
    api_key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    now = int(time.time())

    ctx = _ctx()
    try:
        with ctx["db"].fairway_tx() as session:
            session.add(
                Node(
                    id=node_id,
                    name=name,
                    api_key_hash=api_key_hash,
                    status="active",
                    role="enforcer",
                    engine_type=engine_type,
                    capabilities_json=json.dumps(caps, sort_keys=True, separators=(",", ":")),
                    tags_json=json.dumps(tags),
                    description=description,
                    last_seen=0,
                    created_at=now,
                )
            )
    except IntegrityError:
        return _err("node_already_exists", f"An engine named '{name}' already exists", 409)

    fleet_engine_cfg = get_fleet_engine_config(ctx["db"])
    with ctx["db"].fairway_session() as session:
        row = session.get(Node, node_id)
        item = _serialize_node(
            row,
            overlay=ctx["heartbeats"].get_overlay(),
            fleet_etag=ctx["cache"].get_etag(rebuild=False),
            now=now,
            fleet_engine_cfg=fleet_engine_cfg,
            cache=ctx["cache"],
        )
    return jsonify({"node": item, "api_key": api_key}), 201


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
            cache=ctx["cache"],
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
    if "tags" in body:
        try:
            clean_tags = list(normalize_tags(body.get("tags"), strict=True))
        except ValueError as exc:
            return _err("validation_error", str(exc), 400)
        updates["tags_json"] = json.dumps(clean_tags)
    if "config" in body:
        try:
            clean_cfg = normalize_node_config(body.get("config"), is_fleet=False)
        except ValueError as exc:
            return _err("validation_error", str(exc), 400)
        updates["config_json"] = dump_node_config_json(clean_cfg)
    if not updates:
        return _err(
            "validation_error",
            "Provide at least one of: status, description, tags, config",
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


@mgmt_api_bp.put("/nodes/<node_id>/tags")
@require_api_token("nodes:write")
def api_replace_node_tags(node_id: str):
    body = _json_body()
    if body is None:
        return _err("invalid_json", "JSON object body required", 400)
    raw_tags = body.get("tags") if "tags" in body else body
    try:
        clean_tags = list(normalize_tags(raw_tags, strict=True))
    except ValueError as exc:
        return _err("validation_error", str(exc), 400)
    with _ctx()["db"].fairway_tx() as session:
        res = session.execute(
            update(Node).where(Node.id == node_id).values(tags_json=json.dumps(clean_tags))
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
