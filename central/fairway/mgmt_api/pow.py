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
