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
    engine_filter = (request.args.get("engine") or "all").strip().lower()

    with db.fairway_session() as session:
        all_rows = [
            classify_scenario(_serialize_scenario(r), catalog)
            for r in session.scalars(select(Scenario).order_by(Scenario.id))
        ]
    filtered = []
    for sc in all_rows:
        if category and sc["category"] != category:
            continue
        if engine_filter in ("http", "ssh"):
            srcs = [str(x).lower() for x in (sc.get("source_engines") or [])]
            if "*" not in srcs and engine_filter not in srcs:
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
