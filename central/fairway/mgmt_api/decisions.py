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
    target_engine_filter = (request.args.get("target_engine") or request.args.get("engine") or "all").strip().lower()
    q = (request.args.get("q") or "").strip()

    conditions = [
        Decision.action.in_(("ban", "challenge")),
        or_(Decision.expires_at == 0, Decision.expires_at > now),
    ]
    if action_filter in ("ban", "challenge"):
        conditions.append(Decision.action == action_filter)
    if source_filter in ("manual", "url_rule", "scenario"):
        conditions.append(Decision.source == source_filter)
    if target_engine_filter == "http":
        conditions.append(
            or_(
                Decision.target_engines_json == "[]",
                Decision.target_engines_json.ilike('%"http"%'),
                Decision.action == "challenge",
            )
        )
    elif target_engine_filter == "host":
        conditions.append(Decision.action == "ban")
        conditions.append(
            or_(
                Decision.target_engines_json == "[]",
                Decision.target_engines_json.ilike('%"host"%'),
            )
        )
    elif target_engine_filter and target_engine_filter != "all":
        tag_tok = normalize_tags([target_engine_filter])
        if tag_tok:
            conditions.append(Decision.target_engines_json.ilike(f'%"{tag_tok[0]}"%'))
    tag_q = (request.args.get("tag") or "").strip().lower()
    if tag_q:
        tag_tok = normalize_tags([tag_q])
        if tag_tok:
            conditions.append(Decision.target_engines_json.ilike(f'%"{tag_tok[0]}"%'))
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
        raw_t = item.pop("target_engines_json", "[]")
        norm_t = list(normalize_target_selectors(raw_t))
        item["target_engines"] = norm_t
        item["target_tags"] = norm_t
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
    raw_targets = body.get("target_tags") if "target_tags" in body else body.get("target_engines")
    if raw_targets is not None and not isinstance(raw_targets, (list, str)):
        return _err("invalid_target_tags", "target_tags must be a list of tags or engines", 400)
    try:
        norm_targets = normalize_target_selectors(raw_targets, strict=True)
    except ValueError as exc:
        return _err("invalid_target_tags", str(exc), 400)
    if decision_action == "challenge" and norm_targets == ("host",):
        return _err(
            "invalid_target_tags",
            "challenge action is not supported on host-only targets",
            400,
        )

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
    targets_json = json.dumps(list(norm_targets))

    with db.fairway_tx() as session:
        stmt = db.upsert(Decision).values(
            target=target,
            scope=scope,
            action=decision_action,
            target_engines_json=targets_json,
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
                    "target_engines_json": stmt.excluded.target_engines_json,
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
        if row is not None:
            record_decision_upsert(session, row, now=now)
        item = _model_dict(row) if row else {}
    if item:
        item["target_engines"] = list(norm_targets)
        item["target_tags"] = list(norm_targets)
        item.pop("target_engines_json", None)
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
        existing_rows = session.scalars(select(Decision).where(Decision.id.in_(dec_ids))).all()
        if op == "revoke":
            for dec in existing_rows:
                record_decision_delete(session, dec, now=now)
            res = session.execute(delete(Decision).where(Decision.id.in_(dec_ids)))
            affected = int(res.rowcount or 0)
        elif op == "extend":
            res = session.execute(
                update(Decision).where(Decision.id.in_(dec_ids)).values(expires_at=expires_at)
            )
            affected = int(res.rowcount or 0)
            for dec in existing_rows:
                dec.expires_at = expires_at
                record_decision_upsert(session, dec, now=now)
        else:
            res = session.execute(
                update(Decision)
                .where(Decision.id.in_(dec_ids))
                .values(action=op, expires_at=expires_at)
            )
            affected = int(res.rowcount or 0)
            for dec in existing_rows:
                dec.action = op
                dec.expires_at = expires_at
                record_decision_upsert(session, dec, now=now)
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
        record_decision_delete(session, dec)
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
        matched_rows = session.scalars(
            select(Decision).where(or_(Decision.target == normalized, Decision.target == raw_target))
        ).all()
        for dec in matched_rows:
            record_decision_delete(session, dec)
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

    verdicts = bl_result.get("verdicts") or {
        "http": "allow",
        "host": "allow",
    }
    return jsonify(
        {
            "ip": norm_ip,
            "allowlisted": allowlisted,
            "allowlisted_http": bl_result.get("allowlisted_http", allowlisted),
            "allowlisted_host": bl_result.get("allowlisted_host", False),
            "verdicts": verdicts,
            "active_decisions": active_matches,
            "blocklist_matches": bl_result.get("matches", []),
            "effective_action": verdicts.get("http", "allow"),
        }
    )


# ---------------------------------------------------------------------------
# 3. Alerts, Access Logs & Overview Timeline
