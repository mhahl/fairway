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



@mgmt_api_bp.get("/alerts")
@require_api_token("alerts:read")
def api_list_alerts():
    db = _ctx()["db"]
    now = int(time.time())
    page, per_page = _parse_paging(default_per_page=50)
    q = (request.args.get("q") or "").strip()
    node = (request.args.get("node") or "").strip()
    engine_filter = (request.args.get("engine") or "").strip().lower()
    range_key = (request.args.get("range") or "24h").strip()
    active_only = (request.args.get("active_only") or "").lower() in ("1", "true", "yes")

    conditions = []
    if range_key in RANGE_SECONDS:
        conditions.append(Alert.created_at >= now - RANGE_SECONDS[range_key])
    if node:
        conditions.append(Alert.node_name == node)
    if engine_filter in ("http", "ssh"):
        conditions.append(Alert.engine == engine_filter)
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


@mgmt_api_bp.get("/security-events")
@require_api_token("logs:read")
def api_list_security_events():
    db = _ctx()["db"]
    page, per_page = _parse_paging(default_per_page=50)
    offset = (page - 1) * per_page
    q = (request.args.get("q") or "").strip()
    engine = (request.args.get("engine") or "").strip().lower()
    event_type = (request.args.get("event_type") or "").strip().lower()
    node = (request.args.get("node") or "").strip()
    ip_arg = (request.args.get("ip") or "").strip()
    username = (request.args.get("username") or "").strip()
    action = (request.args.get("action") or "all").strip().lower()
    range_key = (request.args.get("range") or "").strip()
    since = _parse_int(request.args.get("since"), 0, min_val=0)
    until = _parse_int(request.args.get("until"), 0, min_val=0)

    stmt = select(SecurityEvent)
    if range_key in RANGE_SECONDS and since == 0:
        since = int(time.time()) - RANGE_SECONDS[range_key]
    if since > 0:
        stmt = stmt.where(SecurityEvent.ts >= since)
    if until > 0:
        stmt = stmt.where(SecurityEvent.ts <= until)
    if engine:
        stmt = stmt.where(SecurityEvent.engine == engine)
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type == event_type)
    if node:
        stmt = stmt.where(SecurityEvent.node_name == node)
    if ip_arg:
        stmt = stmt.where(SecurityEvent.ip == ip_arg)
    if username:
        stmt = stmt.where(SecurityEvent.username.ilike(f"%{username}%"))
    if action and action != "all":
        stmt = stmt.where(SecurityEvent.action == action)
    if q:
        exact_ip = None
        try:
            exact_ip = str(ipaddress.ip_address(q))
        except ValueError:
            pass
        if exact_ip is not None:
            stmt = stmt.where(SecurityEvent.ip == exact_ip)
        else:
            like = f"%{q}%"
            stmt = stmt.where(
                or_(
                    SecurityEvent.ip.ilike(like),
                    SecurityEvent.username.ilike(like),
                    SecurityEvent.event_type.ilike(like),
                    SecurityEvent.service.ilike(like),
                    SecurityEvent.message.ilike(like),
                    SecurityEvent.node_name.ilike(like),
                )
            )

    with db.logs_session() as l_session:
        rows = l_session.scalars(
            stmt.order_by(SecurityEvent.ts.desc(), SecurityEvent.id.desc())
            .limit(per_page + 1)
            .offset(offset)
        ).all()
    has_next = len(rows) > per_page
    items = []
    for r in rows[:per_page]:
        item = _model_dict(r)
        try:
            item["attributes"] = json.loads(item.pop("attributes_json", "{}") or "{}")
        except Exception:
            item["attributes"] = {}
        items.append(item)
    return jsonify(
        {"items": items, "pagination": _lookahead_pagination(page, per_page, has_next)}
    )

