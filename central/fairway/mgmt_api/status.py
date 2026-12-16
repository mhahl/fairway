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

from flask import Response, current_app, g, jsonify, request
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


# ---------------------------------------------------------------------------


@mgmt_api_bp.get("/me")
@require_api_token("read")
def api_me():
    return jsonify({"token": g.api_token})


@mgmt_api_bp.get("/services")
@require_api_token("read")
def api_list_services():
    """Return all active telemetry services (always including http and ssh, plus dynamic engines)."""
    db = _ctx()["db"]
    found: set[str] = {"http", "ssh"}
    with db.logs_session() as l_sess:
        for eng in l_sess.scalars(select(SecurityEvent.engine).distinct()).all():
            e = str(eng or "").strip().lower()
            if e:
                found.add(e)
    with db.fairway_session() as session:
        for raw_src in session.scalars(select(Scenario.source_engines_json)).all():
            for s in normalize_source_engines(raw_src):
                if s and s != "*":
                    found.add(s)
    ordered = ["http", "ssh"] + sorted(s for s in found if s not in ("http", "ssh"))
    return jsonify(
        {
            "items": [
                {"id": svc, "label": format_service_label(svc)} for svc in ordered
            ]
        }
    )


@mgmt_api_bp.get("/status")
@require_api_token("read")
def api_status():
    from .. import __version__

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
    from .. import __version__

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
