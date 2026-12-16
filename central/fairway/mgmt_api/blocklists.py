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
        action=str(body.get("action") or "ban").strip().lower(),
        target_engines=body.get("target_engines"),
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
