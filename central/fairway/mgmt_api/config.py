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
