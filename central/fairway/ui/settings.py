from __future__ import annotations

import hashlib
from . import _helpers as _h
from ._helpers import *  # noqa: F401, F403
from ._helpers import (
    _REF_ID_RE,
    _build_pagination,
    _ctx,
    _list_active_services,
    _list_fleet_tags,
    _model_dict,
    _normalize_host,
    _paginate_list,
    _parse_engine_config_form,
    _parse_int,
    _parse_pagination,
    _parse_token_list,
    _render_with_toast,
    _render_yaml_error,
    _replace_url_headers,
    _resolve_node_link,
    _resolve_scenario_links,
    _toast_headers,
    _yaml_error_location,
)
from ..api import NODE_NAME_RE
from ..changelog import record_decision_delete, record_decision_upsert
from ..engines import (
    ENGINE_TYPE_RE,
    SERVICE_NAME_RE,
    VALID_NODE_ROLES,
    capability_chips,
    format_service_label,
    normalize_node_role,
    normalize_service_name,
    resolve_node_capabilities,
    sanitize_capabilities_input,
)
from ..yaml_io import is_valid_scenario_metric




VALID_SETTINGS_TABS = ("general", "allowlists", "engines", "notifications", "tokens")


def _query_allowlists() -> dict[str, Any]:
    db = _ctx()["db"]
    with db.fairway_session() as session:
        all_allowlists = [
            _model_dict(r)
            for r in session.scalars(
                select(Allowlist).order_by(Allowlist.kind, Allowlist.id)
            )
        ]
    allowlists, pg = _paginate_list(
        all_allowlists, request.values, default_per_page=25
    )
    return {
        "allowlists": allowlists,
        "allowlists_total": len(all_allowlists),
        "pg": pg,
        "per_page": pg["per_page"],
    }


def _query_api_tokens() -> dict[str, Any]:
    db = _ctx()["db"]
    now = int(time.time())
    with db.fairway_session() as session:
        all_tokens = [
            serialize_api_token(r, now=now)
            for r in session.scalars(
                select(ApiToken).order_by(ApiToken.created_at.desc(), ApiToken.id.desc())
            )
        ]
    active_tokens_count = sum(1 for t in all_tokens if t.get("status") == "active")
    paged, tokens_pg = _paginate_list(all_tokens, request.values, default_per_page=25)
    return {
        "api_tokens": paged,
        "api_tokens_total": len(all_tokens),
        "active_tokens_count": active_tokens_count,
        "tokens_pg": tokens_pg,
        "all_api_scopes": ALL_API_SCOPES,
    }


def _settings_context(active_tab: str = "general") -> dict[str, Any]:
    ctx = _ctx()
    db = ctx["db"]
    al_data = _query_allowlists()
    tok_data = _query_api_tokens()
    settings = db.get_all_settings()
    managed_keys = db.managed_setting_keys()
    logs_size = 0
    if active_tab == "general":
        try:
            with db.logs_session() as logs_sess:
                logs_size = int(
                    logs_sess.scalar(text("SELECT pg_total_relation_size('access_logs')")) or 0
                )
        except Exception:
            logs_size = 0
    fleet_engine_cfg = get_fleet_engine_config(db)
    return {
        **al_data,
        **tok_data,
        "active_tab": active_tab,
        "s": settings,
        "fleet_engine_cfg": fleet_engine_cfg,
        "has_fleet_engine_defaults": bool(fleet_engine_cfg),
        "valid_block_modes": VALID_BLOCK_MODES,
        "saved_notice": (request.args.get("saved") or "").strip(),
        "engine_defaults_saved": (request.args.get("engine_saved") or "").strip(),
        "engine_defaults_error": (request.args.get("engine_error") or "").strip(),
        "managed_keys": managed_keys,
        "logs_size": logs_size,
        "db_backend": db.dialect_name,
    }


@ui_bp.post("/settings/engine-defaults")
def update_fleet_engine_defaults():
    ctx = _ctx()
    db = ctx["db"]
    if "fleet_engine_config" in db.managed_setting_keys():
        return redirect(
            url_for("ui.settings", tab="engines", engine_error="Managed via ConfigMap/Secret")
        )
    if (request.form.get("action") or "").strip() == "reset":
        set_fleet_engine_config(db, {})
        return redirect(url_for("ui.settings", tab="engines", engine_saved="reset"))
    try:
        clean = _parse_engine_config_form(request.form, is_fleet=True)
        set_fleet_engine_config(db, clean)
    except ValueError as exc:
        return redirect(url_for("ui.settings", tab="engines", engine_error=str(exc)))
    return redirect(url_for("ui.settings", tab="engines", engine_saved="1"))


@ui_bp.get("/settings")
def settings():
    active_tab = (request.args.get("tab") or "general").strip().lower()
    if active_tab not in VALID_SETTINGS_TABS:
        active_tab = "general"
    return render_template(
        "settings.html",
        page="settings",
        page_title="Settings",
        page_subtitle="Global allowlists, fleet engine defaults, notification webhooks, and automation API tokens.",
        **_settings_context(active_tab=active_tab),
    )


@ui_bp.get("/partials/settings/allowlists")
def partial_allowlists_table():
    data = _query_allowlists()
    resp = make_response(render_template("partials/allowlists_table.html", **data))
    resp.headers.update(
        _replace_url_headers("ui.settings", {"tab": "allowlists"}, data["pg"])
    )
    return resp


@ui_bp.post("/settings/allowlists")
def add_allowlist():
    ctx = _ctx()
    raw_cidr = request.form.get("cidr", "").strip()
    kind = request.form.get("kind", "allow").strip()
    note = request.form.get("note", "").strip()
    if kind not in ("allow", "trusted_proxy"):
        kind = "allow"
    try:
        norm = str(ipaddress.ip_network(raw_cidr, strict=False))
    except ValueError:
        return _render_with_toast(
            "partials/allowlists_table.html",
            "Invalid IP or CIDR",
            "error",
            **_query_allowlists(),
        ), 400

    now = int(time.time())
    db = ctx["db"]
    with db.fairway_tx() as session:
        stmt = db.upsert(Allowlist).values(
            cidr=norm, kind=kind, note=note, created_at=now
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=[Allowlist.cidr],
            set_={"kind": stmt.excluded.kind, "note": stmt.excluded.note},
        )
        session.execute(stmt)
    ctx["cache"].mark_allowlists_dirty()
    if request.args.get("quick") == "1":
        resp = Response("", status=200)
        resp.headers.update(_toast_headers(f"Allowlisted {norm}", "success"))
        return resp
    data = _query_allowlists()
    resp = _render_with_toast(
        "partials/allowlists_table.html",
        f"Added {norm} to {kind}",
        "success",
        **data,
    )
    resp.headers.update(
        _replace_url_headers("ui.settings", {"tab": "allowlists"}, data["pg"])
    )
    return resp


@ui_bp.delete("/settings/allowlists/<int:entry_id>")
def delete_allowlist(entry_id: int):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        session.execute(delete(Allowlist).where(Allowlist.id == entry_id))
    ctx["cache"].mark_allowlists_dirty()
    data = _query_allowlists()
    resp = _render_with_toast(
        "partials/allowlists_table.html",
        "Allowlist entry removed",
        "success",
        **data,
    )
    resp.headers.update(
        _replace_url_headers("ui.settings", {"tab": "allowlists"}, data["pg"])
    )
    return resp


@ui_bp.get("/partials/settings/tokens")
def partial_api_tokens_table():
    return render_template("partials/api_tokens_table.html", **_query_api_tokens())


@ui_bp.post("/settings/tokens")
def create_api_token_ui():
    ctx = _ctx()
    name = (request.form.get("name") or "").strip()
    scope_preset = (request.form.get("scope_preset") or "full").strip().lower()
    if scope_preset == "read":
        scopes: Any = ["read"]
    elif scope_preset == "custom":
        scopes = request.form.getlist("scopes") or ["read"]
    else:
        scopes = ["*"]
    exp_days_raw = (request.form.get("expires_in_days") or "0").strip()
    exp_days = _parse_int(exp_days_raw, 0, min_val=0, max_val=3650)
    try:
        meta, raw_secret = create_api_token(
            ctx["db"],
            name=name,
            scopes=scopes,
            expires_in_days=exp_days if exp_days > 0 else None,
            created_by=getattr(g, "admin_user", "admin"),
        )
    except ValueError as exc:
        return _render_with_toast(
            "partials/api_tokens_table.html",
            str(exc),
            "error",
            **_query_api_tokens(),
        ), 400
    return _render_with_toast(
        "partials/api_tokens_table.html",
        f"API token '{meta['name']}' created. Copy it now.",
        "success",
        created_token_secret=raw_secret,
        created_token_name=meta["name"],
        **_query_api_tokens(),
    )


@ui_bp.post("/settings/tokens/<token_id>/revoke")
def revoke_api_token_ui(token_id: str):
    with _ctx()["db"].fairway_tx() as session:
        session.execute(
            update(ApiToken).where(ApiToken.id == token_id).values(revoked=1)
        )
    return _render_with_toast(
        "partials/api_tokens_table.html",
        "API token revoked",
        "success",
        **_query_api_tokens(),
    )


@ui_bp.delete("/settings/tokens/<token_id>")
def delete_api_token_ui(token_id: str):
    with _ctx()["db"].fairway_tx() as session:
        session.execute(delete(ApiToken).where(ApiToken.id == token_id))
    return _render_with_toast(
        "partials/api_tokens_table.html",
        "API token deleted",
        "success",
        **_query_api_tokens(),
    )


@ui_bp.post("/settings/enrollment")
def update_enrollment_settings():
    ctx = _ctx()
    db = ctx["db"]
    managed = db.managed_setting_keys()
    action = request.form.get("action", "toggle_auto")
    if action == "rotate_token":
        if "enroll_token" not in managed:
            new_tok = "enr_" + secrets.token_hex(24)
            db.set_setting("enroll_token", new_tok)
        return redirect(url_for("ui.settings", tab="general", saved="token_rotated"))
    if "auto_approve_nodes" not in managed:
        cur = db.get_setting("auto_approve_nodes", "true").lower() == "true"
        db.set_setting("auto_approve_nodes", "false" if cur else "true")
    return redirect(url_for("ui.settings", tab="general", saved="enrollment"))


@ui_bp.post("/settings/retention")
def update_retention():
    ctx = _ctx()
    db = ctx["db"]
    managed = db.managed_setting_keys()
    action = request.form.get("action", "save")
    if "log_retention_days" in managed:
        days = _parse_int(db.get_setting("log_retention_days", "7"), 7, min_val=1, max_val=30)
    else:
        days = _parse_int(request.form.get("log_retention_days"), 7, min_val=1, max_val=30)
        db.set_setting("log_retention_days", str(days))
    if action == "prune":
        cutoff = int(time.time()) - days * 86400
        while True:
            with db.logs_tx() as session:
                subq = (
                    select(AccessLog.id)
                    .where(AccessLog.ts < cutoff)
                    .limit(5000)
                )
                res = session.execute(
                    delete(AccessLog).where(AccessLog.id.in_(subq))
                )
                deleted = res.rowcount or 0
            if deleted < 5000:
                break
    return redirect(
        url_for("ui.settings", tab="general", saved="pruned" if action == "prune" else "retention")
    )


@ui_bp.post("/settings/notifications")
def update_notifications():
    ctx = _ctx()
    db = ctx["db"]
    managed = db.managed_setting_keys()
    test_channel = request.form.get("test_channel", "").strip()

    updates = {
        "notify_on_ban": "true" if request.form.get("notify_on_ban") else "false",
        "notify_on_node_offline": "true" if request.form.get("notify_on_node_offline") else "false",
        "notify_on_feed_error": "true" if request.form.get("notify_on_feed_error") else "false",
        "smtp_host": request.form.get("smtp_host", "").strip(),
        "smtp_port": str(_parse_int(request.form.get("smtp_port"), 587, min_val=1, max_val=65535)),
        "smtp_username": request.form.get("smtp_username", "").strip(),
        "smtp_from_addr": request.form.get("smtp_from_addr", "").strip(),
        "smtp_to_addrs": request.form.get("smtp_to_addrs", "").strip(),
        "smtp_use_tls": "true" if request.form.get("smtp_use_tls") else "false",
        "telegram_chat_id": request.form.get("telegram_chat_id", "").strip(),
    }
    if request.form.get("smtp_password", ""):
        updates["smtp_password"] = request.form["smtp_password"]
    if request.form.get("telegram_bot_token", ""):
        updates["telegram_bot_token"] = request.form["telegram_bot_token"].strip()
    updates = {k: v for k, v in updates.items() if k not in managed}
    db.set_settings_bulk(updates)

    if test_channel and ctx.get("notifier") is not None:
        ok, msg = ctx["notifier"].send_test(test_channel)
        if request.headers.get("HX-Request"):
            resp = Response("", status=200)
            resp.headers.update(_toast_headers(msg, "success" if ok else "error"))
            return resp
    if request.headers.get("HX-Request"):
        resp = Response("", status=200)
        resp.headers.update(_toast_headers("Notification settings saved", "success"))
        return resp
    return redirect(url_for("ui.settings", tab="notifications", saved="notifications"))

