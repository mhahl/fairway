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
from ..feeds import _url_origin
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


STARTER_BLOCKLIST_YAML = """name: Custom Threat Feed
kind: http
url: https://example.com/blocklist.txt
format: lines
enabled: true
refresh_minutes: 60
min_score: 0
"""


def _validate_blocklist_form(form) -> tuple[dict[str, Any] | None, str | None]:
    name = form.get("name", "").strip()
    kind = (form.get("kind", "http") or "http").strip().lower()
    url = form.get("url", "").strip()
    fmt = (form.get("format", "lines") or "lines").strip().lower()
    auth_header = form.get("auth_header", "").strip()
    action = (form.get("action", "ban") or "ban").strip().lower()
    raw_targets = form.get("target_tags") if "target_tags" in form else form.get("target_engines", "")
    try:
        norm_targets = list(normalize_target_selectors(raw_targets, strict=True))
    except ValueError as exc:
        return None, str(exc)
    if action == "challenge" and norm_targets == ["host"]:
        return None, "Compute Challenge (PoW) is not supported on host-only targets"
    target_engines = norm_targets

    if not name:
        return None, "Feed name is required"
    if kind not in VALID_FEED_KINDS:
        return None, f"Invalid feed kind: {kind}"
    if fmt not in VALID_FEED_FORMATS:
        return None, f"Invalid feed format: {fmt}"
    if action not in VALID_BLOCKLIST_ACTIONS:
        return None, f"Invalid blocklist action: {action}"

    try:
        refresh_min = max(1, int(form.get("refresh_minutes", "60") or "60"))
        min_score = max(0, int(form.get("min_score", "0") or "0"))
    except ValueError:
        return None, "Refresh interval and min score must be integers"

    if kind == "http":
        if not url.startswith(("http://", "https://")):
            return None, "Name and valid HTTP(S) URL are required"
        if auth_header:
            try:
                parse_auth_header(auth_header)
            except ValueError as exc:
                return None, str(exc)
    else:
        try:
            tokens = parse_geo_tokens(kind, url)
        except ValueError as exc:
            return None, str(exc)
        url = ",".join(tokens)
        fmt = "lines"
        auth_header = ""
        min_score = 0

    return {
        "name": name,
        "kind": kind,
        "url": url,
        "format": fmt,
        "auth_header": auth_header,
        "action": action,
        "target_engines": target_engines,
        "refresh_minutes": refresh_min,
        "min_score": min_score,
    }, None


def _query_blocklists(*, tab_override: str | None = None):
    ctx = _ctx()
    db = ctx["db"]
    tab = tab_override or request.args.get("tab") or request.form.get("tab") or "policies"
    if tab == "visual":
        tab = "policies"
    if tab not in ("policies", "settings", "yaml"):
        tab = "policies"
    from_tab = request.args.get("from", "policies")
    if from_tab not in ("policies", "settings"):
        from_tab = "policies"

    hits_map = compute_feed_hits_24h(db)
    feeds = []
    with db.fairway_session() as session:
        bl_objs = session.scalars(select(Blocklist).order_by(Blocklist.name.asc())).all()
        cf_count = (
            session.scalar(
                select(func.count())
                .select_from(Allowlist)
                .where(Allowlist.kind == "trusted_proxy", Allowlist.note == CF_AUTO_NOTE)
            )
            or 0
        )
    for bl in bl_objs:
        item = _model_dict(bl)
        item["kind"] = (item.get("kind") or "http").strip().lower()
        item["format"] = (item.get("format") or "lines").strip().lower()
        item["action"] = (item.get("action") or "ban").strip().lower()
        eff_targets = list(normalize_target_selectors(item.get("target_engines_json")))
        item["target_engines"] = eff_targets
        item["target_tags"] = eff_targets
        item["target_scope_label"] = ", ".join(eff_targets) if eff_targets else ""
        item["has_auth"] = bool(item.get("auth_header"))
        item["hits_24h"] = hits_map.get(item["id"], 0)
        err = item.get("last_error") or ""
        item["spike_tripped"] = "Circuit breaker:" in err and ">3x" in err
        feeds.append(item)

    total_feeds = len(feeds)
    enabled_feeds = sum(1 for f in feeds if f["enabled"])
    raw_entries = sum(int(f["entry_count"]) for f in feeds if f["enabled"])
    failing_feeds = sum(1 for f in feeds if f["enabled"] and f["last_error"])

    snap = ctx["cache"].get_snapshot()
    snapshot_ips = snap.decision_ip_count
    snapshot_cidrs = snap.decision_cidr_count
    snapshot_gzip_kb = round(len(snap.gzip_bytes) / 1024.0, 1)

    host_snap = ctx["cache"].get_decisions_snapshot(include_blocklists=True)
    host_snapshot_ips = host_snap.decision_ip_count
    host_snapshot_cidrs = host_snap.decision_cidr_count

    cf_last = _parse_int(db.get_setting("cloudflare_last_synced", "0"), 0, min_val=0)
    cf_auto = db.get_setting("cloudflare_auto_sync", "false").lower() == "true"

    yaml_doc = export_blocklists_yaml(db) if tab == "yaml" else ""
    geoip_loaded = bool(ctx.get("geoip") is not None and ctx["geoip"].is_loaded())

    return {
        "tab": tab,
        "feeds": feeds,
        "total_feeds": total_feeds,
        "enabled_feeds": enabled_feeds,
        "raw_entries": raw_entries,
        "failing_feeds": failing_feeds,
        "snapshot_ips": snapshot_ips,
        "snapshot_cidrs": snapshot_cidrs,
        "snapshot_gzip_kb": snapshot_gzip_kb,
        "host_snapshot_ips": host_snapshot_ips,
        "host_snapshot_cidrs": host_snapshot_cidrs,
        "cf_count": cf_count,
        "cf_last": cf_last,
        "cf_auto": cf_auto,
        "yaml_doc": yaml_doc,
        "geoip_loaded": geoip_loaded,
    }


@ui_bp.get("/blocklists")
def blocklists():
    data = _query_blocklists()
    return render_template(
        "blocklists.html",
        page="blocklists",
        page_title="Blocklists",
        page_subtitle="Managed threat feeds, GeoIP/ASN lists, and custom HTTP blocklists compiled into your edge snapshot.",
        **data,
    )


@ui_bp.get("/partials/blocklists/grid")
def partial_blocklists_grid():
    data = _query_blocklists()
    return render_template("partials/blocklists_grid.html", **data)


@ui_bp.get("/partials/blocklists/new")
def partial_new_blocklist_modal():
    ctx = _ctx()
    mode = request.args.get("mode", "form")
    if mode not in ("form", "yaml"):
        mode = "form"
    geoip_loaded = bool(ctx.get("geoip") is not None and ctx["geoip"].is_loaded())
    return render_template(
        "partials/blocklist_modal.html",
        feed=None,
        feed_yaml=STARTER_BLOCKLIST_YAML,
        initial_mode=mode,
        geoip_loaded=geoip_loaded,
        fleet_tags=_list_fleet_tags(ctx["db"]),
    )


@ui_bp.get("/partials/blocklists/<feed_id>/edit")
def partial_edit_blocklist_modal(feed_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        bl = session.get(Blocklist, feed_id)
    if bl is None:
        return Response("Blocklist not found", status=404)
    feed = _model_dict(bl)
    feed["kind"] = (feed.get("kind") or "http").strip().lower()
    feed["format"] = (feed.get("format") or "lines").strip().lower()
    feed["action"] = (feed.get("action") or "ban").strip().lower()
    feed["target_engines"] = list(normalize_target_selectors(feed.get("target_engines_json")))
    feed["target_tags"] = feed["target_engines"]
    mode = request.args.get("mode", "form")
    if mode not in ("form", "yaml"):
        mode = "form"
    geoip_loaded = bool(ctx.get("geoip") is not None and ctx["geoip"].is_loaded())
    masked_feed = {**feed, "auth_header": ""}
    return render_template(
        "partials/blocklist_modal.html",
        feed=feed,
        feed_yaml=dump_blocklist_yaml(masked_feed),
        initial_mode=mode,
        geoip_loaded=geoip_loaded,
        fleet_tags=_list_fleet_tags(ctx["db"]),
    )


@ui_bp.post("/blocklists")
def create_blocklist():
    ctx = _ctx()
    data, err = _validate_blocklist_form(request.form)
    if err:
        return _render_with_toast(
            "partials/blocklists_grid.html",
            err,
            "error",
            **_query_blocklists(tab_override="visual"),
        ), 400

    slug = re.sub(r"[^a-z0-9]+", "_", data["name"].lower()).strip("_") or "custom"
    feed_id = f"custom_{slug}_{secrets.token_hex(3)}"
    try:
        with ctx["db"].fairway_tx() as session:
            session.add(
                Blocklist(
                    id=feed_id,
                    name=data["name"],
                    kind=data["kind"],
                    url=data["url"],
                    format=data["format"],
                    auth_header=data["auth_header"],
                    action=data["action"],
                    target_engines_json=json.dumps(data["target_engines"]),
                    enabled=1,
                    refresh_minutes=data["refresh_minutes"],
                    min_score=data["min_score"],
                )
            )
    except IntegrityError:
        return _render_with_toast(
            "partials/blocklists_grid.html",
            f"A blocklist named '{data['name']}' already exists",
            "error",
            **_query_blocklists(tab_override="visual"),
        ), 400

    sync_now = request.form.get("sync_now", "") in ("1", "true", "on")
    if sync_now:
        ok, sync_msg = refresh_blocklist(
            ctx["db"],
            ctx["cache"],
            feed_id,
            notifier=ctx.get("notifier"),
            geoip=ctx.get("geoip"),
        )
        msg = (
            f"Added '{data['name']}': {sync_msg}"
            if ok
            else f"Added '{data['name']}', sync failed: {sync_msg}"
        )
        level = "success" if ok else "warning"
    else:
        msg = f"Added blocklist '{data['name']}'"
        level = "success"

    return _render_with_toast(
        "partials/blocklists_grid.html",
        msg,
        level,
        **_query_blocklists(tab_override="visual"),
    )


@ui_bp.post("/blocklists/<feed_id>/edit")
def edit_blocklist(feed_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        existing_obj = session.get(Blocklist, feed_id)
        existing = _model_dict(existing_obj) if existing_obj is not None else None
    if existing is None:
        return _render_with_toast(
            "partials/blocklists_grid.html",
            "Blocklist not found",
            "error",
            **_query_blocklists(tab_override="visual"),
        ), 404

    data, err = _validate_blocklist_form(request.form)
    if err:
        return _render_with_toast(
            "partials/blocklists_grid.html",
            err,
            "error",
            **_query_blocklists(tab_override="visual"),
        ), 400

    if data["kind"] == "http":
        clear_auth = request.form.get("clear_auth_header", "") in ("1", "true", "on")
        if clear_auth:
            data["auth_header"] = ""
        elif not data["auth_header"]:
            # Only carry over stored auth_header when the feed origin (scheme, host, port) is unchanged
            # so a modified URL cannot exfiltrate credentials stored for a different host.
            if _url_origin(data["url"]) == _url_origin(existing["url"] or ""):
                data["auth_header"] = existing["auth_header"] or ""
            else:
                data["auth_header"] = ""

    source_changed = (
        data["url"] != existing["url"]
        or data["kind"] != (existing["kind"] or "http")
        or data["format"] != (existing["format"] or "lines")
        or data["min_score"] != int(existing["min_score"])
    )
    action_changed = (
        data["action"] != (existing["action"] or "ban")
        or list(normalize_target_engines(existing.get("target_engines_json")))
        != data["target_engines"]
    )
    try:
        with ctx["db"].fairway_tx() as session:
            values: dict[str, Any] = {
                "name": data["name"],
                "kind": data["kind"],
                "url": data["url"],
                "format": data["format"],
                "auth_header": data["auth_header"],
                "action": data["action"],
                "target_engines_json": json.dumps(data["target_engines"]),
                "refresh_minutes": data["refresh_minutes"],
                "min_score": data["min_score"],
            }
            if source_changed:
                values["etag"] = ""
                values["last_modified"] = ""
            session.execute(
                update(Blocklist).where(Blocklist.id == feed_id).values(**values)
            )
    except IntegrityError:
        return _render_with_toast(
            "partials/blocklists_grid.html",
            f"A blocklist named '{data['name']}' already exists",
            "error",
            **_query_blocklists(tab_override="visual"),
        ), 400

    if action_changed:
        ctx["cache"].mark_blocklists_dirty()

    sync_now = request.form.get("sync_now", "") in ("1", "true", "on")
    if sync_now:
        ok, sync_msg = refresh_blocklist(
            ctx["db"],
            ctx["cache"],
            feed_id,
            notifier=ctx.get("notifier"),
            geoip=ctx.get("geoip"),
            force=source_changed,
        )
        msg = (
            f"Updated '{data['name']}': {sync_msg}"
            if ok
            else f"Updated '{data['name']}', sync failed: {sync_msg}"
        )
        level = "success" if ok else "warning"
    else:
        msg = f"Updated blocklist '{data['name']}'"
        level = "success"

    return _render_with_toast(
        "partials/blocklists_grid.html",
        msg,
        level,
        **_query_blocklists(tab_override="visual"),
    )


@ui_bp.post("/blocklists/yaml")
def create_blocklist_yaml():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    try:
        items = upsert_blocklist_from_yaml(ctx["db"], yaml_text, cache=ctx["cache"])
        label = items[0][1] if len(items) == 1 else f"{len(items)} feeds"
        return _render_with_toast(
            "partials/blocklists_grid.html",
            f"Saved blocklist YAML ({label})",
            "success",
            **_query_blocklists(tab_override="visual"),
        )
    except (ValueError, IntegrityError, Exception) as exc:
        err_msg = (
            "A blocklist with that name already exists"
            if isinstance(exc, IntegrityError)
            else str(exc)
        )
        return _render_yaml_error(
            exc,
            err_msg=err_msg,
            toast_prefix="Invalid YAML: ",
            retarget="#blocklist-yaml-error",
        )


@ui_bp.post("/blocklists/<feed_id>/edit-yaml")
def edit_blocklist_yaml(feed_id: str):
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    with ctx["db"].fairway_session() as session:
        existing_auth = (
            session.scalar(
                select(Blocklist.auth_header).where(Blocklist.id == feed_id)
            )
            or ""
        )
    has_auth_key = bool(re.search(r"^\s*auth_header\s*:", yaml_text, re.MULTILINE))
    try:
        items = upsert_blocklist_from_yaml(
            ctx["db"], yaml_text, expected_id=feed_id, cache=ctx["cache"]
        )
        if existing_auth and not has_auth_key:
            with ctx["db"].fairway_tx() as session:
                session.execute(
                    update(Blocklist)
                    .where(
                        Blocklist.id == feed_id,
                        Blocklist.kind == "http",
                        Blocklist.auth_header == "",
                    )
                    .values(auth_header=existing_auth)
                )
        return _render_with_toast(
            "partials/blocklists_grid.html",
            f"Updated '{items[0][1]}' via YAML",
            "success",
            **_query_blocklists(tab_override="visual"),
        )
    except (ValueError, IntegrityError, Exception) as exc:
        err_msg = (
            "A blocklist with that name already exists"
            if isinstance(exc, IntegrityError)
            else str(exc)
        )
        return _render_yaml_error(
            exc,
            err_msg=err_msg,
            toast_prefix="Invalid YAML: ",
            retarget="#blocklist-yaml-error",
        )


@ui_bp.post("/blocklists/<feed_id>/toggle")
def toggle_blocklist(feed_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        session.execute(
            update(Blocklist)
            .where(Blocklist.id == feed_id)
            .values(enabled=case((Blocklist.enabled == 1, 0), else_=1))
        )
    ctx["cache"].mark_blocklists_dirty()
    return _render_with_toast(
        "partials/blocklists_grid.html",
        "Blocklist updated",
        "success",
        **_query_blocklists(tab_override="visual"),
    )


@ui_bp.post("/blocklists/<feed_id>/sync")
def sync_blocklist_now(feed_id: str):
    ctx = _ctx()
    force = (
        request.form.get("force", "") in ("1", "true", "on")
        or request.args.get("force", "") in ("1", "true", "on")
    )
    ok, msg = refresh_blocklist(
        ctx["db"],
        ctx["cache"],
        feed_id,
        notifier=ctx.get("notifier"),
        geoip=ctx.get("geoip"),
        force=force,
    )
    level = "success" if ok else "error"
    return _render_with_toast(
        "partials/blocklists_grid.html",
        msg,
        level,
        **_query_blocklists(tab_override="visual"),
    )


@ui_bp.post("/blocklists/sync-all")
def sync_all_blocklists():
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        feed_ids = list(
            session.scalars(
                select(Blocklist.id)
                .where(Blocklist.enabled == 1)
                .order_by(Blocklist.name.asc())
            )
        )
    ok_count = 0
    fail_count = 0
    if feed_ids:
        db = ctx["db"]
        cache = ctx["cache"]
        notifier = ctx.get("notifier")
        geoip = ctx.get("geoip")

        def _refresh_one(fid: str) -> bool:
            ok, _ = refresh_blocklist(
                db,
                cache,
                fid,
                notifier=notifier,
                geoip=geoip,
            )
            return ok

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(_refresh_one, feed_ids))
        ok_count = sum(1 for ok in results if ok)
        fail_count = len(results) - ok_count

    if not feed_ids:
        msg, level = "No enabled feeds to sync", "info"
    elif fail_count == 0:
        msg, level = f"Synced {ok_count} enabled feed{'s' if ok_count != 1 else ''}", "success"
    else:
        msg, level = f"Synced {ok_count} feeds ({fail_count} failed)", "warning"

    return _render_with_toast(
        "partials/blocklists_grid.html",
        msg,
        level,
        **_query_blocklists(tab_override="visual"),
    )


@ui_bp.delete("/blocklists/<feed_id>")
def delete_blocklist(feed_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        session.execute(delete(Blocklist).where(Blocklist.id == feed_id))
    ctx["cache"].mark_blocklists_dirty()
    return _render_with_toast(
        "partials/blocklists_grid.html",
        "Blocklist removed",
        "success",
        **_query_blocklists(tab_override="visual"),
    )


@ui_bp.post("/partials/blocklists/preview")
def preview_blocklist_impact_route():
    ctx = _ctx()
    kind = (request.form.get("kind", "http") or "http").strip().lower()
    url = request.form.get("url", "").strip()
    fmt = (request.form.get("format", "lines") or "lines").strip().lower()
    auth_header = request.form.get("auth_header", "").strip()
    clear_auth = request.form.get("clear_auth_header", "") in ("1", "true", "on")
    feed_id = request.form.get("feed_id", "").strip()
    if kind == "http" and not auth_header and not clear_auth and feed_id:
        with ctx["db"].fairway_session() as session:
            existing_row = session.execute(
                select(Blocklist.url, Blocklist.auth_header).where(Blocklist.id == feed_id)
            ).mappings().first()
        if (
            existing_row
            and existing_row["auth_header"]
            and _url_origin(url) == _url_origin(existing_row["url"] or "")
        ):
            auth_header = existing_row["auth_header"]
    min_score = _parse_int(request.form.get("min_score"), 0, min_val=0)
    action = (request.form.get("action", "ban") or "ban").strip().lower()
    raw_targets = (request.form.get("target_engines", "") or "").strip().lower()
    target_engines = ["http"] if action == "challenge" else ([raw_targets] if raw_targets in ("http", "host") else [])

    import fairway.ui as _ui_pkg
    result = _ui_pkg.preview_feed_impact(
        ctx["db"],
        ctx["cache"],
        kind=kind,
        url=url,
        fmt=fmt,
        min_score=min_score,
        auth_header=auth_header,
        action=action,
        target_engines=target_engines,
        geoip=ctx.get("geoip"),
    )
    return render_template("partials/blocklist_preview.html", result=result)


@ui_bp.post("/partials/blocklists/check-ip")
def check_ip_in_blocklists_route():
    ctx = _ctx()
    ip_str = request.form.get("ip", "").strip()
    if not ip_str:
        return render_template(
            "partials/blocklist_ip_check.html",
            error="Enter an IPv4 or IPv6 address to check",
            result=None,
        )
    try:
        result = lookup_ip_in_blocklists(ctx["db"], ctx["cache"], ip_str)
    except ValueError:
        return render_template(
            "partials/blocklist_ip_check.html",
            error=f"Invalid IP address: {ip_str}",
            result=None,
        )
    return render_template("partials/blocklist_ip_check.html", error=None, result=result)


@ui_bp.get("/partials/blocklists/catalog")
def partial_blocklist_catalog_modal():
    ctx = _ctx()
    catalog_path = default_catalog_path(ctx["config"].seed_file)
    items = list_blocklist_catalog(catalog_path, db=ctx["db"])
    return render_template("partials/blocklist_catalog_modal.html", items=items)


@ui_bp.post("/blocklists/catalog/<feed_id>/install")
def install_catalog_feed_route(feed_id: str):
    ctx = _ctx()
    catalog_path = default_catalog_path(ctx["config"].seed_file)
    try:
        installed_id, feed_name = install_catalog_feed(
            ctx["db"], catalog_path, feed_id, cache=ctx["cache"]
        )
        sync_now = request.form.get("sync_now", "") in ("1", "true", "on")
        if sync_now:
            ok, sync_msg = refresh_blocklist(
                ctx["db"],
                ctx["cache"],
                installed_id,
                notifier=ctx.get("notifier"),
                geoip=ctx.get("geoip"),
            )
            msg = (
                f"Installed '{feed_name}': {sync_msg}"
                if ok
                else f"Installed '{feed_name}', sync failed: {sync_msg}"
            )
            level = "success" if ok else "warning"
        else:
            msg = f"Installed '{feed_name}'"
            level = "success"
        status_code = 200
    except Exception as exc:
        msg = f"Failed to install feed: {exc}"
        level = "error"
        status_code = 400

    return _render_with_toast(
        "partials/blocklists_grid.html",
        msg,
        level,
        **_query_blocklists(tab_override="visual"),
    ), status_code


@ui_bp.get("/blocklists/export")
def export_blocklists_yaml_route():
    yaml_text = export_blocklists_yaml(_ctx()["db"])
    return Response(
        yaml_text,
        status=200,
        mimetype="application/x-yaml",
        headers={"Content-Disposition": 'attachment; filename="fairway-blocklists.yaml"'},
    )


@ui_bp.post("/blocklists/yaml/validate")
def validate_blocklists_yaml_editor():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    replace = request.form.get("replace", "") in ("1", "true", "on")
    try:
        diff = validate_yaml_diff(
            ctx["db"], yaml_text, replace=replace, sections={"blocklists"}
        )
        return render_template(
            "partials/yaml_validate_result.html", ok=True, diff=diff, applied=False
        )
    except Exception as exc:
        return _render_yaml_error(exc)


@ui_bp.post("/blocklists/yaml/apply")
def apply_blocklists_yaml_editor():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    replace = request.form.get("replace", "") in ("1", "true", "on")
    try:
        diff = validate_yaml_diff(
            ctx["db"], yaml_text, replace=replace, sections={"blocklists"}
        )
        counts = import_yaml(
            ctx["db"],
            yaml_text,
            cache=ctx["cache"],
            replace=replace,
            sections={"blocklists"},
        )
        msg = f"Applied blocklists YAML ({counts['blocklists']} feeds)"
        return _render_with_toast(
            "partials/yaml_validate_result.html",
            msg,
            "success",
            ok=True,
            diff=diff,
            applied=True,
        )
    except Exception as exc:
        return _render_yaml_error(exc, toast_prefix="YAML validation failed: ")


@ui_bp.post("/blocklists/cloudflare/sync")
def sync_cloudflare_now():
    ctx = _ctx()
    ok, msg = sync_cloudflare_ips(ctx["db"], ctx["cache"])
    return _render_with_toast(
        "partials/blocklists_grid.html",
        msg,
        "success" if ok else "error",
        **_query_blocklists(tab_override="visual"),
    )


@ui_bp.post("/blocklists/cloudflare/auto")
def toggle_cloudflare_auto():
    ctx = _ctx()
    cur = ctx["db"].get_setting("cloudflare_auto_sync", "false").lower() == "true"
    nxt = "false" if cur else "true"
    ctx["db"].set_setting("cloudflare_auto_sync", nxt)
    return _render_with_toast(
        "partials/blocklists_grid.html",
        f"Cloudflare auto-sync {'enabled' if nxt == 'true' else 'disabled'}",
        "success",
        **_query_blocklists(tab_override="visual"),
    )


# ---------------------------------------------------------------------------
