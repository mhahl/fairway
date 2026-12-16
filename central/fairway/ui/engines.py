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


# 5. Security Engines / Caddy Fleet
# ---------------------------------------------------------------------------


def _enrich_node_row(
    row,
    *,
    overlay: dict[str, dict[str, Any]],
    fleet_etag: str,
    now: int,
    alerts_24h_map: dict[str, int] | None = None,
    fleet_engine_cfg: dict[str, Any] | None = None,
    cache=None,
) -> dict[str, Any]:
    item = dict(row)
    engine_type = str(item.get("engine_type") or "caddy").strip().lower()
    item["engine_type"] = engine_type
    role = normalize_node_role(item.get("role"), engine_type=engine_type)
    item["role"] = role
    try:
        caps = json.loads(item.get("capabilities_json") or "{}")
        if not isinstance(caps, dict):
            caps = {}
    except Exception:
        caps = {}
    item["capabilities"] = caps
    resolved_caps = resolve_node_capabilities(caps, engine_type=engine_type, role=role)
    item["resolved_capabilities"] = resolved_caps
    node_tags = list(normalize_tags(item.get("tags_json")))
    item["tags"] = node_tags
    item["has_http_cap"] = resolved_caps["has_http_cap"]
    item["has_host_cap"] = resolved_caps["has_host_cap"]
    item["can_collect"] = resolved_caps["can_collect"]
    item["can_enforce"] = resolved_caps["can_enforce"]
    item["sync_mode"] = resolved_caps["sync_mode"]
    item["surface"] = resolved_caps["surface"]
    item["capability_chips"] = capability_chips(resolved_caps)
    item["total_blocked"] = int(item.get("total_blocked") or 0)
    item["total_challenged"] = int(item.get("total_challenged") or 0)
    item["total_requests"] = int(item.get("total_requests") or 0)
    item["total_dropped"] = int(item.get("total_dropped") or 0)
    item["synced_etag"] = str(item.get("synced_etag") or "")
    item["synced_config_etag"] = str(item.get("synced_config_etag") or "")
    item["description"] = str(item.get("description") or "")
    ov = overlay.get(item["id"])
    if ov:
        item["last_seen"] = max(int(item["last_seen"]), int(ov["last_seen"]))
        item["total_blocked"] += int(ov["blocked"])
        item["total_challenged"] += int(ov.get("challenged") or 0)
        item["total_requests"] += int(ov["requests"])
        item["total_dropped"] += int(ov.get("dropped") or 0)
        if ov.get("synced_etag"):
            item["synced_etag"] = str(ov["synced_etag"])
        if ov.get("synced_config_etag"):
            item["synced_config_etag"] = str(ov["synced_config_etag"])

    node_cfg = parse_node_config_json(item.get("config_json"))
    effective_cfg = resolve_effective_node_config(fleet_engine_cfg or {}, node_cfg)
    cfg_etag = compute_config_etag(effective_cfg)
    item["config"] = node_cfg
    item["effective_config"] = effective_cfg
    item["config_etag"] = cfg_etag
    item["has_custom_config"] = bool(node_cfg)
    if "enforce_blocklists" in effective_cfg:
        eff_enf_bl = bool(effective_cfg["enforce_blocklists"])
    else:
        eff_enf_bl = bool(caps.get("enforce_blocklists", True))
    item["enforce_blocklists"] = eff_enf_bl
    if not item["synced_config_etag"]:
        item["config_sync_state"] = "initial"
    elif item["synced_config_etag"] == cfg_etag:
        item["config_sync_state"] = "synced"
    else:
        item["config_sync_state"] = "pending"

    item["block_rate"] = (
        round((item["total_blocked"] / item["total_requests"]) * 100.0, 1)
        if item["total_requests"] > 0
        else 0.0
    )
    item["alerts_24h"] = (alerts_24h_map or {}).get(item["name"], 0)

    expected_etag = (
        cache.get_expected_etag_for_node(
            engine_type,
            role=role,
            uses_full_snapshot=resolved_caps["uses_full_snapshot"],
            enforce_blocklists=eff_enf_bl,
            node_tags=node_tags,
            rebuild=False,
        )
        if cache is not None
        else ("" if role == "sensor" else fleet_etag)
    )
    item["expected_etag"] = expected_etag

    if role == "sensor":
        item["sync_state"] = "sensor"
    elif resolved_caps["sync_mode"] == "stream" or item["synced_etag"].startswith("stream:"):
        item["sync_state"] = "streaming" if item["synced_etag"] else "initial"
    elif not item["synced_etag"]:
        item["sync_state"] = "initial"
    elif expected_etag and item["synced_etag"] == expected_etag:
        item["sync_state"] = "synced"
    else:
        item["sync_state"] = "lagging"

    if item["status"] == "pending":
        item["health"] = "pending"
    elif item["status"] == "revoked":
        item["health"] = "revoked"
    else:
        age = now - int(item["last_seen"]) if item["last_seen"] > 0 else 999999
        if age < 60:
            item["health"] = "online"
        elif age < 120:
            item["health"] = "stale"
        else:
            item["health"] = "offline"
    return item


def _query_nodes():
    ctx = _ctx()
    db = ctx["db"]
    overlay = ctx["heartbeats"].get_overlay()
    fleet_etag = ctx["cache"].get_etag()
    host_etag = ctx["cache"].get_decisions_snapshot(include_blocklists=True).etag
    now = int(time.time())
    since_24h = now - 86400

    health_filter = (
        request.args.get("health") or request.form.get("health") or ""
    ).strip().lower()
    if health_filter not in ("online", "stale", "offline", "pending", "revoked"):
        health_filter = ""
    engine_type_filter = (
        request.args.get("engine_type") or request.form.get("engine_type") or "all"
    ).strip().lower()
    if engine_type_filter != "all" and not ENGINE_TYPE_RE.match(engine_type_filter):
        engine_type_filter = "all"
    role_filter = (
        request.args.get("role") or request.form.get("role") or "all"
    ).strip().lower()
    if role_filter not in ("all", *VALID_NODE_ROLES):
        role_filter = "all"
    raw_tag_f = (request.args.get("tag") or request.form.get("tag") or "").strip().lower()
    tag_filter = normalize_tags([raw_tag_f])[0] if raw_tag_f and normalize_tags([raw_tag_f]) else ""
    q = (request.args.get("q") or request.form.get("q") or "").strip()
    q_low = q.lower()

    with db.fairway_session() as session:
        alerts_24h_map = {
            r["node_name"]: int(r["cnt"])
            for r in session.execute(
                select(Alert.node_name, func.count().label("cnt"))
                .where(Alert.created_at >= since_24h, Alert.node_name != "")
                .group_by(Alert.node_name)
            ).mappings().all()
        }
        rows = [
            _model_dict(n)
            for n in session.scalars(select(Node).order_by(Node.created_at.desc())).all()
        ]
    all_nodes: list[dict[str, Any]] = []
    counts = {"online": 0, "stale": 0, "offline": 0, "pending": 0, "revoked": 0}
    engine_counts = {"all": 0, "caddy": 0, "host": 0}
    role_counts = {"all": 0, "hybrid": 0, "enforcer": 0, "sensor": 0}
    tag_counts: dict[str, int] = {}
    active_total = 0
    synced_active = 0

    fleet_engine_cfg = get_fleet_engine_config(db)
    for r in rows:
        item = _enrich_node_row(
            r,
            overlay=overlay,
            fleet_etag=fleet_etag,
            now=now,
            alerts_24h_map=alerts_24h_map,
            fleet_engine_cfg=fleet_engine_cfg,
            cache=ctx["cache"],
        )
        counts[item["health"]] += 1
        engine_counts["all"] += 1
        engine_counts["host" if item["has_host_cap"] else "caddy"] += 1
        role_counts["all"] += 1
        role_counts[item["role"]] = role_counts.get(item["role"], 0) + 1
        for tg in item.get("tags") or []:
            tag_counts[tg] = tag_counts.get(tg, 0) + 1
        if item["status"] == "active" and item["can_enforce"]:
            active_total += 1
            if item["sync_state"] in ("synced", "streaming"):
                synced_active += 1
        all_nodes.append(item)

    nodes = []
    for item in all_nodes:
        if health_filter and item["health"] != health_filter:
            continue
        if engine_type_filter != "all" and item["engine_type"] != engine_type_filter:
            continue
        if role_filter != "all" and item["role"] != role_filter:
            continue
        if tag_filter and tag_filter not in (item.get("tags") or []):
            continue
        if q_low:
            hay = " ".join(
                [
                    item["name"],
                    item["id"],
                    item["role"],
                    item["engine_type"],
                    *(item.get("tags") or []),
                    *(item.get("capability_chips") or []),
                    item.get("caddy_version") or "",
                    item.get("plugin_version") or "",
                    item.get("synced_etag") or "",
                ]
            ).lower()
            if q_low not in hay:
                continue
        nodes.append(item)

    filtered_total = len(nodes)
    nodes, pg = _paginate_list(nodes, request.values, default_per_page=25)

    enroll_token = ctx["db"].get_setting("enroll_token", "")
    auto_approve = ctx["db"].get_setting("auto_approve_nodes", "true").lower() == "true"
    return {
        "nodes": nodes,
        "total_nodes": len(all_nodes),
        "filtered_total": filtered_total,
        "pg": pg,
        "per_page": pg["per_page"],
        "counts": counts,
        "engine_counts": engine_counts,
        "role_counts": role_counts,
        "role_filter": role_filter,
        "engine_type_filter": engine_type_filter,
        "tag_filter": tag_filter,
        "tag_counts": dict(sorted(tag_counts.items())),
        "fleet_tags": sorted(tag_counts.keys()),
        "active_total": active_total,
        "synced_active": synced_active,
        "health_filter": health_filter,
        "q": q,
        "enroll_token": enroll_token,
        "auto_approve": auto_approve,
        "auto_approve_managed": "auto_approve_nodes" in db.managed_setting_keys(),
        "fleet_etag": fleet_etag,
        "host_etag": host_etag,
    }


def _nodes_replace_url(data: dict[str, Any]) -> dict[str, str]:
    return _replace_url_headers(
        "ui.nodes",
        {
            "health": data["health_filter"],
            "role": data.get("role_filter", "all"),
            "engine_type": data["engine_type_filter"],
            "tag": data.get("tag_filter", ""),
            "q": data["q"],
        },
        data["pg"],
        defaults={"engine_type": "all", "role": "all"},
    )


@ui_bp.get("/nodes")
def nodes():
    inspect_id = (request.args.get("inspect") or "").strip()
    if inspect_id:
        with _ctx()["db"].fairway_session() as session:
            if session.get(Node, inspect_id) is not None:
                return redirect(url_for("ui.node_detail", node_id=inspect_id))
    data = _query_nodes()
    return render_template(
        "nodes.html",
        page="nodes",
        page_title="Security engines",
        page_subtitle="Connected Caddy HTTP edges and Linux fairway-agent hosts (hybrid, firewall enforcer, or log sensor).",
        **data,
    )


@ui_bp.post("/nodes/enforcers")
def create_enforcer_ui():
    """Mint a one-time Bearer API key for a Linux firewall enforcer (nftables/firewalld) from the Enroll modal."""
    name = (request.form.get("name") or "").strip()
    if not NODE_NAME_RE.match(name):
        return (
            render_template(
                "partials/enforcer_created.html",
                error="Enforcer name must be 1–64 characters: letters, digits, ., _, or -.",
                enforcer=None,
            ),
            400,
        )
    engine_type = (request.form.get("engine_type") or "nftables").strip().lower()
    if engine_type not in ("nftables", "firewalld"):
        return (
            render_template(
                "partials/enforcer_created.html",
                error="Supported firewall enforcer backends are 'nftables' and 'firewalld'.",
                enforcer=None,
            ),
            400,
        )
    surface = "host"
    sync_mode = "snapshot"
    enforce_blocklists = (request.form.get("enforce_blocklists") or "true").strip().lower() not in (
        "0",
        "false",
        "no",
        "off",
    )
    description = (request.form.get("description") or "").strip()[:255]
    raw_allow = (request.form.get("local_allowlist") or "").strip()
    local_allowlist: list[str] = []
    if raw_allow:
        for tok in _parse_token_list(raw_allow):
            try:
                net = ipaddress.ip_network(tok, strict=False)
                canon = str(net)
                if canon not in ("127.0.0.0/8", "::1/128") and canon not in local_allowlist:
                    local_allowlist.append(canon)
            except ValueError:
                return (
                    render_template(
                        "partials/enforcer_created.html",
                        error=f"Invalid local anti-lockout IP/CIDR: {tok}",
                        enforcer=None,
                    ),
                    400,
                )
    try:
        tags = list(normalize_tags(request.form.get("tags") or "", strict=True))
    except ValueError as exc:
        return (
            render_template("partials/enforcer_created.html", error=str(exc), enforcer=None),
            400,
        )

    caps = sanitize_capabilities_input(
        {
            "surface": surface,
            "enforces": ["ban"],
            "sync_mode": sync_mode,
            "enforcer": engine_type,
            "enforce_blocklists": enforce_blocklists,
        },
        engine_type=engine_type,
        role="enforcer",
    )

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
        return (
            render_template(
                "partials/enforcer_created.html",
                error=f"An engine named '{name}' already exists. Choose a unique name or rotate its key from Engine details.",
                enforcer=None,
            ),
            409,
        )

    resp = make_response(
        render_template(
            "partials/enforcer_created.html",
            error="",
            enforcer={
                "id": node_id,
                "name": name,
                "engine_type": engine_type,
                "surface": surface,
                "sync_mode": sync_mode,
                "enforce_blocklists": enforce_blocklists,
                "local_allowlist": local_allowlist,
                "tags": tags,
                "api_key": api_key,
            },
        )
    )
    resp.headers["HX-Trigger"] = json.dumps(
        {
            "fairwayToast": {
                "message": f"Provisioned {engine_type} firewall enforcer '{name}'",
                "level": "success",
            },
            "refreshNodes": True,
        }
    )
    return resp


@ui_bp.get("/partials/nodes/table")
def partial_nodes_table():
    data = _query_nodes()
    resp = make_response(render_template("partials/nodes_table.html", **data))
    resp.headers.update(_nodes_replace_url(data))
    return resp





@ui_bp.get("/nodes/<node_id>")
def node_detail(node_id: str):
    ctx = _ctx()
    db = ctx["db"]
    with db.fairway_session() as session:
        node_obj = session.get(Node, node_id)
        if node_obj is None:
            return redirect(url_for("ui.nodes"))
        row = _model_dict(node_obj)
        recent_alerts = [
            dict(r)
            for r in session.execute(
                select(
                    Alert.id,
                    Alert.ip,
                    Alert.country,
                    Alert.scenario,
                    Alert.host,
                    Alert.created_at,
                )
                .where(Alert.node_name == row["name"])
                .order_by(Alert.created_at.desc(), Alert.id.desc())
                .limit(10)
            ).mappings().all()
        ]
        sc_links = _resolve_scenario_links(
            session, [a.get("scenario") or "" for a in recent_alerts]
        )
        for a in recent_alerts:
            sc_url, sc_title = sc_links.get((a.get("scenario") or "").strip(), (None, ""))
            a["scenario_url"] = sc_url
            a["scenario_title"] = sc_title

    now = int(time.time())
    since_24h = now - 86400
    overlay = ctx["heartbeats"].get_overlay()
    fleet_etag = ctx["cache"].get_etag()
    fleet_engine_cfg = get_fleet_engine_config(db)
    node = _enrich_node_row(
        row,
        overlay=overlay,
        fleet_etag=fleet_etag,
        now=now,
        fleet_engine_cfg=fleet_engine_cfg,
        cache=ctx["cache"],
    )

    hour_floor = (now // 3600) * 3600
    start_hour = hour_floor - 23 * 3600
    if node["engine_type"] == "host":
        sec_match = or_(SecurityEvent.node_id == node["id"], SecurityEvent.node_name == node["name"])
        with db.logs_session() as l_session:
            stats_24h = l_session.execute(
                select(
                    func.count().label("reqs"),
                    func.sum(
                        case((SecurityEvent.action == "blocked", 1), else_=0)
                    ).label("blocked"),
                ).where(SecurityEvent.ts >= since_24h, sec_match)
            ).mappings().first()
            top_hosts = []
            bucket_expr = (cast(SecurityEvent.ts, BigInteger) / 3600) * 3600
            hourly_rows = l_session.execute(
                select(
                    bucket_expr.label("bucket"),
                    func.count().label("reqs"),
                    func.sum(
                        case((SecurityEvent.action == "blocked", 1), else_=0)
                    ).label("blocked"),
                )
                .where(SecurityEvent.ts >= start_hour, sec_match)
                .group_by(bucket_expr)
            ).mappings().all()
    else:
        node_match = or_(AccessLog.node_id == node["id"], AccessLog.node_name == node["name"])
        with db.logs_session() as l_session:
            stats_24h = l_session.execute(
                select(
                    func.count().label("reqs"),
                    func.sum(case((AccessLog.action == "blocked", 1), else_=0)).label("blocked"),
                ).where(AccessLog.ts >= since_24h, node_match)
            ).mappings().first()
            reqs_col = func.count().label("reqs")
            top_hosts = [
                dict(r)
                for r in l_session.execute(
                    select(
                        AccessLog.host,
                        reqs_col,
                        func.sum(case((AccessLog.action == "blocked", 1), else_=0)).label("blocked"),
                    )
                    .where(AccessLog.ts >= since_24h, node_match, AccessLog.host != "")
                    .group_by(AccessLog.host)
                    .order_by(reqs_col.desc())
                    .limit(8)
                ).mappings().all()
            ]
            bucket_expr = (cast(AccessLog.ts, BigInteger) / 3600) * 3600
            hourly_rows = l_session.execute(
                select(
                    bucket_expr.label("bucket"),
                    func.count().label("reqs"),
                    func.sum(case((AccessLog.action == "blocked", 1), else_=0)).label("blocked"),
                )
                .where(AccessLog.ts >= start_hour, node_match)
                .group_by(bucket_expr)
            ).mappings().all()

    hourly_map = {
        int(r["bucket"]): (int(r["reqs"] or 0), int(r["blocked"] or 0))
        for r in hourly_rows
    }
    max_bucket_reqs = max((v[0] for v in hourly_map.values()), default=0)
    sparkline_buckets = []
    for i in range(24):
        b_ts = start_hour + i * 3600
        b_reqs, b_blk = hourly_map.get(b_ts, (0, 0))
        dt = datetime.fromtimestamp(b_ts, tz=timezone.utc)
        req_pct = max(4, round((b_reqs / max_bucket_reqs) * 100)) if b_reqs > 0 and max_bucket_reqs > 0 else 0
        blk_pct = max(4, round((b_blk / max_bucket_reqs) * 100)) if b_blk > 0 and max_bucket_reqs > 0 else 0
        sparkline_buckets.append(
            {
                "label": dt.strftime("%H:%M UTC"),
                "reqs": b_reqs,
                "blocked": b_blk,
                "req_pct": req_pct,
                "blk_pct": blk_pct,
            }
        )

    reqs_24h = int((stats_24h["reqs"] if stats_24h else 0) or 0)
    blocked_24h = int((stats_24h["blocked"] if stats_24h else 0) or 0)
    block_rate_24h = round((blocked_24h / reqs_24h) * 100.0, 1) if reqs_24h > 0 else 0.0

    active_tab = (request.args.get("tab") or "overview").strip().lower()
    if active_tab not in ("overview", "config"):
        active_tab = "overview"

    return render_template(
        "node_detail.html",
        page="nodes",
        page_title=f"Engine · {node['name']}",
        node=node,
        fleet_tags=_list_fleet_tags(db),
        fleet_etag=fleet_etag,
        fleet_engine_cfg=fleet_engine_cfg,
        effective_config_json=json.dumps(node["effective_config"], indent=2, sort_keys=True),
        valid_block_modes=VALID_BLOCK_MODES,
        reqs_24h=reqs_24h,
        blocked_24h=blocked_24h,
        block_rate_24h=block_rate_24h,
        top_hosts=top_hosts,
        recent_alerts=recent_alerts,
        sparkline_buckets=sparkline_buckets,
        active_tab=active_tab,
        saved_notice=(request.args.get("saved") or "").strip(),
        error_notice=(request.args.get("error") or "").strip(),
    )


@ui_bp.post("/nodes/<node_id>/config")
def save_node_config(node_id: str):
    ctx = _ctx()
    description = (request.form.get("description") or "").strip()[:255]
    raw_tags = request.form.get("tags", "")
    try:
        clean_tags = list(normalize_tags(raw_tags, strict=True))
        clean_cfg = _parse_engine_config_form(request.form, is_fleet=False)
    except ValueError as exc:
        return redirect(url_for("ui.node_detail", node_id=node_id, tab="config", error=str(exc)))

    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            update(Node)
            .where(Node.id == node_id)
            .values(
                description=description,
                tags_json=json.dumps(clean_tags),
                config_json=dump_node_config_json(clean_cfg),
            )
        )
        if (res.rowcount or 0) == 0:
            return redirect(url_for("ui.nodes"))
    return redirect(url_for("ui.node_detail", node_id=node_id, tab="config", saved="config"))


@ui_bp.post("/nodes/<node_id>/config/reset")
def reset_node_config(node_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            update(Node)
            .where(Node.id == node_id)
            .values(config_json="{}")
        )
        if (res.rowcount or 0) == 0:
            return redirect(url_for("ui.nodes"))
    return redirect(url_for("ui.node_detail", node_id=node_id, tab="config", saved="reset"))


@ui_bp.post("/nodes/<node_id>/ignore-path")
def quick_ignore_node_path(node_id: str):
    """Append a path to a Security Engine's ignore_log_paths or bypass_paths (one-click from Logs)."""
    ctx = _ctx()
    raw_path = (request.form.get("path") or "").strip()
    mode = (request.form.get("mode") or "ignore_log").strip().lower()
    field = "bypass_paths" if mode == "bypass" else "ignore_log_paths"
    if not raw_path:
        resp = Response("", status=400)
        resp.headers.update(_toast_headers("Path is required", "error"))
        return resp
    if not raw_path.startswith("/"):
        raw_path = "/" + raw_path

    with ctx["db"].fairway_tx() as session:
        node_obj = session.get(Node, node_id)
        if node_obj is None:
            node_obj = session.scalar(select(Node).where(Node.name == node_id))
        if node_obj is None:
            resp = Response("", status=404)
            resp.headers.update(_toast_headers("Security engine not found", "error"))
            return resp
        cfg = parse_node_config_json(node_obj.config_json)
        paths = list(cfg.get(field) or [])
        if raw_path not in paths:
            paths.append(raw_path)
        try:
            cfg[field] = paths
            clean = normalize_node_config(cfg, is_fleet=False)
        except ValueError as exc:
            resp = Response("", status=400)
            resp.headers.update(_toast_headers(str(exc), "error"))
            return resp
        node_obj.config_json = dump_node_config_json(clean)
        node_name = node_obj.name

    label = "Bypass Paths" if field == "bypass_paths" else "Ignore Log Paths"
    resp = Response("", status=200)
    resp.headers.update(
        _toast_headers(f"Added '{raw_path}' to {label} on {node_name}", "success")
    )
    return resp


@ui_bp.post("/nodes/<node_id>/status")
def update_node_status(node_id: str):
    ctx = _ctx()
    new_status = request.form.get("status", "").strip()
    from_detail = (request.form.get("source") or "").strip() == "detail"
    if new_status not in ("active", "revoked"):
        if from_detail:
            return redirect(url_for("ui.node_detail", node_id=node_id, error="Invalid node status"))
        return _render_with_toast(
            "partials/nodes_table.html", "Invalid node status", "error", **_query_nodes()
        ), 400
    with ctx["db"].fairway_tx() as session:
        session.execute(
            update(Node)
            .where(Node.id == node_id)
            .values(status=new_status, offline_notified=0)
        )
    if from_detail:
        return redirect(url_for("ui.node_detail", node_id=node_id, saved=f"status_{new_status}"))
    return _render_with_toast(
        "partials/nodes_table.html",
        f"Node marked {new_status}",
        "success",
        **_query_nodes(),
    )


@ui_bp.post("/nodes/approve-all")
def approve_all_pending_nodes():
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            update(Node)
            .where(Node.status == "pending")
            .values(status="active", offline_notified=0)
        )
        approved = res.rowcount or 0
    msg = (
        f"Approved {approved} pending node{'s' if approved != 1 else ''}"
        if approved > 0
        else "No pending nodes to approve"
    )
    return _render_with_toast(
        "partials/nodes_table.html",
        msg,
        "success" if approved > 0 else "info",
        **_query_nodes(),
    )


@ui_bp.post("/nodes/<node_id>/reset-counters")
def reset_node_counters(node_id: str):
    ctx = _ctx()
    from_detail = (request.form.get("source") or "").strip() == "detail"
    with ctx["db"].fairway_tx() as session:
        session.execute(
            update(Node)
            .where(Node.id == node_id)
            .values(
                total_blocked=0,
                total_challenged=0,
                total_requests=0,
                total_dropped=0,
            )
        )
    ctx["heartbeats"].reset_counters(node_id)
    if from_detail:
        return redirect(url_for("ui.node_detail", node_id=node_id, saved="counters"))
    return _render_with_toast(
        "partials/nodes_table.html",
        "Node telemetry counters reset",
        "success",
        **_query_nodes(),
    )


@ui_bp.post("/nodes/<node_id>/rotate-key")
def rotate_node_key(node_id: str):
    ctx = _ctx()
    from_detail = (request.form.get("source") or "").strip() == "detail"
    invalidated_hash = "rot_" + secrets.token_hex(32)
    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            update(Node).where(Node.id == node_id).values(api_key_hash=invalidated_hash)
        )
        updated = res.rowcount or 0
    if updated == 0:
        if from_detail:
            return redirect(url_for("ui.nodes"))
        return _render_with_toast(
            "partials/nodes_table.html", "Node not found", "error", **_query_nodes()
        ), 404
    if from_detail:
        return redirect(url_for("ui.node_detail", node_id=node_id, saved="key_rotated"))
    return _render_with_toast(
        "partials/nodes_table.html",
        "API key invalidated. Node will re-enroll on next sync.",
        "success",
        **_query_nodes(),
    )


@ui_bp.post("/nodes/enrollment")
def update_nodes_enrollment():
    ctx = _ctx()
    db = ctx["db"]
    managed = db.managed_setting_keys()
    action = request.form.get("action", "toggle_auto").strip()
    if action == "rotate_token":
        if "enroll_token" not in managed:
            db.set_setting("enroll_token", "enr_" + secrets.token_hex(24))
    else:
        if "auto_approve_nodes" not in managed:
            cur = db.get_setting("auto_approve_nodes", "true").lower() == "true"
            db.set_setting("auto_approve_nodes", "false" if cur else "true")
    return redirect(url_for("ui.nodes"))


@ui_bp.route("/nodes/<node_id>", methods=["DELETE"])
@ui_bp.post("/nodes/<node_id>/delete")
def delete_node(node_id: str):
    ctx = _ctx()
    from_detail = (request.form.get("source") or request.args.get("source") or "").strip() == "detail"
    with ctx["db"].fairway_tx() as session:
        session.execute(delete(Node).where(Node.id == node_id))
    ctx["heartbeats"].discard(node_id)
    if from_detail:
        return redirect(url_for("ui.nodes"))
    data = _query_nodes()
    resp = _render_with_toast(
        "partials/nodes_table.html", "Node deleted", "success", **data
    )
    resp.headers.update(_nodes_replace_url(data))
    return resp

