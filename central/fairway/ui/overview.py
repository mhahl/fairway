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



@ui_bp.get("/search")
def global_search():
    q = request.args.get("q", "").strip()
    if not q:
        return redirect(url_for("ui.overview"))
    if q.startswith("fw-"):
        return redirect(url_for("ui.logs", q=q))
    with _ctx()["db"].fairway_session() as session:
        has_dec = session.scalar(select(Decision.id).where(Decision.target == q).limit(1))
        if has_dec is not None:
            return redirect(url_for("ui.decisions", q=q))
        has_alert = session.scalar(
            select(Alert.id).where(or_(Alert.ip == q, Alert.host == q)).limit(1)
        )
        if has_alert is not None:
            return redirect(url_for("ui.alerts", q=q))
    return redirect(url_for("ui.logs", q=q))


@ui_bp.get("/partials/command-search")
def partial_command_search():
    q = (request.args.get("q") or "").strip()
    q_low = q.lower()
    ctx = _ctx()
    db = ctx["db"]

    all_nav = [
        {"label": "Overview Dashboard", "group": "Page", "url": url_for("ui.overview")},
        {"label": "Active Decisions & Bans", "group": "Page", "url": url_for("ui.decisions")},
        {"label": "Security Alerts", "group": "Page", "url": url_for("ui.alerts")},
        {"label": "Access Log Explorer", "group": "Page", "url": url_for("ui.logs")},
        {"label": "URL & Header Rules", "group": "Rules", "url": url_for("ui.rules", tab="url_rules")},
        {"label": "Behavioral Scenarios", "group": "Rules", "url": url_for("ui.rules", tab="scenarios")},
        {"label": "New URL Rule Wizard", "group": "Create", "url": url_for("ui.new_url_rule_page")},
        {"label": "New Behavioral Scenario", "group": "Create", "url": url_for("ui.new_scenario_page")},
        {"label": "Security Engines (Nodes)", "group": "Fleet", "url": url_for("ui.nodes")},
        {"label": "Threat Blocklists", "group": "Page", "url": url_for("ui.blocklists")},
        {"label": "Compute Challenge (PoW)", "group": "Page", "url": url_for("ui.compute_challenge")},
        {"label": "Settings · General", "group": "Settings", "url": url_for("ui.settings", tab="general")},
        {"label": "Settings · Allowlists", "group": "Settings", "url": url_for("ui.settings", tab="allowlists")},
        {"label": "Settings · Engine Defaults", "group": "Settings", "url": url_for("ui.settings", tab="engines")},
        {"label": "Settings · Notifications", "group": "Settings", "url": url_for("ui.settings", tab="notifications")},
        {"label": "Settings · API Tokens", "group": "Settings", "url": url_for("ui.settings", tab="tokens")},
    ]

    nav_items = [
        n
        for n in all_nav
        if not q_low or q_low in f"{n['label']} {n['group']}".lower()
    ][:8]

    ip_shortcuts: list[dict[str, str]] = []
    if q:
        is_ip_like = False
        if q.startswith("fw-"):
            is_ip_like = True
        else:
            try:
                ipaddress.ip_network(q, strict=False)
                is_ip_like = True
            except ValueError:
                is_ip_like = False
        if is_ip_like:
            ip_shortcuts = [
                {"label": f"Search Access Logs for {q}", "hint": "Logs", "url": url_for("ui.logs", q=q)},
                {"label": f"Search Decisions for {q}", "hint": "Decisions", "url": url_for("ui.decisions", q=q)},
                {"label": f"Search Alerts for {q}", "hint": "Alerts", "url": url_for("ui.alerts", q=q)},
            ]

    engines: list[dict[str, Any]] = []
    url_rules: list[dict[str, Any]] = []
    scenarios: list[dict[str, Any]] = []
    blocklists: list[dict[str, Any]] = []

    if q_low:
        with db.fairway_session() as session:
            for n in session.scalars(select(Node).order_by(Node.name)).all():
                if q_low in f"{n.id} {n.name} {n.description or ''}".lower():
                    engines.append(_model_dict(n))
                    if len(engines) >= 5:
                        break
            for r in session.scalars(select(URLRule).order_by(URLRule.name)).all():
                if q_low in f"{r.id} {r.name} {r.category} {r.patterns_json}".lower():
                    url_rules.append(_model_dict(r))
                    if len(url_rules) >= 6:
                        break
            for sc in session.scalars(select(Scenario).order_by(Scenario.name)).all():
                if q_low in f"{sc.id} {sc.name} {sc.kind} {sc.category}".lower():
                    scenarios.append(_model_dict(sc))
                    if len(scenarios) >= 5:
                        break
            for bl in session.scalars(select(Blocklist).order_by(Blocklist.name)).all():
                if q_low in f"{bl.id} {bl.name} {bl.kind}".lower():
                    blocklists.append(_model_dict(bl))
                    if len(blocklists) >= 4:
                        break

    return render_template(
        "partials/command_palette_results.html",
        q=q,
        ip_shortcuts=ip_shortcuts,
        engines=engines,
        url_rules=url_rules,
        scenarios=scenarios,
        blocklists=blocklists,
        nav_items=nav_items,
    )


# ---------------------------------------------------------------------------
# 1. Overview Dashboard
# ---------------------------------------------------------------------------


def _overview_data(range_key: str) -> dict[str, Any]:
    ctx = _ctx()
    db = ctx["db"]
    now = int(time.time())
    window_sec = RANGE_SECONDS.get(range_key, 86400)
    since = now - window_sec

    with db.fairway_session() as session:
        active_bans = (
            session.scalar(
                select(func.count())
                .select_from(Decision)
                .where(
                    Decision.action == "ban",
                    or_(Decision.expires_at == 0, Decision.expires_at > now),
                )
            )
            or 0
        )
        active_challenges = (
            session.scalar(
                select(func.count())
                .select_from(Decision)
                .where(
                    Decision.action == "challenge",
                    or_(Decision.expires_at == 0, Decision.expires_at > now),
                )
            )
            or 0
        )
        blocklist_cidrs = int(
            session.scalar(
                select(func.coalesce(func.sum(Blocklist.entry_count), 0)).where(
                    Blocklist.enabled == 1
                )
            )
            or 0
        )
        alerts_count = (
            session.scalar(
                select(func.count()).select_from(Alert).where(Alert.created_at >= since)
            )
            or 0
        )
        node_rows = session.execute(
            select(
                Node.id,
                Node.status,
                Node.engine_type,
                Node.last_seen,
                Node.config_json,
                Node.synced_config_etag,
            )
        ).mappings().all()
        feed_errors_count = int(
            session.scalar(
                select(func.count())
                .select_from(Blocklist)
                .where(Blocklist.enabled == 1, Blocklist.last_error != "")
            )
            or 0
        )
        rule_name_map = {
            r["id"]: r["name"]
            for r in session.execute(select(URLRule.id, URLRule.name)).mappings().all()
        }
        sc_count = func.count().label("count")
        top_scenarios = [
            dict(r)
            for r in session.execute(
                select(
                    Alert.scenario,
                    sc_count,
                    func.coalesce(func.sum(Alert.events_count), 0).label("events"),
                )
                .where(Alert.created_at >= since)
                .group_by(Alert.scenario)
                .order_by(sc_count.desc())
                .limit(6)
            ).mappings().all()
        ]

    with db.logs_session() as l_session:
        log_stats = l_session.execute(
            select(
                func.count().label("total"),
                func.sum(case((AccessLog.action == "blocked", 1), else_=0)).label("blocked"),
                func.sum(case((AccessLog.action == "challenge_issued", 1), else_=0)).label(
                    "challenged"
                ),
                func.sum(case((AccessLog.action == "challenge_passed", 1), else_=0)).label(
                    "challenged_passed"
                ),
            ).where(AccessLog.ts >= since)
        ).mappings().first()
        hits_col = func.count().label("hits")
        http_top_ips = [
            dict(r)
            for r in l_session.execute(
                select(
                    AccessLog.ip,
                    func.max(AccessLog.country).label("country"),
                    hits_col,
                )
                .where(
                    AccessLog.ts >= since,
                    AccessLog.action.in_(("blocked", "dry_run_block", "dry_run_rule")),
                )
                .group_by(AccessLog.ip)
                .order_by(hits_col.desc())
                .limit(8)
            ).mappings().all()
        ]
        sec_hits_col = func.count().label("hits")
        sec_top_ips = [
            dict(r)
            for r in l_session.execute(
                select(
                    SecurityEvent.ip,
                    func.max(SecurityEvent.country).label("country"),
                    sec_hits_col,
                )
                .where(SecurityEvent.ts >= since)
                .group_by(SecurityEvent.ip)
                .order_by(sec_hits_col.desc())
                .limit(8)
            ).mappings().all()
        ]
        merged_ips: dict[str, dict[str, Any]] = {}
        for row in http_top_ips:
            ip_k = row["ip"]
            merged_ips[ip_k] = {
                "ip": ip_k,
                "country": row.get("country") or "",
                "hits": int(row["hits"] or 0),
                "sources": ["http"],
            }
        for row in sec_top_ips:
            ip_k = row["ip"]
            if ip_k in merged_ips:
                merged_ips[ip_k]["hits"] += int(row["hits"] or 0)
                if not merged_ips[ip_k]["country"]:
                    merged_ips[ip_k]["country"] = row.get("country") or ""
                if "ssh" not in merged_ips[ip_k]["sources"]:
                    merged_ips[ip_k]["sources"].append("ssh")
            else:
                merged_ips[ip_k] = {
                    "ip": ip_k,
                    "country": row.get("country") or "",
                    "hits": int(row["hits"] or 0),
                    "sources": ["ssh"],
                }
        top_ips = sorted(merged_ips.values(), key=lambda x: x["hits"], reverse=True)[:6]

        host_expr = func.coalesce(func.nullif(AccessLog.host, ""), "(no host)")
        total_col = func.count().label("total")
        http_top_hosts = [
            {
                "kind": "http",
                "host": r["host"],
                "node_name": "",
                "total": int(r["total"] or 0),
                "blocked": int(r["blocked"] or 0),
            }
            for r in l_session.execute(
                select(
                    host_expr.label("host"),
                    total_col,
                    func.sum(case((AccessLog.action == "blocked", 1), else_=0)).label("blocked"),
                )
                .where(AccessLog.ts >= since)
                .group_by(host_expr)
                .order_by(total_col.desc())
                .limit(6)
            ).mappings().all()
        ]
        sec_total_col = func.count().label("total")
        sec_top_targets = [
            {
                "kind": "ssh",
                "host": f"{r['service'] or 'sshd'} · {r['node_name'] or 'host'}",
                "node_name": r["node_name"] or "",
                "total": int(r["total"] or 0),
                "blocked": int(r["total"] or 0),
            }
            for r in l_session.execute(
                select(
                    SecurityEvent.service,
                    SecurityEvent.node_name,
                    sec_total_col,
                )
                .where(SecurityEvent.ts >= since)
                .group_by(SecurityEvent.service, SecurityEvent.node_name)
                .order_by(sec_total_col.desc())
                .limit(6)
            ).mappings().all()
        ]
        top_hosts = sorted(
            [*http_top_hosts, *sec_top_targets],
            key=lambda x: x["total"],
            reverse=True,
        )[:6]
        rule_hits_col = func.count().label("hits")
        top_firing_rules_raw = l_session.execute(
            select(AccessLog.rule_id, rule_hits_col)
            .where(AccessLog.ts >= since, AccessLog.rule_id != "")
            .group_by(AccessLog.rule_id)
            .order_by(rule_hits_col.desc())
            .limit(6)
        ).mappings().all()
        security_events_count = int(
            l_session.scalar(
                select(func.count()).select_from(SecurityEvent).where(SecurityEvent.ts >= since)
            )
            or 0
        )

    total_reqs = int((log_stats["total"] if log_stats else 0) or 0)
    total_events = total_reqs + security_events_count
    blocked_reqs = int((log_stats["blocked"] if log_stats else 0) or 0)
    challenged_reqs = int((log_stats["challenged"] if log_stats else 0) or 0)
    challenged_passed = int((log_stats["challenged_passed"] if log_stats else 0) or 0)
    block_rate = round((blocked_reqs / total_reqs) * 100, 1) if total_reqs > 0 else 0.0

    # Nodes online ratio + actionable fleet health (using live heartbeat overlay)
    overlay = ctx["heartbeats"].get_overlay()
    fleet_engine_cfg = get_fleet_engine_config(db)
    active_nodes = 0
    online_nodes = 0
    active_caddy_nodes = 0
    online_caddy_nodes = 0
    active_host_nodes = 0
    online_host_nodes = 0
    pending_nodes = 0
    offline_nodes = 0
    config_pending_nodes = 0
    for nr in node_rows:
        if nr["status"] == "pending":
            pending_nodes += 1
            continue
        if nr["status"] != "active":
            continue
        active_nodes += 1
        eng_t = str(nr.get("engine_type") or "caddy").strip().lower()
        if eng_t == "host":
            active_host_nodes += 1
        else:
            active_caddy_nodes += 1
        ls = int(nr["last_seen"])
        synced_cfg_etag = str(nr.get("synced_config_etag") or "")
        if nr["id"] in overlay:
            ls = max(ls, overlay[nr["id"]]["last_seen"])
            if overlay[nr["id"]].get("synced_config_etag"):
                synced_cfg_etag = str(overlay[nr["id"]]["synced_config_etag"])
        if ls > 0 and (now - ls) < 60:
            online_nodes += 1
            if eng_t == "host":
                online_host_nodes += 1
            else:
                online_caddy_nodes += 1
        elif ls <= 0 or (now - ls) >= 120:
            offline_nodes += 1
        eff_cfg = resolve_effective_node_config(
            fleet_engine_cfg, parse_node_config_json(nr.get("config_json"))
        )
        target_cfg_etag = compute_config_etag(eff_cfg)
        if synced_cfg_etag and synced_cfg_etag != target_cfg_etag:
            config_pending_nodes += 1

    top_firing_rules = [
        {
            "id": r["rule_id"],
            "name": rule_name_map.get(r["rule_id"], r["rule_id"]),
            "is_url_rule": r["rule_id"] in rule_name_map,
            "hits": int(r["hits"] or 0),
        }
        for r in top_firing_rules_raw
    ]

    geoip = ctx.get("geoip")
    max_ip_hits = max((r["hits"] for r in top_ips), default=1)
    for row in top_ips:
        if geoip is not None:
            cc, asn = geoip.lookup(row["ip"])
            row["country"] = row["country"] or cc
            row["asn_org"] = asn
        else:
            row["asn_org"] = ""
        row["pct"] = max(8, int((row["hits"] / max_ip_hits) * 100))

    return {
        "range_key": range_key,
        "active_bans": active_bans,
        "active_challenges": active_challenges,
        "blocklist_cidrs": blocklist_cidrs,
        "alerts_count": alerts_count,
        "total_reqs": total_reqs,
        "total_events": total_events,
        "security_events_count": security_events_count,
        "blocked_reqs": blocked_reqs,
        "challenged_reqs": challenged_reqs,
        "challenged_passed": challenged_passed,
        "block_rate": block_rate,
        "online_nodes": online_nodes,
        "active_nodes": active_nodes,
        "online_caddy_nodes": online_caddy_nodes,
        "active_caddy_nodes": active_caddy_nodes,
        "online_host_nodes": online_host_nodes,
        "active_host_nodes": active_host_nodes,
        "pending_nodes": pending_nodes,
        "offline_nodes": offline_nodes,
        "config_pending_nodes": config_pending_nodes,
        "feed_errors_count": feed_errors_count,
        "top_firing_rules": top_firing_rules,
        "top_ips": top_ips,
        "top_scenarios": top_scenarios,
        "top_hosts": top_hosts,
    }


@ui_bp.get("/")
def overview():
    range_key = request.args.get("range", "24h")
    if range_key not in RANGE_SECONDS:
        range_key = "24h"
    data = _overview_data(range_key)
    return render_template(
        "overview.html",
        page="overview",
        page_title="Overview",
        page_subtitle="Live fleet traffic, edge blocks, and system health across all security engines.",
        **data,
    )


@ui_bp.get("/partials/overview/kpis")
def partial_overview_kpis():
    range_key = request.args.get("range", "24h")
    if range_key not in RANGE_SECONDS:
        range_key = "24h"
    data = _overview_data(range_key)
    return render_template("partials/overview_kpis.html", **data)


@ui_bp.get("/api/ui/timeline")
def ui_timeline():
    range_key = request.args.get("range", "24h")
    if range_key not in RANGE_SECONDS:
        range_key = "24h"
    engine_view = (request.args.get("engine") or "all").strip().lower()
    if engine_view not in ("all", "web", "host"):
        engine_view = "all"
    db = _ctx()["db"]
    now = int(time.time())

    if range_key == "1h":
        buckets, step, fmt = 12, 300, "%H:%M"
    elif range_key == "7d":
        buckets, step, fmt = 28, 21600, "%m/%d %H:%M"
    else:
        buckets, step, fmt = 24, 3600, "%H:%M"

    start = (now // step) * step - (buckets - 1) * step
    labels = [
        datetime.fromtimestamp(start + i * step, tz=timezone.utc).strftime(fmt)
        for i in range(buckets)
    ]
    total_series = [0] * buckets
    blocked_series = [0] * buckets
    challenged_series = [0] * buckets
    alert_series = [0] * buckets

    with db.logs_session() as l_session:
        if engine_view in ("all", "web"):
            log_bucket = cast((AccessLog.ts - start) / step, BigInteger)
            for r in l_session.execute(
                select(
                    log_bucket.label("b"),
                    func.count().label("total"),
                    func.sum(case((AccessLog.action == "blocked", 1), else_=0)).label("blocked"),
                    func.sum(case((AccessLog.action == "challenge_issued", 1), else_=0)).label(
                        "challenged"
                    ),
                )
                .where(AccessLog.ts >= start)
                .group_by(log_bucket)
            ).mappings().all():
                idx = int(r["b"])
                if 0 <= idx < buckets:
                    total_series[idx] += int(r["total"] or 0)
                    blocked_series[idx] += int(r["blocked"] or 0)
                    challenged_series[idx] += int(r["challenged"] or 0)

        if engine_view in ("all", "host"):
            sec_bucket = cast((SecurityEvent.ts - start) / step, BigInteger)
            for r in l_session.execute(
                select(
                    sec_bucket.label("b"),
                    func.count().label("total"),
                    func.sum(
                        case(
                            (
                                SecurityEvent.event_type.in_(
                                    (
                                        "ssh.auth_failed",
                                        "ssh.invalid_user",
                                        "ssh.max_auth_exceeded",
                                        "ssh.key_rejected",
                                    )
                                ),
                                1,
                            ),
                            else_=0,
                        )
                    ).label("denied"),
                )
                .where(SecurityEvent.ts >= start)
                .group_by(sec_bucket)
            ).mappings().all():
                idx = int(r["b"])
                if 0 <= idx < buckets:
                    total_series[idx] += int(r["total"] or 0)
                    blocked_series[idx] += int(r["denied"] or 0)

    alert_bucket = cast((Alert.created_at - start) / step, BigInteger)
    alert_stmt = select(alert_bucket.label("b"), func.count().label("cnt")).where(
        Alert.created_at >= start
    )
    if engine_view == "web":
        alert_stmt = alert_stmt.where(Alert.engine == "http")
    elif engine_view == "host":
        alert_stmt = alert_stmt.where(Alert.engine != "http")
    with db.fairway_session() as s_session:
        for r in s_session.execute(alert_stmt.group_by(alert_bucket)).mappings().all():
            idx = int(r["b"])
            if 0 <= idx < buckets:
                alert_series[idx] = int(r["cnt"] or 0)

    return jsonify(
        {
            "engine": engine_view,
            "labels": labels,
            "total": total_series,
            "blocked": blocked_series,
            "challenged": challenged_series,
            "alerts": alert_series,
        }
    )


