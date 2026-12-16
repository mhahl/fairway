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


# ---------------------------------------------------------------------------
# 2. Alerts Feed & Slide-Over Inspector
# ---------------------------------------------------------------------------


def _query_alerts():
    db = _ctx()["db"]
    q = request.args.get("q", "").strip()
    node = request.args.get("node", "").strip()
    engine_filter = (request.args.get("engine") or "all").strip().lower()
    if engine_filter not in ("all", "http", "ssh"):
        engine_filter = "all"
    range_key = request.args.get("range", "24h")
    active_only = request.args.get("active_only", "") in ("1", "true", "on")
    page_num, per_page = _parse_pagination(request.args, default_per_page=50)
    now = int(time.time())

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
        select(
            Alert,
            Decision.expires_at.label("decision_expires_at"),
            Decision.id.label("active_decision_id"),
            Decision.action.label("decision_action"),
        )
        .outerjoin(Decision, Decision.id == Alert.decision_id)
        .order_by(Alert.created_at.desc(), Alert.id.desc())
    )
    if conditions:
        count_stmt = count_stmt.where(*conditions)
        stmt = stmt.where(*conditions)

    with db.fairway_session() as session:
        total = int(session.scalar(count_stmt) or 0)
        total_pages = max(1, (total + per_page - 1) // per_page)
        page_num = max(1, min(page_num, total_pages))
        offset = (page_num - 1) * per_page
        rows = session.execute(stmt.limit(per_page).offset(offset)).all()
        nodes = list(session.scalars(select(Node.name).order_by(Node.name)).all())

    alerts = []
    for alert_obj, dec_exp, active_dec_id, dec_action in rows:
        item = _model_dict(alert_obj)
        item["decision_expires_at"] = dec_exp
        item["active_decision_id"] = active_dec_id
        item["decision_action"] = dec_action or "ban"
        item["sample_urls"] = json.loads(item["sample_urls_json"] or "[]")
        item["ref_ids"] = json.loads(item["ref_ids_json"] or "[]")
        alerts.append(item)

    pg = _build_pagination(
        page=page_num,
        per_page=per_page,
        total=total,
        items_count=len(alerts),
        default_per_page=50,
    )
    has_filters = bool(q or node or engine_filter != "all" or range_key != "24h" or active_only)

    return {
        "alerts": alerts,
        "alerts_count": len(alerts),
        "has_more": pg["has_next"],
        "pg": pg,
        "has_filters": has_filters,
        "nodes": nodes,
        "q": q,
        "selected_node": node,
        "selected_engine": engine_filter,
        "range_key": range_key,
        "active_only": active_only,
        "now": now,
    }


@ui_bp.get("/alerts")
def alerts():
    data = _query_alerts()
    return render_template(
        "alerts.html",
        page="alerts",
        page_title="Alerts",
        page_subtitle="Behavioral incidents and rule triggers escalated into security alerts.",
        **data,
    )


@ui_bp.get("/partials/alerts/table")
def partial_alerts_table():
    data = _query_alerts()
    resp = make_response(render_template("partials/alerts_table.html", **data))
    resp.headers.update(
        _replace_url_headers(
            "ui.alerts",
            {
                "q": data["q"],
                "node": data["selected_node"],
                "range": data["range_key"],
                "active_only": "1" if data["active_only"] else "",
            },
            data["pg"],
            defaults={"range": "24h"},
        )
    )
    return resp





@ui_bp.get("/partials/alerts/<int:alert_id>")
def partial_alert_drawer(alert_id: int):
    db = _ctx()["db"]
    with db.fairway_session() as session:
        row = session.execute(
            select(
                Alert,
                Decision.expires_at.label("decision_expires_at"),
                Decision.offense_count,
                Decision.reason.label("decision_reason"),
            )
            .outerjoin(Decision, Decision.id == Alert.decision_id)
            .where(Alert.id == alert_id)
        ).first()
        if row is None:
            return "<div class='p-6 text-sm text-base-content/60'>Alert not found.</div>", 404
        alert_obj, dec_exp, offense_count, dec_reason = row
        alert = _model_dict(alert_obj)
        scenario_map = _resolve_scenario_links(session, [alert.get("scenario") or ""])
        sc_url, sc_title = scenario_map.get((alert.get("scenario") or "").strip(), (None, ""))
        alert["scenario_url"] = sc_url
        alert["scenario_title"] = sc_title
        alert["node_url"] = _resolve_node_link(session, alert.get("node_name") or "")
    alert["decision_expires_at"] = dec_exp
    alert["offense_count"] = offense_count
    alert["decision_reason"] = dec_reason
    alert["sample_urls"] = json.loads(alert["sample_urls_json"] or "[]")
    alert["ref_ids"] = json.loads(alert["ref_ids_json"] or "[]")
    return render_template("partials/alert_drawer.html", alert=alert, now=int(time.time()))


# ---------------------------------------------------------------------------
