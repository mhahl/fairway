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



def _query_decisions(*, read_form_filters: bool = False):
    ctx = _ctx()
    db = ctx["db"]
    now = int(time.time())
    src = request.values if read_form_filters else request.args
    tab = src.get("tab", "active")
    if tab not in ("active", "blocklists"):
        tab = "active"
    source_filter = src.get("source", "all")
    action_filter = src.get("action", "all")
    if action_filter not in ("all", "ban", "challenge"):
        action_filter = "all"
    raw_scope_f = (src.get("target_engine") or src.get("tag") or "all").strip().lower()
    if raw_scope_f in ("", "all"):
        target_engine_filter = "all"
    elif raw_scope_f in ("http", "host"):
        target_engine_filter = raw_scope_f
    else:
        norm_tag = normalize_tags([raw_scope_f])
        target_engine_filter = norm_tag[0] if norm_tag else "all"
    fleet_tags = _list_fleet_tags(db)
    feed_filter = src.get("feed", "").strip()
    q = src.get("q", "").strip()
    page_num, per_page = _parse_pagination(src, default_per_page=50)
    offset = (page_num - 1) * per_page

    decisions = []
    bl_entries = []
    cidr_search_ip = ""
    has_next = False
    active_query_total: int | None = None

    with db.fairway_session() as session:
        active_total = (
            session.scalar(
                select(func.count())
                .select_from(Decision)
                .where(
                    Decision.action.in_(("ban", "challenge")),
                    or_(Decision.expires_at == 0, Decision.expires_at > now),
                )
            )
            or 0
        )
        bl_total = (
            session.scalar(
                select(func.count())
                .select_from(BlocklistEntry)
                .join(Blocklist, Blocklist.id == BlocklistEntry.blocklist_id)
                .where(Blocklist.enabled == 1)
            )
            or 0
        )
        all_feeds = [
            dict(r)
            for r in session.execute(
                select(
                    Blocklist.id,
                    Blocklist.name,
                    Blocklist.enabled,
                    Blocklist.entry_count,
                    Blocklist.action,
                ).order_by(Blocklist.name.asc())
            ).mappings().all()
        ]

        if tab == "active":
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
            elif target_engine_filter != "all":
                conditions.append(
                    Decision.target_engines_json.ilike(f'%"{target_engine_filter}"%')
                )
            if q:
                like = f"%{q}%"
                conditions.append(
                    or_(
                        Decision.target.ilike(like),
                        Decision.scenario.ilike(like),
                        Decision.reason.ilike(like),
                    )
                )
            active_query_total = int(
                session.scalar(select(func.count(Decision.id)).where(*conditions)) or 0
            )
            total_pages = max(1, (active_query_total + per_page - 1) // per_page)
            page_num = max(1, min(page_num, total_pages))
            offset = (page_num - 1) * per_page
            dec_objs = session.scalars(
                select(Decision)
                .where(*conditions)
                .order_by(Decision.created_at.desc(), Decision.id.desc())
                .limit(per_page)
                .offset(offset)
            ).all()
            cache = ctx["cache"]
            decisions = []
            for d in dec_objs:
                item = _model_dict(d)
                eff_targets = list(normalize_target_selectors(item.get("target_engines_json")))
                item["target_engines"] = eff_targets
                item["target_tags"] = eff_targets
                item["target_scope_label"] = ", ".join(eff_targets) if eff_targets else "All engines"
                if item.get("scope") == "ip":
                    item["allowlisted"] = cache.is_allowlisted(item["target"])
                else:
                    try:
                        item["allowlisted"] = cache.subnet_overlaps_allowlist(
                            ipaddress.ip_network(item["target"], strict=False)
                        )
                    except ValueError:
                        item["allowlisted"] = False
                decisions.append(item)
            has_next = page_num < total_pages
        else:
            parsed_ip = None
            if q:
                try:
                    addr = ipaddress.ip_address(q)
                    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                        addr = addr.ipv4_mapped
                    parsed_ip = addr
                except ValueError:
                    parsed_ip = None

            base_cond = (
                Blocklist.id == feed_filter if feed_filter else Blocklist.enabled == 1
            )
            if parsed_ip is not None:
                # True CIDR containment lookup for valid IP queries
                cidr_search_ip = str(parsed_ip)
                host_cidr = (
                    f"{cidr_search_ip}/32" if parsed_ip.version == 4 else f"{cidr_search_ip}/128"
                )
                ip_int = int(parsed_ip)

                matched: list[dict[str, Any]] = []
                seen: set[tuple[str, str]] = set()
                exact_rows = session.execute(
                    select(
                        BlocklistEntry.target,
                        BlocklistEntry.scope,
                        Blocklist.id.label("blocklist_id"),
                        Blocklist.name.label("blocklist_name"),
                    )
                    .join(Blocklist, Blocklist.id == BlocklistEntry.blocklist_id)
                    .where(base_cond, BlocklistEntry.target.in_((cidr_search_ip, host_cidr)))
                    .order_by(BlocklistEntry.target.asc())
                ).mappings().all()
                for r in exact_rows:
                    key = (r["blocklist_id"], r["target"])
                    if key not in seen:
                        seen.add(key)
                        matched.append(dict(r))

                cidr_rows = session.execute(
                    select(
                        BlocklistEntry.target,
                        BlocklistEntry.scope,
                        Blocklist.id.label("blocklist_id"),
                        Blocklist.name.label("blocklist_name"),
                    )
                    .join(Blocklist, Blocklist.id == BlocklistEntry.blocklist_id)
                    .where(base_cond, BlocklistEntry.scope == "cidr")
                    .order_by(BlocklistEntry.target.asc())
                ).mappings().all()
                for r in cidr_rows:
                    try:
                        net = ipaddress.ip_network(r["target"], strict=False)
                    except ValueError:
                        continue
                    if (
                        net.version == parsed_ip.version
                        and int(net.network_address) <= ip_int <= int(net.broadcast_address)
                    ):
                        key = (r["blocklist_id"], r["target"])
                        if key not in seen:
                            seen.add(key)
                            matched.append(dict(r))

                bl_entries = matched[offset : offset + per_page]
                has_next = len(matched) > (offset + per_page)
            else:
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
                bl_rows = [
                    dict(r)
                    for r in session.execute(
                        stmt.order_by(BlocklistEntry.target.asc())
                        .limit(per_page + 1)
                        .offset(offset)
                    ).mappings().all()
                ]
                has_next = len(bl_rows) > per_page
                bl_entries = bl_rows[:per_page]

    if tab == "active":
        pg = _build_pagination(
            page=page_num,
            per_page=per_page,
            total=active_query_total if active_query_total is not None else 0,
            items_count=len(decisions),
            default_per_page=50,
        )
    else:
        pg = _build_pagination(
            page=page_num,
            per_page=per_page,
            total=None,
            items_count=len(bl_entries),
            has_next=has_next,
            default_per_page=50,
        )

    has_filters = bool(
        q
        or (
            tab == "active"
            and (source_filter != "all" or action_filter != "all" or target_engine_filter != "all")
        )
        or (tab == "blocklists" and feed_filter)
    )

    return {
        "tab": tab,
        "source_filter": source_filter,
        "action_filter": action_filter,
        "target_engine_filter": target_engine_filter,
        "fleet_tags": fleet_tags,
        "feed_filter": feed_filter,
        "all_feeds": all_feeds,
        "cidr_search_ip": cidr_search_ip,
        "q": q,
        "page_num": pg["page"],
        "per_page": per_page,
        "pg": pg,
        "decisions": decisions,
        "bl_entries": bl_entries,
        "active_total": active_total,
        "bl_total": bl_total,
        "has_next": pg["has_next"],
        "has_filters": has_filters,
    }


def _decisions_replace_url(data: dict[str, Any]) -> dict[str, str]:
    params: dict[str, Any] = {"tab": data["tab"], "q": data["q"]}
    if data["tab"] == "active":
        params["source"] = data["source_filter"]
        params["action"] = data["action_filter"]
        params["target_engine"] = data["target_engine_filter"]
    else:
        params["feed"] = data["feed_filter"]
    return _replace_url_headers(
        "ui.decisions",
        params,
        data["pg"],
        defaults={"tab": "active", "source": "all", "action": "all", "target_engine": "all"},
    )


@ui_bp.get("/decisions")
def decisions():
    data = _query_decisions()
    return render_template(
        "decisions.html",
        page="decisions",
        page_title="Active decisions",
        page_subtitle="Active IP & CIDR bans, challenges, and threat feed entries currently enforced at the edge.",
        **data,
    )


@ui_bp.get("/partials/decisions/table")
def partial_decisions_table():
    data = _query_decisions()
    resp = make_response(render_template("partials/decisions_table.html", **data))
    resp.headers.update(_decisions_replace_url(data))
    return resp


@ui_bp.post("/decisions")
def create_decision():
    ctx = _ctx()
    db = ctx["db"]
    cache = ctx["cache"]
    geoip = ctx.get("geoip")

    raw_target = request.form.get("target", "").strip()
    decision_action = (request.form.get("action", "ban") or "ban").strip().lower()
    if decision_action not in ("ban", "challenge"):
        decision_action = "ban"
    duration_sec = _parse_int(request.form.get("duration_sec"), 86400, min_val=0)
    default_reason = "Manual operator Compute Challenge" if decision_action == "challenge" else "Manual operator ban"
    scenario_tag = "manual_challenge" if decision_action == "challenge" else "manual_ban"
    reason = request.form.get("reason", "").strip() or default_reason
    raw_target_scope = (
        request.form.get("target_tags")
        if "target_tags" in request.form
        else request.form.get("target_engines", "")
    )
    eff_targets = normalize_target_selectors(raw_target_scope)
    if decision_action == "challenge" and eff_targets == ("host",):
        eff_targets = ()
    targets_json = json.dumps(list(eff_targets))

    is_quick = request.args.get("quick") == "1"

    try:
        net = ipaddress.ip_network(raw_target, strict=False)
    except ValueError:
        if is_quick:
            resp = Response("", status=400)
            resp.headers.update(_toast_headers("Invalid IP or CIDR target", "error"))
            return resp
        return _render_with_toast(
            "partials/decisions_table.html",
            "Invalid IP or CIDR target",
            "error",
            **_query_decisions(),
        ), 400

    if (net.version == 4 and net.prefixlen < 8) or (net.version == 6 and net.prefixlen < 24):
        err_msg = f"Prefix /{net.prefixlen} is too broad (minimum /8 for IPv4, /24 for IPv6)"
        if is_quick:
            resp = Response("", status=400)
            resp.headers.update(_toast_headers(err_msg, "error"))
            return resp
        return _render_with_toast(
            "partials/decisions_table.html",
            err_msg,
            "error",
            **_query_decisions(),
        ), 400

    if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
        target = str(net.network_address)
        scope = "ip"
    else:
        target = str(net)
        scope = "cidr"

    now = int(time.time())
    expires_at = 0 if duration_sec <= 0 else now + duration_sec
    country, asn_org = geoip.lookup(str(net.network_address)) if geoip else ("", "")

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
        saved_dec = session.scalar(select(Decision).where(Decision.target == target))
        if saved_dec is not None:
            record_decision_upsert(session, saved_dec, now=now)
    cache.mark_decisions_dirty()

    verb = "Compute challenged" if decision_action == "challenge" else "Banned"
    is_shadowed = (
        cache.is_allowlisted(target)
        if scope == "ip"
        else cache.subnet_overlaps_allowlist(net)
    )
    toast_level = "warning" if is_shadowed else "success"
    if is_quick:
        msg = (
            f"{verb} {target} ({fmt_dur(duration_sec)}), shadowed by Allowlist"
            if is_shadowed
            else f"{verb} {target} ({fmt_dur(duration_sec)})"
        )
        resp = Response("", status=200)
        resp.headers.update(_toast_headers(msg, toast_level))
        return resp
    if request.headers.get("HX-Request"):
        msg = (
            f"{verb} {target}, shadowed by Allowlist"
            if is_shadowed
            else f"{verb} {target}"
        )
        data = _query_decisions()
        resp = _render_with_toast("partials/decisions_table.html", msg, toast_level, **data)
        resp.headers.update(_decisions_replace_url(data))
        return resp
    return redirect(url_for("ui.decisions"))


@ui_bp.delete("/decisions/<int:decision_id>")
def delete_decision(decision_id: int):
    ctx = _ctx()
    db = ctx["db"]
    cache = ctx["cache"]
    with db.fairway_tx() as session:
        dec = session.get(Decision, decision_id)
        target = dec.target if dec is not None else f"#{decision_id}"
        if dec is not None:
            record_decision_delete(session, dec)
            session.delete(dec)
    cache.mark_decisions_dirty()
    if request.args.get("from") == "drawer":
        resp = Response("", status=200)
        resp.headers.update(_toast_headers(f"Unbanned {target}", "success"))
        return resp
    data = _query_decisions(read_form_filters=True)
    resp = _render_with_toast(
        "partials/decisions_table.html",
        f"Revoked decision for {target}",
        "success",
        **data,
    )
    resp.headers.update(_decisions_replace_url(data))
    return resp


@ui_bp.post("/decisions/bulk-action")
def bulk_decisions_action():
    """Apply revoke, extend TTL, or switch action (ban/challenge) to selected active decisions."""
    ctx = _ctx()
    db = ctx["db"]
    cache = ctx["cache"]

    payload = request.get_json(silent=True) if request.is_json else None
    if isinstance(payload, dict):
        op = str(payload.get("op") or "").strip().lower()
        duration_sec = _parse_int(payload.get("duration_sec"), 86400, min_val=0)
        raw_ids = payload.get("ids") or []
        if isinstance(raw_ids, str):
            tokens = [tok for tok in re.split(r"[\s,]+", raw_ids) if tok]
        elif isinstance(raw_ids, list):
            tokens = [str(x).strip() for x in raw_ids if str(x).strip()]
        else:
            tokens = []
    else:
        op = (request.form.get("op") or "").strip().lower()
        duration_sec = _parse_int(request.form.get("duration_sec"), 86400, min_val=0)
        tokens = []
        for entry in request.form.getlist("ids"):
            for tok in re.split(r"[\s,]+", entry or ""):
                tok = tok.strip()
                if tok:
                    tokens.append(tok)

    if op not in ("revoke", "extend", "ban", "challenge"):
        return _render_with_toast(
            "partials/decisions_table.html",
            "Invalid bulk decision operation",
            "error",
            **_query_decisions(read_form_filters=True),
        ), 400

    dec_ids: list[int] = []
    seen: set[int] = set()
    for tok in tokens:
        try:
            did = int(tok)
        except ValueError:
            continue
        if did > 0 and did not in seen:
            seen.add(did)
            dec_ids.append(did)
        if len(dec_ids) >= 200:
            break

    if not dec_ids:
        return _render_with_toast(
            "partials/decisions_table.html",
            "No decisions selected",
            "error",
            **_query_decisions(read_form_filters=True),
        ), 400

    now = int(time.time())
    expires_at = 0 if duration_sec <= 0 else now + duration_sec

    with db.fairway_tx() as session:
        existing_rows = session.scalars(select(Decision).where(Decision.id.in_(dec_ids))).all()
        if op == "revoke":
            for dec in existing_rows:
                record_decision_delete(session, dec, now=now)
            res = session.execute(delete(Decision).where(Decision.id.in_(dec_ids)))
            affected = int(res.rowcount or 0)
            msg = f"Revoked {affected} {'decision' if affected == 1 else 'decisions'}"
        elif op == "extend":
            res = session.execute(
                update(Decision)
                .where(Decision.id.in_(dec_ids))
                .values(expires_at=expires_at)
            )
            affected = int(res.rowcount or 0)
            for dec in existing_rows:
                dec.expires_at = expires_at
                record_decision_upsert(session, dec, now=now)
            msg = f"Updated TTL for {affected} {'decision' if affected == 1 else 'decisions'} ({fmt_dur(duration_sec)})"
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
            verb = "Compute Challenge" if op == "challenge" else "ban"
            msg = f"Switched {affected} {'decision' if affected == 1 else 'decisions'} to {verb} ({fmt_dur(duration_sec)})"

    cache.mark_decisions_dirty()
    data = _query_decisions(read_form_filters=True)
    resp = _render_with_toast(
        "partials/decisions_table.html",
        msg,
        "success",
        **data,
    )
    resp.headers.update(_decisions_replace_url(data))
    return resp


@ui_bp.post("/decisions/unban-ip")
def unban_ip():
    ctx = _ctx()
    raw_ip = request.form.get("ip", "").strip()
    target = raw_ip
    try:
        net = ipaddress.ip_network(raw_ip, strict=False)
        if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
            target = str(net.network_address)
        else:
            target = str(net)
    except ValueError:
        pass
    with ctx["db"].fairway_tx() as session:
        matched_rows = session.scalars(
            select(Decision).where(or_(Decision.target == target, Decision.target == raw_ip))
        ).all()
        for dec in matched_rows:
            record_decision_delete(session, dec)
        session.execute(
            delete(Decision).where(or_(Decision.target == target, Decision.target == raw_ip))
        )
    ctx["cache"].mark_decisions_dirty()
    resp = Response("", status=200)
    resp.headers.update(_toast_headers(f"Unbanned {target}", "success"))
    return resp


# ---------------------------------------------------------------------------
