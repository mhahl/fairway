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


# 4. Access Logs Explorer
# ---------------------------------------------------------------------------


def _query_logs(*, include_hosts: bool = True, force_source: str | None = None):
    db = _ctx()["db"]

    raw_src = force_source or request.args.get("source") or ""
    if not raw_src and (request.args.get("tab") or "").strip().lower() == "events":
        raw_src = "ssh"
    source = raw_src.strip().lower()
    if source != "all" and not SERVICE_NAME_RE.match(source):
        source = "all"

    q = request.args.get("q", "").strip()
    host = request.args.get("host", "").strip()
    node = request.args.get("node", "").strip()
    status_grp = request.args.get("status", "all")
    event_type = request.args.get("event_type", "").strip()
    action = request.args.get("action", "all")
    security_only = request.args.get("security_only", "") in ("1", "true", "on")
    live = request.args.get("live", "") in ("1", "true", "on")
    page_num, per_page = _parse_pagination(request.args, default_per_page=50)
    offset = (page_num - 1) * per_page

    # Decide which backing tables can match active filters
    http_only_actions = (
        "challenge_issued",
        "challenge_passed",
        "challenge_failed",
        "rule_allow",
        "dry_run",
        "allow",
    )
    want_http = (
        source in ("all", "http")
        and not event_type
        and action != "observed"
    )
    want_ssh = (
        source != "http"
        and not host
        and status_grp == "all"
        and action not in http_only_actions
        and not _REF_ID_RE.match(q)
    )

    exact_ip = None
    if q and not _REF_ID_RE.match(q):
        try:
            exact_ip = str(ipaddress.ip_address(q))
        except ValueError:
            pass

    http_logs: list[dict[str, Any]] = []
    ssh_logs: list[dict[str, Any]] = []
    has_more = False
    fetch_window = (offset + per_page + 1) if (want_http and want_ssh) else (per_page + 1)

    with db.logs_session() as l_session:
        if want_http:
            stmt = select(AccessLog)
            if q:
                if _REF_ID_RE.match(q):
                    stmt = stmt.where(AccessLog.ref_id == q.lower())
                elif exact_ip is not None:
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
            elif status_grp == "403":
                stmt = stmt.where(AccessLog.status == 403)
            if security_only:
                stmt = stmt.where(
                    or_(
                        AccessLog.action != "allow",
                        AccessLog.status >= 400,
                        AccessLog.rule_id != "",
                    )
                )
            if action == "blocked":
                stmt = stmt.where(AccessLog.action == "blocked")
            elif action == "dry_run":
                stmt = stmt.where(
                    AccessLog.action.in_(("dry_run_block", "dry_run_rule", "dry_run_challenge"))
                )
            elif action == "challenge_issued":
                stmt = stmt.where(AccessLog.action == "challenge_issued")
            elif action == "challenge_passed":
                stmt = stmt.where(AccessLog.action == "challenge_passed")
            elif action == "challenge_failed":
                stmt = stmt.where(AccessLog.action == "challenge_failed")
            elif action == "rule_allow":
                stmt = stmt.where(AccessLog.action == "rule_allow")
            elif action == "allow":
                stmt = stmt.where(AccessLog.action == "allow")

            q_http = stmt.order_by(AccessLog.ts.desc(), AccessLog.id.desc()).limit(fetch_window)
            if not want_ssh:
                q_http = q_http.offset(offset)
            raw_http = l_session.scalars(q_http).all()
            if not want_ssh:
                has_more = len(raw_http) > per_page
                raw_http = raw_http[:per_page]
            for r in raw_http:
                item = _model_dict(r)
                item["kind"] = "http"
                item["uid"] = f"h-{item['id']}"
                item["source_engine"] = "http"
                http_logs.append(item)

        if want_ssh:
            s_stmt = select(SecurityEvent)
            if source not in ("all", "http"):
                s_stmt = s_stmt.where(SecurityEvent.engine == source)
            if q:
                if exact_ip is not None:
                    s_stmt = s_stmt.where(SecurityEvent.ip == exact_ip)
                else:
                    like = f"%{q}%"
                    s_stmt = s_stmt.where(
                        or_(
                            SecurityEvent.ip.ilike(like),
                            SecurityEvent.username.ilike(like),
                            SecurityEvent.service.ilike(like),
                            SecurityEvent.event_type.ilike(like),
                            SecurityEvent.message.ilike(like),
                            SecurityEvent.node_name.ilike(like),
                        )
                    )
            if node:
                s_stmt = s_stmt.where(SecurityEvent.node_name == node)
            if event_type:
                s_stmt = s_stmt.where(SecurityEvent.event_type == event_type)
            if action in ("observed", "blocked"):
                s_stmt = s_stmt.where(SecurityEvent.action == action)

            q_ssh = s_stmt.order_by(SecurityEvent.ts.desc(), SecurityEvent.id.desc()).limit(fetch_window)
            if not want_http:
                q_ssh = q_ssh.offset(offset)
            raw_ssh = l_session.scalars(q_ssh).all()
            if not want_http:
                has_more = len(raw_ssh) > per_page
                raw_ssh = raw_ssh[:per_page]
            for r in raw_ssh:
                item = _model_dict(r)
                try:
                    attrs = json.loads(item.get("attributes_json") or "{}")
                    if not isinstance(attrs, dict):
                        attrs = {}
                except Exception:
                    attrs = {}
                item["kind"] = "ssh"
                item["uid"] = f"s-{item['id']}"
                item["source_engine"] = (item.get("engine") or "ssh").strip().lower()
                item["attrs"] = attrs
                item["port"] = attrs.get("port")
                item["method"] = ""
                item["host"] = item.get("service") or "sshd"
                item["path"] = item.get("event_type") or ""
                item["query"] = ""
                item["status"] = 0
                item["latency_ms"] = 0
                item["ua"] = ""
                item["rule_id"] = ""
                item["ref_id"] = ""
                item["reason_kind"] = ""
                item["reason_label"] = ""
                item["reason_url"] = None
                item["reason_detail"] = ""
                ssh_logs.append(item)

        hosts = (
            list(
                l_session.scalars(
                    select(AccessLog.host)
                    .distinct()
                    .where(AccessLog.host != "")
                    .order_by(AccessLog.host)
                    .limit(50)
                ).all()
            )
            if include_hosts
            else []
        )
        event_types = (
            list(
                l_session.scalars(
                    select(SecurityEvent.event_type)
                    .distinct()
                    .where(SecurityEvent.event_type != "")
                    .order_by(SecurityEvent.event_type)
                    .limit(50)
                ).all()
            )
            if include_hosts
            else []
        )

    if want_http and want_ssh:
        merged = sorted(
            [*http_logs, *ssh_logs],
            key=lambda x: (int(x.get("ts") or 0), int(x.get("id") or 0)),
            reverse=True,
        )
        has_more = len(merged) > (offset + per_page)
        logs = merged[offset : offset + per_page]
    elif want_http:
        logs = http_logs
    else:
        logs = ssh_logs

    rule_ids = [r["rule_id"] for r in logs if r.get("rule_id")]
    need_ip_lookup = sorted(
        {
            str(r.get("ip") or "").strip()
            for r in logs
            if str(r.get("ip") or "").strip()
            and r.get("action")
            in ("blocked", "dry_run_block", "challenge_issued", "dry_run_challenge")
            and (r.get("rule_id") or "").strip()
            in ("", "decision_ban", "local_ban", "decision_challenge")
        }
    )
    rules_by_id: dict[str, str] = {}
    scenarios_by_id: dict[str, str] = {}
    policies_by_id: dict[str, str] = {}
    blocklists_by_id: dict[str, tuple[str, str]] = {}
    exact_decisions_by_ip: dict[str, list[dict[str, Any]]] = {}
    cidr_decisions: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, dict[str, Any]]] = []
    alerts_by_ip: dict[str, list[dict[str, Any]]] = {}

    if include_hosts or rule_ids or logs:
        with db.fairway_session() as s_session:
            nodes = (
                list(s_session.scalars(select(Node.name).order_by(Node.name)).all())
                if include_hosts
                else []
            )
            rule_link_map = _resolve_scenario_links(s_session, rule_ids) if rule_ids else {}
            existing_nodes_by_id = {
                r["id"]: r["name"]
                for r in s_session.execute(select(Node.id, Node.name)).mappings().all()
            }
            existing_nodes_by_name = {name: nid for nid, name in existing_nodes_by_id.items()}

            if rule_ids:
                uniq_rids = sorted(set(rule_ids))
                rules_by_id = {
                    r["id"]: r["name"]
                    for r in s_session.execute(
                        select(URLRule.id, URLRule.name).where(URLRule.id.in_(uniq_rids))
                    ).mappings().all()
                }
                scenarios_by_id = {
                    r["id"]: r["name"]
                    for r in s_session.execute(
                        select(Scenario.id, Scenario.name).where(Scenario.id.in_(uniq_rids))
                    ).mappings().all()
                }
                policies_by_id = {
                    r["id"]: r["name"]
                    for r in s_session.execute(
                        select(PowPolicy.id, PowPolicy.name).where(PowPolicy.id.in_(uniq_rids))
                    ).mappings().all()
                }

            if need_ip_lookup:
                now_ts = int(time.time())
                blocklists_by_id = {
                    r["id"]: (r["name"], r["action"])
                    for r in s_session.execute(
                        select(Blocklist.id, Blocklist.name, Blocklist.action).where(
                            Blocklist.enabled == 1
                        )
                    ).mappings().all()
                }
                dec_rows = (
                    s_session.execute(
                        select(
                            Decision.target,
                            Decision.scope,
                            Decision.action,
                            Decision.source,
                            Decision.scenario,
                            Decision.reason,
                            Decision.created_at,
                        ).where(
                            Decision.action.in_(("ban", "challenge")),
                            or_(Decision.expires_at == 0, Decision.expires_at > now_ts),
                            or_(
                                Decision.target.in_(need_ip_lookup),
                                Decision.scope == "cidr",
                            ),
                        )
                    )
                    .mappings()
                    .all()
                )
                extra_sids: set[str] = set()
                for d in dec_rows:
                    d_dict = dict(d)
                    if d_dict.get("scenario"):
                        extra_sids.add(str(d_dict["scenario"]))
                    if d_dict.get("scope") == "cidr" or "/" in str(d_dict.get("target") or ""):
                        try:
                            net = ipaddress.ip_network(d_dict["target"], strict=False)
                            cidr_decisions.append((net, d_dict))
                        except ValueError:
                            pass
                    else:
                        exact_decisions_by_ip.setdefault(d_dict["target"], []).append(d_dict)

                alert_rows = (
                    s_session.execute(
                        select(
                            Alert.ip,
                            Alert.scenario,
                            Alert.created_at,
                        )
                        .where(Alert.ip.in_(need_ip_lookup))
                        .order_by(Alert.created_at.desc())
                        .limit(400)
                    )
                    .mappings()
                    .all()
                )
                for a in alert_rows:
                    a_dict = dict(a)
                    if a_dict.get("scenario"):
                        extra_sids.add(str(a_dict["scenario"]))
                    alerts_by_ip.setdefault(a_dict["ip"], []).append(a_dict)

                missing_sids = sorted(
                    sid
                    for sid in extra_sids
                    if sid not in rules_by_id and sid not in scenarios_by_id
                )
                if missing_sids:
                    for r in s_session.execute(
                        select(URLRule.id, URLRule.name).where(URLRule.id.in_(missing_sids))
                    ).mappings().all():
                        rules_by_id[r["id"]] = r["name"]
                    for r in s_session.execute(
                        select(Scenario.id, Scenario.name).where(Scenario.id.in_(missing_sids))
                    ).mappings().all():
                        scenarios_by_id[r["id"]] = r["name"]
    else:
        nodes = []
        rule_link_map = {}
        existing_nodes_by_id = {}
        existing_nodes_by_name = {}

    bl_index = _ctx()["cache"].get_blocklist_cidr_index() if need_ip_lookup else None

    def _named_source(sid: str, fallback: str = "") -> str:
        if sid in rules_by_id:
            return rules_by_id[sid]
        if sid in scenarios_by_id:
            return scenarios_by_id[sid]
        if sid == "subnet_escalation":
            return "Subnet Escalation"
        if sid == "manual_ban":
            return fallback or "Manual ban"
        if sid == "manual_challenge":
            return fallback or "Manual challenge"
        return fallback or sid

    def _match_ip_reason(
        ip_str: str, row_ts: int, want_action: str, rid: str
    ) -> tuple[str, str, str | None, str]:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            ip_obj = None

        # 1. Active exact-IP or CIDR decision
        cand_decs: list[dict[str, Any]] = list(exact_decisions_by_ip.get(ip_str, ()))
        if ip_obj is not None and cidr_decisions:
            for net, d in cidr_decisions:
                if ip_obj.version == net.version and ip_obj in net:
                    cand_decs.append(d)
        matching_decs = [d for d in cand_decs if d.get("action") == want_action]
        if not matching_decs and want_action == "ban":
            matching_decs = [d for d in cand_decs if d.get("action") == "ban"]
        if matching_decs:
            d = matching_decs[0]
            sc_id = str(d.get("scenario") or "").strip()
            src = str(d.get("source") or "").strip()
            reason_txt = str(d.get("reason") or "").strip()
            label = _named_source(sc_id, reason_txt)
            kind = "Decision"
            if src == "scenario" or sc_id in scenarios_by_id:
                kind = "Scenario"
            elif src == "url_rule" or sc_id in rules_by_id:
                kind = "URL Rule"
            elif src == "subnet" or sc_id == "subnet_escalation":
                kind = "Subnet Ban"
            elif src == "manual":
                kind = "Manual"
            detail = f"{kind}: {label}"
            if reason_txt and reason_txt != label:
                detail = f"{detail}: {reason_txt}"
            return kind, label, url_for("ui.decisions", q=ip_str), detail

        # 2. Enabled Blocklist feed match (in-memory O(log N) bisect index)
        if bl_index is not None and ip_obj is not None:
            bl_hits = bl_index.lookup(ip_obj)
            matched_feeds: list[tuple[str, str]] = []
            seen_bl: set[str] = set()
            for bl_id, bl_target, _scope in bl_hits:
                if bl_id in seen_bl:
                    continue
                info = blocklists_by_id.get(bl_id)
                if info is not None and info[1] == want_action:
                    seen_bl.add(bl_id)
                    matched_feeds.append((info[0], bl_target))
            if matched_feeds:
                first_name, first_target = matched_feeds[0]
                label = (
                    f"{first_name} (+{len(matched_feeds) - 1})"
                    if len(matched_feeds) > 1
                    else first_name
                )
                detail = f"Blocklist: {first_name} ({first_target})"
                return "Blocklist", label, url_for("ui.blocklists"), detail

        # 3. Historical Alert fallback (for expired/revoked decisions or local_ban)
        ip_alerts = alerts_by_ip.get(ip_str) or []
        if ip_alerts:
            chosen = next(
                (a for a in ip_alerts if int(a.get("created_at") or 0) <= row_ts + 30),
                ip_alerts[0],
            )
            sc_id = str(chosen.get("scenario") or "").strip()
            label = _named_source(sc_id, sc_id)
            kind = (
                "Scenario"
                if sc_id in scenarios_by_id
                else ("URL Rule" if sc_id in rules_by_id else "Alert")
            )
            return kind, label, url_for("ui.alerts", q=ip_str), f"{kind}: {label}"

        # 4. Clean fallback when no active decision/feed/alert exists anymore
        if rid == "local_ban":
            return (
                "Local Ban",
                "Edge instant-ban cache",
                url_for("ui.decisions", q=ip_str),
                "Blocked by edge local instant-ban cache",
            )
        if want_action == "challenge":
            return (
                "Decision / Feed",
                "IP/CIDR challenge",
                url_for("ui.decisions", action="challenge"),
                "Challenged by IP/CIDR decision or blocklist",
            )
        return (
            "Decision / Feed",
            "IP/CIDR ban",
            url_for("ui.decisions", q=ip_str),
            "Blocked by IP/CIDR decision or blocklist",
        )

    for row in logs:
        rid = (row.get("rule_id") or "").strip()
        act = str(row.get("action") or "allow")
        ip_str = str(row.get("ip") or "").strip()
        r_url, r_title = rule_link_map.get(rid, (None, ""))
        row["rule_url"] = r_url
        row["rule_title"] = r_title

        reason_kind = ""
        reason_label = ""
        reason_url: str | None = r_url
        reason_detail = r_title

        if rid in rules_by_id:
            reason_kind = "Allow Rule" if act == "rule_allow" else "URL Rule"
            reason_label = rules_by_id[rid]
            reason_url = url_for("ui.rules", tab="url_rules", q=rid)
            reason_detail = f"{reason_kind}: {reason_label} ({rid})"
        elif rid in policies_by_id:
            reason_kind = "Challenge Policy"
            reason_label = policies_by_id[rid]
            reason_url = url_for("ui.compute_challenge")
            reason_detail = f"Challenge Policy: {reason_label} ({rid})"
        elif rid in scenarios_by_id:
            reason_kind = "Scenario"
            reason_label = scenarios_by_id[rid]
            reason_url = url_for("ui.rules", tab="scenarios", q=rid)
            reason_detail = f"Scenario: {reason_label} ({rid})"
        elif rid == "caddyfile_challenge":
            reason_kind = "Caddyfile"
            reason_label = "Site challenge directive"
            reason_url = url_for("ui.compute_challenge")
            reason_detail = "Compute Challenge enabled via Caddyfile directive"
        elif rid == "pow_verify":
            reason_kind = "Challenge"
            reason_label = (
                "Verification passed"
                if act == "challenge_passed"
                else "Verification failed"
            )
            reason_url = url_for("ui.compute_challenge")
            reason_detail = f"Compute Challenge {reason_label.lower()}"
        elif act in ("blocked", "dry_run_block", "challenge_issued", "dry_run_challenge") and rid in (
            "",
            "decision_ban",
            "local_ban",
            "decision_challenge",
        ):
            want_act = "challenge" if "challenge" in act else "ban"
            reason_kind, reason_label, reason_url, reason_detail = _match_ip_reason(
                ip_str, int(row.get("ts") or 0), want_act, rid
            )
        elif rid:
            reason_kind = "Rule"
            reason_label = rid
            reason_detail = r_title or rid

        row["reason_kind"] = reason_kind
        row["reason_label"] = reason_label
        row["reason_url"] = reason_url
        row["reason_detail"] = reason_detail

        nid = (row.get("node_id") or "").strip()
        nname = (row.get("node_name") or "").strip()
        if nid and nid in existing_nodes_by_id:
            row["node_url"] = url_for("ui.node_detail", node_id=nid)
        elif nname and nname in existing_nodes_by_name:
            row["node_url"] = url_for("ui.node_detail", node_id=existing_nodes_by_name[nname])
        elif nname:
            row["node_url"] = url_for("ui.nodes", q=nname)
        else:
            row["node_url"] = None

    pg = _build_pagination(
        page=page_num,
        per_page=per_page,
        total=None,
        items_count=len(logs),
        has_next=has_more,
        default_per_page=50,
    )
    has_filters = bool(
        q
        or source != "all"
        or security_only
        or host
        or node
        or event_type
        or status_grp != "all"
        or action != "all"
    )

    return {
        "logs": logs,
        "logs_count": len(logs),
        "has_more": pg["has_next"],
        "pg": pg,
        "page_num": pg["page"],
        "per_page": per_page,
        "has_filters": has_filters,
        "nodes": nodes,
        "hosts": hosts,
        "event_types": event_types,
        "active_services": _list_active_services(db),
        "q": q,
        "selected_source": source,
        "security_only": security_only,
        "selected_host": host,
        "selected_node": node,
        "selected_event_type": event_type,
        "status_grp": status_grp,
        "selected_action": action,
        "live": live,
    }


def _query_security_events():
    ctx = _ctx()
    db = ctx["db"]
    q = (request.args.get("q") or "").strip()
    engine_f = (request.args.get("engine") or "all").strip().lower()
    if engine_f not in ("all", "ssh"):
        engine_f = "all"
    event_type = (request.args.get("event_type") or "").strip().lower()
    node = (request.args.get("node") or "").strip()
    action = (request.args.get("action") or "all").strip().lower()
    live = request.args.get("live", "") in ("1", "true", "on")
    page_num, per_page = _parse_pagination(request.args, default_per_page=50)
    offset = (page_num - 1) * per_page

    stmt = select(SecurityEvent)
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
    if engine_f != "all":
        stmt = stmt.where(SecurityEvent.engine == engine_f)
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type == event_type)
    if node:
        stmt = stmt.where(SecurityEvent.node_name == node)
    if action and action != "all":
        stmt = stmt.where(SecurityEvent.action == action)

    with db.logs_session() as l_session:
        raw_rows = l_session.scalars(
            stmt.order_by(SecurityEvent.ts.desc(), SecurityEvent.id.desc())
            .limit(per_page + 1)
            .offset(offset)
        ).all()
        event_types = list(
            l_session.scalars(
                select(SecurityEvent.event_type)
                .distinct()
                .order_by(SecurityEvent.event_type.asc())
                .limit(50)
            ).all()
        )
    with db.fairway_session() as f_session:
        nodes = list(f_session.scalars(select(Node.name).order_by(Node.name.asc())).all())

    has_next = len(raw_rows) > per_page
    events = []
    for r in raw_rows[:per_page]:
        item = _model_dict(r)
        try:
            item["attributes"] = json.loads(item.get("attributes_json") or "{}")
        except Exception:
            item["attributes"] = {}
        events.append(item)

    pg = _build_pagination(
        page=page_num,
        per_page=per_page,
        total=None,
        items_count=len(events),
        has_next=has_next,
        default_per_page=50,
    )
    return {
        "events": events,
        "pg": pg,
        "nodes": nodes,
        "event_types": event_types,
        "q": q,
        "selected_engine": engine_f,
        "selected_event_type": event_type,
        "selected_node": node,
        "selected_action": action,
        "live": live,
    }


@ui_bp.get("/logs")
def logs():
    data = _query_logs(include_hosts=True)
    return render_template(
        "logs.html",
        page="logs",
        page_title="Activity",
        page_subtitle="Unified real-time telemetry across all security engines (HTTP requests & host events).",
        **data,
    )


@ui_bp.get("/partials/logs/security-events")
def partial_security_events_table():
    data = _query_logs(include_hosts=False, force_source="ssh")
    resp = make_response(render_template("partials/logs_table.html", **data))
    resp.headers.update(
        _replace_url_headers(
            "ui.logs",
            {
                "source": "ssh",
                "q": data["q"],
                "event_type": data["selected_event_type"],
                "node": data["selected_node"],
                "action": data["selected_action"],
                "live": "1" if data["live"] else "",
            },
            data["pg"],
            defaults={"source": "all", "action": "all"},
        )
    )
    return resp


@ui_bp.get("/partials/logs/table")
def partial_logs_table():
    data = _query_logs(include_hosts=False)
    resp = make_response(render_template("partials/logs_table.html", **data))
    resp.headers.update(
        _replace_url_headers(
            "ui.logs",
            {
                "source": data["selected_source"],
                "security_only": "1" if data["security_only"] else "",
                "q": data["q"],
                "host": data["selected_host"],
                "event_type": data["selected_event_type"],
                "node": data["selected_node"],
                "status": data["status_grp"],
                "action": data["selected_action"],
                "live": "1" if data["live"] else "",
            },
            data["pg"],
            defaults={"source": "all", "status": "all", "action": "all"},
        )
    )
    return resp


@ui_bp.post("/logs/bulk-action")
def bulk_logs_action():
    """Apply a ban, PoW challenge, or allowlist action to a deduplicated batch of IPs from Access Logs."""
    ctx = _ctx()
    db = ctx["db"]
    cache = ctx["cache"]
    geoip = ctx.get("geoip")

    payload = request.get_json(silent=True) if request.is_json else None
    if isinstance(payload, dict):
        action = str(payload.get("action") or "").strip().lower()
        duration_sec = _parse_int(payload.get("duration_sec"), 86400, min_val=0)
        reason = str(payload.get("reason") or "").strip()
        raw_ips = payload.get("ips") or []
        if isinstance(raw_ips, str):
            raw_list = [tok for tok in re.split(r"[\s,]+", raw_ips) if tok]
        elif isinstance(raw_ips, list):
            raw_list = [str(x).strip() for x in raw_ips if str(x).strip()]
        else:
            raw_list = []
    else:
        action = (request.form.get("action") or "").strip().lower()
        duration_sec = _parse_int(request.form.get("duration_sec"), 86400, min_val=0)
        reason = (request.form.get("reason") or "").strip()
        raw_list = []
        for entry in request.form.getlist("ips"):
            for tok in re.split(r"[\s,]+", entry or ""):
                tok = tok.strip()
                if tok:
                    raw_list.append(tok)

    if action not in ("ban", "challenge", "allow"):
        resp = Response("", status=400)
        resp.headers.update(_toast_headers("Invalid bulk action", "error"))
        return resp

    targets: list[tuple[str, str, str, str]] = []
    seen: set[str] = set()
    skipped = 0
    for raw in raw_list:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            skipped += 1
            continue
        if action in ("ban", "challenge") and (
            (net.version == 4 and net.prefixlen < 8) or (net.version == 6 and net.prefixlen < 24)
        ):
            skipped += 1
            continue
        is_host = (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128)
        dec_target = str(net.network_address) if is_host else str(net)
        scope = "ip" if is_host else "cidr"
        cidr_norm = str(net)
        dedup_key = cidr_norm if action == "allow" else dec_target
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        targets.append((dec_target, scope, cidr_norm, str(net.network_address)))
        if len(targets) >= 200:
            break

    if not targets:
        resp = Response("", status=400)
        resp.headers.update(_toast_headers("No valid IP targets selected", "error"))
        return resp

    now = int(time.time())
    count = len(targets)
    noun = "IP" if count == 1 else "IPs"

    if action == "allow":
        note = reason or "Bulk allowlisted from access logs"
        with db.fairway_tx() as session:
            for _dec_target, _scope, cidr_norm, _host_ip in targets:
                stmt = db.upsert(Allowlist).values(
                    cidr=cidr_norm, kind="allow", note=note, created_at=now
                )
                stmt = stmt.on_conflict_do_update(
                    index_elements=[Allowlist.cidr],
                    set_={"kind": stmt.excluded.kind, "note": stmt.excluded.note},
                )
                session.execute(stmt)
        cache.mark_allowlists_dirty()
        msg = f"Allowlisted {count} {noun}"
    else:
        expires_at = 0 if duration_sec <= 0 else now + duration_sec
        default_reason = (
            "Bulk Compute challenged from access logs"
            if action == "challenge"
            else "Bulk banned from access logs"
        )
        scenario_tag = "manual_challenge" if action == "challenge" else "manual_ban"
        final_reason = reason or default_reason
        with db.fairway_tx() as session:
            for dec_target, scope, _cidr_norm, host_ip in targets:
                country, asn_org = geoip.lookup(host_ip) if geoip else ("", "")
                stmt = db.upsert(Decision).values(
                    target=dec_target,
                    scope=scope,
                    action=action,
                    reason=final_reason,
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
        cache.mark_decisions_dirty()
        verb = "Compute challenged" if action == "challenge" else "Banned"
        msg = f"{verb} {count} {noun} ({fmt_dur(duration_sec)})"

    if skipped:
        msg += f" · {skipped} skipped"

    resp = Response("", status=200)
    resp.headers.update(_toast_headers(msg, "success"))
    return resp


# ---------------------------------------------------------------------------
