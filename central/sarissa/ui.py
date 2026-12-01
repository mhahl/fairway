"""CrowdSec-style Web Console UI blueprint and HTMX partial routes."""

from datetime import datetime, timezone
import ipaddress
import json
import os
import posixpath
import re
import secrets
import tempfile
import time
from typing import Any
from urllib.parse import urlparse

from flask import (
    Blueprint,
    Response,
    current_app,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from .feeds import refresh_blocklist, sync_cloudflare_ips
from .yaml_io import export_yaml, import_yaml

ui_bp = Blueprint("ui", __name__)

RANGE_SECONDS = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}


def _ctx() -> dict[str, Any]:
    return current_app.extensions["sarissa"]


def _toast_headers(message: str, level: str = "success") -> dict[str, str]:
    return {
        "HX-Trigger": json.dumps({"showToast": {"message": message, "level": level}})
    }


def _render_with_toast(template: str, message: str, level: str = "success", **kwargs):
    resp = make_response(render_template(template, **kwargs))
    resp.headers.update(_toast_headers(message, level))
    return resp


# ---------------------------------------------------------------------------
# Template formatters
# ---------------------------------------------------------------------------


@ui_bp.app_template_filter("fmt_ts")
def fmt_ts(ts: int | float | None) -> str:
    if not ts:
        return "never"
    diff = max(0, int(time.time()) - int(ts))
    if diff < 60:
        return f"{diff}s ago"
    if diff < 3600:
        return f"{diff // 60}m ago"
    if diff < 86400:
        return f"{diff // 3600}h ago"
    return f"{diff // 86400}d ago"


@ui_bp.app_template_filter("fmt_utc")
def fmt_utc(ts: int | float | None) -> str:
    if not ts:
        return "-"
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


@ui_bp.app_template_filter("fmt_ttl")
def fmt_ttl(expires_at: int | None) -> str:
    if expires_at is None:
        return "Dry-Run"
    if expires_at == 0:
        return "Permanent"
    rem = int(expires_at) - int(time.time())
    if rem <= 0:
        return "Expired"
    if rem >= 86400:
        d = rem // 86400
        h = (rem % 86400) // 3600
        return f"{d}d {h}h"
    if rem >= 3600:
        h = rem // 3600
        m = (rem % 3600) // 60
        return f"{h}h {m}m"
    if rem >= 60:
        return f"{rem // 60}m {rem % 60}s"
    return f"{rem}s"


@ui_bp.app_template_filter("fmt_num")
def fmt_num(val: int | float | None) -> str:
    return f"{int(val or 0):,}"


@ui_bp.app_template_filter("fmt_bytes")
def fmt_bytes(size: int | None) -> str:
    b = float(size or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if b < 1024.0 or unit == "GB":
            return f"{b:.1f} {unit}" if unit != "B" else f"{int(b)} B"
        b /= 1024.0
    return f"{b:.1f} GB"


@ui_bp.app_template_filter("country_flag")
def country_flag(code: str | None) -> str:
    cc = (code or "").strip().upper()
    if len(cc) != 2 or not cc.isalpha():
        return ""
    return chr(0x1F1E6 + ord(cc[0]) - ord("A")) + chr(0x1F1E6 + ord(cc[1]) - ord("A"))


@ui_bp.app_template_filter("domain_of")
def domain_of(url: str | None) -> str:
    return urlparse(url or "").netloc or (url or "")


# ---------------------------------------------------------------------------
# Global Quick Search
# ---------------------------------------------------------------------------


@ui_bp.get("/search")
def global_search():
    q = request.args.get("q", "").strip()
    if not q:
        return redirect(url_for("ui.overview"))
    if q.startswith("sr-"):
        return redirect(url_for("ui.logs", q=q))
    db = _ctx()["db"].get_sarissa_conn()
    has_dec = db.execute("SELECT 1 FROM decisions WHERE target = ? LIMIT 1", (q,)).fetchone()
    if has_dec:
        return redirect(url_for("ui.decisions", q=q))
    has_alert = db.execute(
        "SELECT 1 FROM alerts WHERE ip = ? OR host = ? LIMIT 1", (q, q)
    ).fetchone()
    if has_alert:
        return redirect(url_for("ui.alerts", q=q))
    return redirect(url_for("ui.logs", q=q))


# ---------------------------------------------------------------------------
# 1. Overview Dashboard
# ---------------------------------------------------------------------------


def _overview_data(range_key: str) -> dict[str, Any]:
    ctx = _ctx()
    db = ctx["db"]
    s_conn = db.get_sarissa_conn()
    l_conn = db.get_logs_conn()
    now = int(time.time())
    window_sec = RANGE_SECONDS.get(range_key, 86400)
    since = now - window_sec

    active_bans = s_conn.execute(
        "SELECT COUNT(*) FROM decisions WHERE action = 'ban' AND (expires_at = 0 OR expires_at > ?)",
        (now,),
    ).fetchone()[0]
    blocklist_cidrs = s_conn.execute(
        """
        SELECT COALESCE(SUM(entry_count), 0) FROM blocklists WHERE enabled = 1
        """
    ).fetchone()[0]
    alerts_count = s_conn.execute(
        "SELECT COUNT(*) FROM alerts WHERE created_at >= ?", (since,)
    ).fetchone()[0]

    log_stats = l_conn.execute(
        """
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS blocked
        FROM access_logs WHERE ts >= ?
        """,
        (since,),
    ).fetchone()
    total_reqs = int(log_stats["total"] or 0)
    blocked_reqs = int(log_stats["blocked"] or 0)
    block_rate = round((blocked_reqs / total_reqs) * 100, 1) if total_reqs > 0 else 0.0

    # Nodes online ratio (using live heartbeat overlay)
    overlay = ctx["heartbeats"].get_overlay()
    node_rows = s_conn.execute("SELECT id, status, last_seen FROM nodes").fetchall()
    active_nodes = 0
    online_nodes = 0
    for nr in node_rows:
        if nr["status"] != "active":
            continue
        active_nodes += 1
        ls = int(nr["last_seen"])
        if nr["id"] in overlay:
            ls = max(ls, overlay[nr["id"]]["last_seen"])
        if ls > 0 and (now - ls) < 60:
            online_nodes += 1

    # Intelligence strip
    top_ips = [
        dict(r)
        for r in l_conn.execute(
            """
            SELECT ip, MAX(country) AS country, COUNT(*) AS hits
            FROM access_logs
            WHERE ts >= ? AND action IN ('blocked', 'dry_run_block', 'dry_run_rule')
            GROUP BY ip
            ORDER BY hits DESC
            LIMIT 6
            """,
            (since,),
        ).fetchall()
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

    top_scenarios = [
        dict(r)
        for r in s_conn.execute(
            """
            SELECT scenario, COUNT(*) AS count, COALESCE(SUM(events_count), 0) AS events
            FROM alerts
            WHERE created_at >= ?
            GROUP BY scenario
            ORDER BY count DESC
            LIMIT 6
            """,
            (since,),
        ).fetchall()
    ]

    top_hosts = [
        dict(r)
        for r in l_conn.execute(
            """
            SELECT
                COALESCE(NULLIF(host, ''), '(no host)') AS host,
                COUNT(*) AS total,
                SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS blocked
            FROM access_logs
            WHERE ts >= ?
            GROUP BY host
            ORDER BY total DESC
            LIMIT 6
            """,
            (since,),
        ).fetchall()
    ]

    return {
        "range_key": range_key,
        "active_bans": active_bans,
        "blocklist_cidrs": blocklist_cidrs,
        "alerts_count": alerts_count,
        "total_reqs": total_reqs,
        "blocked_reqs": blocked_reqs,
        "block_rate": block_rate,
        "online_nodes": online_nodes,
        "active_nodes": active_nodes,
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
    return render_template("overview.html", page="overview", page_title="Overview", **data)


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
    ctx = _ctx()
    s_conn = ctx["db"].get_sarissa_conn()
    l_conn = ctx["db"].get_logs_conn()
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
    alert_series = [0] * buckets

    for r in l_conn.execute(
        """
        SELECT ((ts - ?) / ?) AS b,
               COUNT(*) AS total,
               SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS blocked
        FROM access_logs
        WHERE ts >= ?
        GROUP BY b
        """,
        (start, step, start),
    ).fetchall():
        idx = int(r["b"])
        if 0 <= idx < buckets:
            total_series[idx] = int(r["total"] or 0)
            blocked_series[idx] = int(r["blocked"] or 0)

    for r in s_conn.execute(
        """
        SELECT ((created_at - ?) / ?) AS b, COUNT(*) AS cnt
        FROM alerts
        WHERE created_at >= ?
        GROUP BY b
        """,
        (start, step, start),
    ).fetchall():
        idx = int(r["b"])
        if 0 <= idx < buckets:
            alert_series[idx] = int(r["cnt"] or 0)

    return jsonify(
        {
            "labels": labels,
            "total": total_series,
            "blocked": blocked_series,
            "alerts": alert_series,
        }
    )


# ---------------------------------------------------------------------------
# 2. Alerts Feed & Slide-Over Inspector
# ---------------------------------------------------------------------------


def _query_alerts():
    s_conn = _ctx()["db"].get_sarissa_conn()
    q = request.args.get("q", "").strip()
    node = request.args.get("node", "").strip()
    range_key = request.args.get("range", "24h")
    active_only = request.args.get("active_only", "") in ("1", "true", "on")
    now = int(time.time())

    where = ["1=1"]
    params: list[Any] = []
    if range_key in RANGE_SECONDS:
        where.append("a.created_at >= ?")
        params.append(now - RANGE_SECONDS[range_key])
    if node:
        where.append("a.node_name = ?")
        params.append(node)
    if q:
        like = f"%{q}%"
        where.append(
            "(a.ip LIKE ? OR a.host LIKE ? OR a.scenario LIKE ? OR a.ref_ids_json LIKE ? OR a.asn_org LIKE ?)"
        )
        params.extend([like, like, like, like, like])
    if active_only:
        where.append("d.id IS NOT NULL AND (d.expires_at = 0 OR d.expires_at > ?)")
        params.append(now)

    rows = s_conn.execute(
        f"""
        SELECT a.*, d.expires_at AS decision_expires_at, d.id AS active_decision_id
        FROM alerts a
        LEFT JOIN decisions d ON d.id = a.decision_id
        WHERE {' AND '.join(where)}
        ORDER BY a.created_at DESC, a.id DESC
        LIMIT 200
        """,
        params,
    ).fetchall()

    alerts = []
    for r in rows:
        item = dict(r)
        item["sample_urls"] = json.loads(item["sample_urls_json"] or "[]")
        item["ref_ids"] = json.loads(item["ref_ids_json"] or "[]")
        alerts.append(item)

    nodes = [
        r["name"]
        for r in s_conn.execute("SELECT name FROM nodes ORDER BY name").fetchall()
    ]
    return {
        "alerts": alerts,
        "nodes": nodes,
        "q": q,
        "selected_node": node,
        "range_key": range_key,
        "active_only": active_only,
        "now": now,
    }


@ui_bp.get("/alerts")
def alerts():
    data = _query_alerts()
    return render_template("alerts.html", page="alerts", page_title="Alerts", **data)


@ui_bp.get("/partials/alerts/table")
def partial_alerts_table():
    data = _query_alerts()
    return render_template("partials/alerts_table.html", **data)


@ui_bp.get("/partials/alerts/<int:alert_id>")
def partial_alert_drawer(alert_id: int):
    s_conn = _ctx()["db"].get_sarissa_conn()
    row = s_conn.execute(
        """
        SELECT a.*, d.expires_at AS decision_expires_at, d.offense_count, d.reason AS decision_reason
        FROM alerts a
        LEFT JOIN decisions d ON d.id = a.decision_id
        WHERE a.id = ?
        """,
        (alert_id,),
    ).fetchone()
    if row is None:
        return "<div class='p-6 text-sm text-base-content/60'>Alert not found.</div>", 404
    alert = dict(row)
    alert["sample_urls"] = json.loads(alert["sample_urls_json"] or "[]")
    alert["ref_ids"] = json.loads(alert["ref_ids_json"] or "[]")
    return render_template("partials/alert_drawer.html", alert=alert, now=int(time.time()))


# ---------------------------------------------------------------------------
# 3. Active Decisions
# ---------------------------------------------------------------------------


def _query_decisions():
    ctx = _ctx()
    s_conn = ctx["db"].get_sarissa_conn()
    now = int(time.time())
    tab = request.args.get("tab", "active")
    if tab not in ("active", "blocklists"):
        tab = "active"
    source_filter = request.args.get("source", "all")
    q = request.args.get("q", "").strip()
    page_num = max(1, int(request.args.get("p", "1") or "1"))
    per_page = 50
    offset = (page_num - 1) * per_page

    active_total = s_conn.execute(
        "SELECT COUNT(*) FROM decisions WHERE action = 'ban' AND (expires_at = 0 OR expires_at > ?)",
        (now,),
    ).fetchone()[0]
    bl_total = s_conn.execute(
        """
        SELECT COUNT(*) FROM blocklist_entries be
        JOIN blocklists b ON b.id = be.blocklist_id
        WHERE b.enabled = 1
        """
    ).fetchone()[0]

    decisions = []
    bl_entries = []
    if tab == "active":
        where = ["action = 'ban'", "(expires_at = 0 OR expires_at > ?)"]
        params: list[Any] = [now]
        if source_filter in ("manual", "url_rule", "scenario"):
            where.append("source = ?")
            params.append(source_filter)
        if q:
            like = f"%{q}%"
            where.append("(target LIKE ? OR scenario LIKE ? OR reason LIKE ?)")
            params.extend([like, like, like])
        decisions = [
            dict(r)
            for r in s_conn.execute(
                f"""
                SELECT * FROM decisions
                WHERE {' AND '.join(where)}
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, per_page, offset],
            ).fetchall()
        ]
    else:
        where = ["b.enabled = 1"]
        params = []
        if q:
            where.append("be.target LIKE ?")
            params.append(f"%{q}%")
        bl_entries = [
            dict(r)
            for r in s_conn.execute(
                f"""
                SELECT be.target, be.scope, b.id AS blocklist_id, b.name AS blocklist_name
                FROM blocklist_entries be
                JOIN blocklists b ON b.id = be.blocklist_id
                WHERE {' AND '.join(where)}
                ORDER BY be.target ASC
                LIMIT ? OFFSET ?
                """,
                [*params, per_page, offset],
            ).fetchall()
        ]

    return {
        "tab": tab,
        "source_filter": source_filter,
        "q": q,
        "page_num": page_num,
        "decisions": decisions,
        "bl_entries": bl_entries,
        "active_total": active_total,
        "bl_total": bl_total,
        "has_next": (len(decisions) if tab == "active" else len(bl_entries)) == per_page,
    }


@ui_bp.get("/decisions")
def decisions():
    data = _query_decisions()
    return render_template(
        "decisions.html", page="decisions", page_title="Active Decisions", **data
    )


@ui_bp.get("/partials/decisions/table")
def partial_decisions_table():
    data = _query_decisions()
    return render_template("partials/decisions_table.html", **data)


@ui_bp.post("/decisions")
def create_decision():
    ctx = _ctx()
    db = ctx["db"]
    cache = ctx["cache"]
    geoip = ctx.get("geoip")

    raw_target = request.form.get("target", "").strip()
    duration_sec = int(request.form.get("duration_sec", "86400") or "86400")
    reason = request.form.get("reason", "").strip() or "Manual operator ban"

    try:
        net = ipaddress.ip_network(raw_target, strict=False)
    except ValueError:
        return _render_with_toast(
            "partials/decisions_table.html",
            "Invalid IP or CIDR target",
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

    with db.sarissa_tx() as conn:
        conn.execute(
            """
            INSERT INTO decisions(
                target, scope, action, reason, scenario, source,
                country, asn_org, offense_count, created_at, expires_at
            )
            VALUES (?, ?, 'ban', ?, 'manual_ban', 'manual', ?, ?, 1, ?, ?)
            ON CONFLICT(target) DO UPDATE SET
                scope = excluded.scope,
                action = 'ban',
                reason = excluded.reason,
                scenario = 'manual_ban',
                source = 'manual',
                country = excluded.country,
                asn_org = excluded.asn_org,
                created_at = excluded.created_at,
                expires_at = excluded.expires_at
            """,
            (target, scope, reason, country, asn_org, now, expires_at),
        )
    cache.mark_dirty()

    if request.headers.get("HX-Request"):
        return _render_with_toast(
            "partials/decisions_table.html",
            f"Banned {target}",
            "success",
            **_query_decisions(),
        )
    return redirect(url_for("ui.decisions"))


@ui_bp.delete("/decisions/<int:decision_id>")
def delete_decision(decision_id: int):
    ctx = _ctx()
    db = ctx["db"]
    cache = ctx["cache"]
    with db.sarissa_tx() as conn:
        row = conn.execute(
            "SELECT target FROM decisions WHERE id = ?", (decision_id,)
        ).fetchone()
        conn.execute("DELETE FROM decisions WHERE id = ?", (decision_id,))
    cache.mark_dirty()
    target = row["target"] if row else f"#{decision_id}"
    if request.args.get("from") == "drawer":
        resp = Response("", status=200)
        resp.headers.update(_toast_headers(f"Unbanned {target}", "success"))
        return resp
    return _render_with_toast(
        "partials/decisions_table.html",
        f"Revoked ban for {target}",
        "success",
        **_query_decisions(),
    )


@ui_bp.post("/decisions/unban-ip")
def unban_ip():
    ctx = _ctx()
    ip = request.form.get("ip", "").strip()
    with ctx["db"].sarissa_tx() as conn:
        conn.execute("DELETE FROM decisions WHERE target = ?", (ip,))
    ctx["cache"].mark_dirty()
    resp = Response("", status=200)
    resp.headers.update(_toast_headers(f"Unbanned {ip}", "success"))
    return resp


# ---------------------------------------------------------------------------
# 4. Access Logs Explorer
# ---------------------------------------------------------------------------


def _query_logs():
    ctx = _ctx()
    s_conn = ctx["db"].get_sarissa_conn()
    l_conn = ctx["db"].get_logs_conn()

    q = request.args.get("q", "").strip()
    host = request.args.get("host", "").strip()
    node = request.args.get("node", "").strip()
    status_grp = request.args.get("status", "all")
    action = request.args.get("action", "all")
    live = request.args.get("live", "") in ("1", "true", "on")

    where = ["1=1"]
    params: list[Any] = []
    if q:
        like = f"%{q}%"
        where.append("(ip LIKE ? OR path LIKE ? OR query LIKE ? OR ref_id LIKE ? OR host LIKE ?)")
        params.extend([like, like, like, like, like])
    if host:
        where.append("host = ?")
        params.append(host)
    if node:
        where.append("node_name = ?")
        params.append(node)
    if status_grp == "2xx":
        where.append("status BETWEEN 200 AND 299")
    elif status_grp == "4xx":
        where.append("status BETWEEN 400 AND 499")
    elif status_grp == "5xx":
        where.append("status BETWEEN 500 AND 599")
    elif status_grp == "403":
        where.append("status = 403")

    if action == "blocked":
        where.append("action = 'blocked'")
    elif action == "dry_run":
        where.append("action IN ('dry_run_block', 'dry_run_rule')")
    elif action == "allow":
        where.append("action = 'allow'")

    logs = [
        dict(r)
        for r in l_conn.execute(
            f"""
            SELECT * FROM access_logs
            WHERE {' AND '.join(where)}
            ORDER BY ts DESC, id DESC
            LIMIT 200
            """,
            params,
        ).fetchall()
    ]
    nodes = [
        r["name"] for r in s_conn.execute("SELECT name FROM nodes ORDER BY name").fetchall()
    ]
    hosts = [
        r["host"]
        for r in l_conn.execute(
            "SELECT DISTINCT host FROM access_logs WHERE host != '' ORDER BY host LIMIT 50"
        ).fetchall()
    ]
    return {
        "logs": logs,
        "nodes": nodes,
        "hosts": hosts,
        "q": q,
        "selected_host": host,
        "selected_node": node,
        "status_grp": status_grp,
        "selected_action": action,
        "live": live,
    }


@ui_bp.get("/logs")
def logs():
    data = _query_logs()
    return render_template("logs.html", page="logs", page_title="Access Logs", **data)


@ui_bp.get("/partials/logs/table")
def partial_logs_table():
    data = _query_logs()
    return render_template("partials/logs_table.html", **data)


# ---------------------------------------------------------------------------
# 5. Security Engines / Caddy Fleet
# ---------------------------------------------------------------------------


def _query_nodes():
    ctx = _ctx()
    s_conn = ctx["db"].get_sarissa_conn()
    overlay = ctx["heartbeats"].get_overlay()
    now = int(time.time())

    rows = s_conn.execute("SELECT * FROM nodes ORDER BY created_at DESC").fetchall()
    nodes = []
    counts = {"online": 0, "stale": 0, "offline": 0, "pending": 0, "revoked": 0}
    for r in rows:
        item = dict(r)
        ov = overlay.get(item["id"])
        if ov:
            item["last_seen"] = max(int(item["last_seen"]), ov["last_seen"])
            item["total_blocked"] = int(item["total_blocked"]) + ov["blocked"]
            item["total_requests"] = int(item["total_requests"]) + ov["requests"]

        if item["status"] == "pending":
            item["health"] = "pending"
            counts["pending"] += 1
        elif item["status"] == "revoked":
            item["health"] = "revoked"
            counts["revoked"] += 1
        else:
            age = now - int(item["last_seen"]) if item["last_seen"] > 0 else 999999
            if age < 60:
                item["health"] = "online"
                counts["online"] += 1
            elif age < 120:
                item["health"] = "stale"
                counts["stale"] += 1
            else:
                item["health"] = "offline"
                counts["offline"] += 1
        nodes.append(item)

    enroll_token = ctx["db"].get_setting("enroll_token", "")
    return {
        "nodes": nodes,
        "counts": counts,
        "enroll_token": enroll_token,
    }


@ui_bp.get("/nodes")
def nodes():
    data = _query_nodes()
    return render_template(
        "nodes.html", page="nodes", page_title="Security Engines", **data
    )


@ui_bp.get("/partials/nodes/table")
def partial_nodes_table():
    data = _query_nodes()
    return render_template("partials/nodes_table.html", **data)


@ui_bp.post("/nodes/<node_id>/status")
def update_node_status(node_id: str):
    ctx = _ctx()
    new_status = request.form.get("status", "").strip()
    if new_status not in ("active", "revoked"):
        return _render_with_toast(
            "partials/nodes_table.html", "Invalid node status", "error", **_query_nodes()
        ), 400
    with ctx["db"].sarissa_tx() as conn:
        conn.execute("UPDATE nodes SET status = ? WHERE id = ?", (new_status, node_id))
    return _render_with_toast(
        "partials/nodes_table.html",
        f"Node marked {new_status}",
        "success",
        **_query_nodes(),
    )


@ui_bp.delete("/nodes/<node_id>")
def delete_node(node_id: str):
    ctx = _ctx()
    with ctx["db"].sarissa_tx() as conn:
        conn.execute("DELETE FROM nodes WHERE id = ?", (node_id,))
    return _render_with_toast(
        "partials/nodes_table.html", "Node deleted", "success", **_query_nodes()
    )


# ---------------------------------------------------------------------------
# 6. Blocklists Hub
# ---------------------------------------------------------------------------


def _query_blocklists():
    ctx = _ctx()
    s_conn = ctx["db"].get_sarissa_conn()
    feeds = [
        dict(r)
        for r in s_conn.execute("SELECT * FROM blocklists ORDER BY name ASC").fetchall()
    ]
    cf_count = s_conn.execute(
        "SELECT COUNT(*) FROM allowlists WHERE kind = 'trusted_proxy'"
    ).fetchone()[0]
    cf_last = int(ctx["db"].get_setting("cloudflare_last_synced", "0") or "0")
    cf_auto = ctx["db"].get_setting("cloudflare_auto_sync", "false").lower() == "true"
    return {
        "feeds": feeds,
        "cf_count": cf_count,
        "cf_last": cf_last,
        "cf_auto": cf_auto,
    }


@ui_bp.get("/blocklists")
def blocklists():
    data = _query_blocklists()
    return render_template(
        "blocklists.html", page="blocklists", page_title="Blocklists", **data
    )


@ui_bp.get("/partials/blocklists/grid")
def partial_blocklists_grid():
    data = _query_blocklists()
    return render_template("partials/blocklists_grid.html", **data)


@ui_bp.post("/blocklists")
def create_blocklist():
    ctx = _ctx()
    name = request.form.get("name", "").strip()
    url = request.form.get("url", "").strip()
    refresh_min = max(5, int(request.form.get("refresh_minutes", "60") or "60"))
    min_score = max(0, int(request.form.get("min_score", "0") or "0"))

    if not name or not url.startswith(("http://", "https://")):
        return _render_with_toast(
            "partials/blocklists_grid.html",
            "Name and valid HTTP(S) URL are required",
            "error",
            **_query_blocklists(),
        ), 400

    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") or "custom"
    feed_id = f"custom_{slug}_{secrets.token_hex(3)}"
    with ctx["db"].sarissa_tx() as conn:
        conn.execute(
            """
            INSERT INTO blocklists(id, name, url, enabled, refresh_minutes, min_score)
            VALUES (?, ?, ?, 1, ?, ?)
            """,
            (feed_id, name, url, refresh_min, min_score),
        )
    return _render_with_toast(
        "partials/blocklists_grid.html",
        f"Added blocklist '{name}'",
        "success",
        **_query_blocklists(),
    )


@ui_bp.post("/blocklists/<feed_id>/toggle")
def toggle_blocklist(feed_id: str):
    ctx = _ctx()
    with ctx["db"].sarissa_tx() as conn:
        conn.execute(
            "UPDATE blocklists SET enabled = CASE WHEN enabled = 1 THEN 0 ELSE 1 END WHERE id = ?",
            (feed_id,),
        )
    ctx["cache"].mark_dirty()
    return _render_with_toast(
        "partials/blocklists_grid.html",
        "Blocklist updated",
        "success",
        **_query_blocklists(),
    )


@ui_bp.post("/blocklists/<feed_id>/sync")
def sync_blocklist_now(feed_id: str):
    ctx = _ctx()
    ok, msg = refresh_blocklist(
        ctx["db"], ctx["cache"], feed_id, notifier=ctx.get("notifier")
    )
    level = "success" if ok else "error"
    return _render_with_toast(
        "partials/blocklists_grid.html", msg, level, **_query_blocklists()
    )


@ui_bp.delete("/blocklists/<feed_id>")
def delete_blocklist(feed_id: str):
    ctx = _ctx()
    with ctx["db"].sarissa_tx() as conn:
        conn.execute("DELETE FROM blocklists WHERE id = ?", (feed_id,))
    ctx["cache"].mark_dirty()
    return _render_with_toast(
        "partials/blocklists_grid.html",
        "Blocklist removed",
        "success",
        **_query_blocklists(),
    )


@ui_bp.post("/blocklists/cloudflare/sync")
def sync_cloudflare_now():
    ctx = _ctx()
    ok, msg = sync_cloudflare_ips(ctx["db"], ctx["cache"])
    return _render_with_toast(
        "partials/blocklists_grid.html",
        msg,
        "success" if ok else "error",
        **_query_blocklists(),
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
        **_query_blocklists(),
    )


# ---------------------------------------------------------------------------
# 7. URL Rules & Behavioral Scenarios + Live Tester + YAML I/O
# ---------------------------------------------------------------------------


def _query_rules():
    ctx = _ctx()
    s_conn = ctx["db"].get_sarissa_conn()
    tab = request.args.get("tab", "url_rules")
    if tab not in ("url_rules", "scenarios"):
        tab = "url_rules"

    url_rules = []
    for r in s_conn.execute("SELECT * FROM url_rules ORDER BY category, id").fetchall():
        item = dict(r)
        item["patterns"] = json.loads(item["patterns_json"] or "[]")
        item["exclude_hosts"] = json.loads(item["exclude_hosts_json"] or "[]")
        url_rules.append(item)

    scenarios = [
        dict(r) for r in s_conn.execute("SELECT * FROM scenarios ORDER BY id").fetchall()
    ]
    progressive = ctx["db"].get_setting("progressive_bans", "true").lower() == "true"
    subnet_esc = (
        ctx["db"].get_setting("subnet_escalation_enabled", "false").lower() == "true"
    )
    return {
        "tab": tab,
        "url_rules": url_rules,
        "scenarios": scenarios,
        "progressive_bans": progressive,
        "subnet_escalation_enabled": subnet_esc,
    }


@ui_bp.get("/rules")
def rules():
    data = _query_rules()
    return render_template(
        "rules.html", page="rules", page_title="Rules & Scenarios", **data
    )


@ui_bp.get("/partials/rules/content")
def partial_rules_content():
    data = _query_rules()
    return render_template("partials/rules_content.html", **data)


@ui_bp.post("/rules/url")
def create_url_rule():
    ctx = _ctx()
    name = request.form.get("name", "").strip()
    category = request.form.get("category", "custom").strip() or "custom"
    target = request.form.get("target", "path").strip()
    match_type = request.form.get("match_type", "prefix").strip()
    patterns_raw = request.form.get("patterns", "").strip()
    exclude_raw = request.form.get("exclude_hosts", "").strip()
    action = request.form.get("action", "instant_ban").strip()
    ban_dur = max(60, int(request.form.get("ban_duration_sec", "86400") or "86400"))

    patterns = [p.strip() for p in patterns_raw.splitlines() if p.strip()]
    excludes = [h.strip().lower() for h in exclude_raw.split(",") if h.strip()]
    if not name or not patterns:
        return _render_with_toast(
            "partials/rules_content.html",
            "Rule name and at least one pattern are required",
            "error",
            **_query_rules(),
        ), 400
    if match_type == "regex":
        try:
            for p in patterns:
                re.compile(p)
        except re.error as exc:
            return _render_with_toast(
                "partials/rules_content.html",
                f"Invalid regex: {exc}",
                "error",
                **_query_rules(),
            ), 400

    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_") or "rule"
    rule_id = f"rule_{slug}_{secrets.token_hex(2)}"
    with ctx["db"].sarissa_tx() as conn:
        conn.execute(
            """
            INSERT INTO url_rules(
                id, name, category, target, match_type, patterns_json,
                exclude_hosts_json, action, ban_duration_sec, enabled, dry_run
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0)
            """,
            (
                rule_id,
                name,
                category,
                target,
                match_type,
                json.dumps(patterns),
                json.dumps(excludes),
                action,
                ban_dur,
            ),
        )
    ctx["cache"].mark_dirty()
    return _render_with_toast(
        "partials/rules_content.html",
        f"Created rule '{name}'",
        "success",
        **_query_rules(),
    )


@ui_bp.post("/rules/url/<rule_id>/update")
def update_url_rule(rule_id: str):
    ctx = _ctx()
    action = request.form.get("action")
    toggle = request.form.get("toggle")
    with ctx["db"].sarissa_tx() as conn:
        if toggle == "enabled":
            conn.execute(
                "UPDATE url_rules SET enabled = CASE WHEN enabled = 1 THEN 0 ELSE 1 END WHERE id = ?",
                (rule_id,),
            )
        elif toggle == "dry_run":
            conn.execute(
                "UPDATE url_rules SET dry_run = CASE WHEN dry_run = 1 THEN 0 ELSE 1 END WHERE id = ?",
                (rule_id,),
            )
        if action in ("instant_ban", "block_and_count", "log_only"):
            conn.execute(
                "UPDATE url_rules SET action = ? WHERE id = ?", (action, rule_id)
            )
    ctx["cache"].mark_dirty()
    return _render_with_toast(
        "partials/rules_content.html",
        "URL rule updated",
        "success",
        **_query_rules(),
    )


@ui_bp.delete("/rules/url/<rule_id>")
def delete_url_rule(rule_id: str):
    ctx = _ctx()
    with ctx["db"].sarissa_tx() as conn:
        conn.execute("DELETE FROM url_rules WHERE id = ?", (rule_id,))
    ctx["cache"].mark_dirty()
    return _render_with_toast(
        "partials/rules_content.html",
        "URL rule deleted",
        "success",
        **_query_rules(),
    )


@ui_bp.post("/rules/scenarios/<scenario_id>")
def update_scenario(scenario_id: str):
    ctx = _ctx()
    toggle = request.form.get("toggle")
    with ctx["db"].sarissa_tx() as conn:
        if toggle == "enabled":
            conn.execute(
                "UPDATE scenarios SET enabled = CASE WHEN enabled = 1 THEN 0 ELSE 1 END WHERE id = ?",
                (scenario_id,),
            )
        elif toggle == "dry_run":
            conn.execute(
                "UPDATE scenarios SET dry_run = CASE WHEN dry_run = 1 THEN 0 ELSE 1 END WHERE id = ?",
                (scenario_id,),
            )
        elif toggle == "ignore_static_assets":
            conn.execute(
                "UPDATE scenarios SET ignore_static_assets = CASE WHEN ignore_static_assets = 1 THEN 0 ELSE 1 END WHERE id = ?",
                (scenario_id,),
            )
        else:
            threshold = max(1, int(request.form.get("threshold", "10") or "10"))
            window_sec = max(10, int(request.form.get("window_sec", "60") or "60"))
            ban_dur = max(60, int(request.form.get("ban_duration_sec", "3600") or "3600"))
            conn.execute(
                """
                UPDATE scenarios
                SET threshold = ?, window_sec = ?, ban_duration_sec = ?
                WHERE id = ?
                """,
                (threshold, window_sec, ban_dur, scenario_id),
            )
    ctx["cache"].mark_dirty()
    data = _query_rules()
    data["tab"] = "scenarios"
    return _render_with_toast(
        "partials/rules_content.html", "Scenario updated", "success", **data
    )


@ui_bp.post("/rules/escalation")
def toggle_escalation_setting():
    ctx = _ctx()
    key = request.form.get("key", "")
    if key not in ("progressive_bans", "subnet_escalation_enabled"):
        return Response(status=400)
    cur = ctx["db"].get_setting(key, "false").lower() == "true"
    nxt = "false" if cur else "true"
    ctx["db"].set_setting(key, nxt)
    data = _query_rules()
    data["tab"] = "scenarios"
    return _render_with_toast(
        "partials/rules_content.html",
        f"Updated {key.replace('_', ' ')}",
        "success",
        **data,
    )


def _lenient_decode_pass(s: str, plus_as_space: bool = False) -> str:
    if plus_as_space:
        s = s.replace("+", " ")
    out: list[str] = []
    i = 0
    n = len(s)
    hex_chars = "0123456789abcdefABCDEF"
    while i < n:
        if s[i] == "%" and i + 2 < n and s[i + 1] in hex_chars and s[i + 2] in hex_chars:
            out.append(chr(int(s[i + 1 : i + 3], 16)))
            i += 3
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


@ui_bp.post("/partials/rules/test")
def test_url_rule_match():
    ctx = _ctx()
    host = request.form.get("host", "app.example.com").strip().lower().split(":")[0]
    raw_url = request.form.get("url", "/").strip() or "/"
    ua = request.form.get("ua", "Mozilla/5.0").strip()

    if "?" in raw_url:
        raw_path, raw_query = raw_url.split("?", 1)
    else:
        raw_path, raw_query = raw_url, ""
    if not raw_path.startswith("/"):
        raw_path = "/" + raw_path

    p1 = _lenient_decode_pass(raw_path, False)
    p2 = _lenient_decode_pass(p1, False)
    clean_p2 = posixpath.normpath(p2)
    if not clean_p2.startswith("/"):
        clean_p2 = "/" + clean_p2
    path_candidates = list(dict.fromkeys([raw_path, p1, p2, clean_p2]))

    q1 = _lenient_decode_pass(raw_query, True)
    q2 = _lenient_decode_pass(q1, True)
    query_candidates = list(dict.fromkeys([raw_query, q1, q2])) if raw_query else [""]

    combined_candidates = []
    for p in path_candidates:
        for q in query_candidates:
            combined_candidates.append(f"{p}?{q}" if q else p)

    rows = ctx["db"].get_sarissa_conn().execute(
        "SELECT * FROM url_rules WHERE enabled = 1 ORDER BY id"
    ).fetchall()
    matched_rule = None
    for r in rows:
        excludes = {h.lower().split(":")[0] for h in json.loads(r["exclude_hosts_json"] or "[]")}
        if host in excludes:
            continue
        target = r["target"]
        if target == "path":
            targets = path_candidates
        elif target == "query":
            targets = query_candidates
        elif target == "path_and_query":
            targets = combined_candidates
        elif target == "user_agent":
            targets = [ua]
        else:
            continue

        patterns = json.loads(r["patterns_json"] or "[]")
        mtype = r["match_type"]
        hit = False
        for t in targets:
            lt = t.lower()
            if mtype == "prefix" and any(lt.startswith(p.lower()) for p in patterns):
                hit = True
            elif mtype == "contains_ci" and any(p.lower() in lt for p in patterns):
                hit = True
            elif mtype == "exact" and any(t == p for p in patterns):
                hit = True
            elif mtype == "regex" and any(re.search(p, t) for p in patterns):
                hit = True
            if hit:
                break
        if hit:
            matched_rule = dict(r)
            break

    return render_template(
        "partials/rule_test_result.html",
        normalized_path=clean_p2,
        decoded_path=p2,
        decoded_query=q2,
        matched_rule=matched_rule,
    )


@ui_bp.get("/rules/export")
def export_rules_yaml():
    yaml_text = export_yaml(_ctx()["db"])
    return Response(
        yaml_text,
        status=200,
        mimetype="application/x-yaml",
        headers={"Content-Disposition": 'attachment; filename="sarissa-config.yaml"'},
    )


@ui_bp.post("/rules/import")
def import_rules_yaml():
    ctx = _ctx()
    yaml_text = ""
    if "yaml_file" in request.files and request.files["yaml_file"].filename:
        yaml_text = request.files["yaml_file"].read().decode("utf-8", errors="replace")
    else:
        yaml_text = request.form.get("yaml_text", "")
    replace = request.form.get("replace", "") in ("1", "true", "on")

    try:
        counts = import_yaml(ctx["db"], yaml_text, cache=ctx["cache"], replace=replace)
        msg = (
            f"Imported {counts['url_rules']} rules, {counts['scenarios']} scenarios, "
            f"{counts['blocklists']} feeds, {counts['allowlists']} allowlists"
        )
        level = "success"
    except Exception as exc:
        msg = f"YAML import failed: {exc}"
        level = "error"

    if request.headers.get("HX-Request"):
        return _render_with_toast(
            "partials/rules_content.html", msg, level, **_query_rules()
        )
    return redirect(url_for("ui.rules"))


# ---------------------------------------------------------------------------
# 8. Settings (Allowlists, Tokens, Retention, Notifications, Backup)
# ---------------------------------------------------------------------------


def _settings_context() -> dict[str, Any]:
    ctx = _ctx()
    db = ctx["db"]
    s_conn = db.get_sarissa_conn()
    allowlists = [
        dict(r)
        for r in s_conn.execute("SELECT * FROM allowlists ORDER BY kind, id").fetchall()
    ]
    settings = db.get_all_settings()
    logs_size = (
        os.path.getsize(db.logs_path) if os.path.exists(db.logs_path) else 0
    )
    return {
        "allowlists": allowlists,
        "s": settings,
        "logs_size": logs_size,
    }


@ui_bp.get("/settings")
def settings():
    return render_template(
        "settings.html",
        page="settings",
        page_title="Settings",
        **_settings_context(),
    )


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
            allowlists=_settings_context()["allowlists"],
        ), 400

    now = int(time.time())
    with ctx["db"].sarissa_tx() as conn:
        conn.execute(
            """
            INSERT INTO allowlists(cidr, kind, note, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(cidr) DO UPDATE SET kind = excluded.kind, note = excluded.note
            """,
            (norm, kind, note, now),
        )
    ctx["cache"].mark_dirty()
    if request.args.get("quick") == "1":
        resp = Response("", status=200)
        resp.headers.update(_toast_headers(f"Allowlisted {norm}", "success"))
        return resp
    return _render_with_toast(
        "partials/allowlists_table.html",
        f"Added {norm} to {kind}",
        "success",
        allowlists=_settings_context()["allowlists"],
    )


@ui_bp.delete("/settings/allowlists/<int:entry_id>")
def delete_allowlist(entry_id: int):
    ctx = _ctx()
    with ctx["db"].sarissa_tx() as conn:
        conn.execute("DELETE FROM allowlists WHERE id = ?", (entry_id,))
    ctx["cache"].mark_dirty()
    return _render_with_toast(
        "partials/allowlists_table.html",
        "Allowlist entry removed",
        "success",
        allowlists=_settings_context()["allowlists"],
    )


@ui_bp.post("/settings/enrollment")
def update_enrollment_settings():
    ctx = _ctx()
    db = ctx["db"]
    action = request.form.get("action", "toggle_auto")
    if action == "rotate_token":
        new_tok = "enr_" + secrets.token_hex(24)
        db.set_setting("enroll_token", new_tok)
        return redirect(url_for("ui.settings"))
    cur = db.get_setting("auto_approve_nodes", "true").lower() == "true"
    db.set_setting("auto_approve_nodes", "false" if cur else "true")
    return redirect(url_for("ui.settings"))


@ui_bp.post("/settings/retention")
def update_retention():
    ctx = _ctx()
    db = ctx["db"]
    action = request.form.get("action", "save")
    days = max(1, min(30, int(request.form.get("log_retention_days", "7") or "7")))
    db.set_setting("log_retention_days", str(days))
    if action == "prune":
        cutoff = int(time.time()) - days * 86400
        with db.logs_tx() as conn:
            conn.execute("DELETE FROM access_logs WHERE ts < ?", (cutoff,))
    return redirect(url_for("ui.settings"))


@ui_bp.post("/settings/notifications")
def update_notifications():
    ctx = _ctx()
    db = ctx["db"]
    test_channel = request.form.get("test_channel", "").strip()

    updates = {
        "notify_on_ban": "true" if request.form.get("notify_on_ban") else "false",
        "notify_on_node_offline": "true" if request.form.get("notify_on_node_offline") else "false",
        "notify_on_feed_error": "true" if request.form.get("notify_on_feed_error") else "false",
        "smtp_host": request.form.get("smtp_host", "").strip(),
        "smtp_port": request.form.get("smtp_port", "587").strip() or "587",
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
    return redirect(url_for("ui.settings"))


@ui_bp.get("/settings/backup/db")
def download_db_backup():
    db = _ctx()["db"]
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    src = db.get_sarissa_conn()
    import sqlite3

    dst = sqlite3.connect(tmp.name)
    src.backup(dst)
    dst.close()
    resp = send_file(
        tmp.name,
        as_attachment=True,
        download_name="sarissa-backup.db",
        mimetype="application/x-sqlite3",
    )

    @resp.call_on_close
    def _cleanup():
        try:
            os.remove(tmp.name)
        except OSError:
            pass

    return resp
