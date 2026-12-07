"""CrowdSec-style Web Console UI blueprint and HTMX partial routes."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress
import json
import os
import posixpath
import re
import secrets
import time
from typing import Any
from urllib.parse import urlparse

from flask import (
    Blueprint,
    Response,
    current_app,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)
from sqlalchemy import BigInteger, case, cast, delete, func, or_, select, text, update
from sqlalchemy.exc import IntegrityError

from .engine import host_matches_patterns
from .mgmt_api import ALL_API_SCOPES, create_api_token, serialize_api_token
from .node_config import (
    VALID_BLOCK_MODES,
    compute_config_etag,
    dump_node_config_json,
    get_fleet_engine_config,
    normalize_node_config,
    parse_lines_field,
    parse_node_config_json,
    resolve_effective_node_config,
    set_fleet_engine_config,
)
from .rule_catalog import (
    classify_scenario,
    classify_url_rule,
    get_builtin_catalog,
    reset_scenario_to_default,
    reset_url_rule_to_default,
)
from .models import (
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
    Setting,
    URLRule,
)
from .feeds import (
    CF_AUTO_NOTE,
    VALID_FEED_FORMATS,
    VALID_FEED_KINDS,
    _url_origin,
    compute_feed_hits_24h,
    lookup_ip_in_blocklists,
    parse_auth_header,
    parse_geo_tokens,
    preview_feed_impact,
    refresh_blocklist,
    sync_cloudflare_ips,
)
from .yaml_io import (
    DEFAULT_POW_EXEMPT_PATHS,
    HEADER_NAME_RE,
    VALID_BLOCKLIST_ACTIONS,
    VALID_HTTP_METHODS,
    VALID_MATCH_TYPES,
    VALID_RULE_ACTIONS,
    VALID_SCENARIO_ACTIONS,
    VALID_SCENARIO_GROUP_BYS,
    VALID_SCENARIO_KINDS,
    VALID_SCENARIO_METRICS,
    VALID_TARGETS,
    _validate_and_normalize_match_dict,
    default_catalog_path,
    default_presets_dir,
    dump_blocklist_yaml,
    dump_pow_policy_yaml,
    dump_scenario_yaml,
    dump_url_rule_yaml,
    export_blocklists_yaml,
    export_pow_yaml,
    export_rules_yaml as dump_rules_only_yaml,
    export_yaml,
    import_yaml,
    install_catalog_feed,
    install_preset_pack,
    list_blocklist_catalog,
    list_preset_packs,
    normalize_asns,
    normalize_cidrs,
    normalize_country_codes,
    upsert_blocklist_from_yaml,
    upsert_pow_policy_from_yaml,
    upsert_scenario_from_yaml,
    upsert_url_rule_from_yaml,
    validate_content_length_pattern,
    validate_re2_regex,
    validate_yaml_diff,
)

ui_bp = Blueprint("ui", __name__)

RANGE_SECONDS = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}
_REF_ID_RE = re.compile(r"^fw-[0-9a-fA-F]{4,16}$")


def _parse_int(
    raw: Any,
    default: int,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    """Safely parse an integer from query/form/setting input with optional clamping."""
    try:
        val = int(raw) if raw not in (None, "") else default
    except (TypeError, ValueError):
        val = default
    if min_val is not None and val < min_val:
        val = min_val
    if max_val is not None and val > max_val:
        val = max_val
    return val


def _normalize_host(raw: str) -> str:
    """Normalize Host header to lowercase hostname without port (IPv4 and bracketed IPv6 safe)."""
    h = (raw or "").strip().lower()
    if not h:
        return ""
    if h.startswith("["):
        end = h.find("]")
        if end != -1:
            return h[1:end]
        return h.strip("[]")
    if h.count(":") == 1:
        return h.split(":", 1)[0]
    return h


def _ctx() -> dict[str, Any]:
    return current_app.extensions["fairway"]


def _toast_headers(message: str, level: str = "success") -> dict[str, str]:
    return {
        "HX-Trigger": json.dumps({"showToast": {"message": message, "level": level}})
    }


def _render_with_toast(template: str, message: str, level: str = "success", **kwargs):
    resp = make_response(render_template(template, **kwargs))
    resp.headers.update(_toast_headers(message, level))
    return resp


_YAML_LINE_RE = re.compile(r"\bline\s+(\d+)(?:,\s*column\s+(\d+))?", re.IGNORECASE)


def _yaml_error_location(exc: Any) -> tuple[int | None, int | None]:
    """Extract 1-based (line, column) from PyYAML marks or error text when present."""
    mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
    if mark is not None:
        return int(getattr(mark, "line", 0)) + 1, int(getattr(mark, "column", 0)) + 1
    m = _YAML_LINE_RE.search(str(exc))
    if m:
        line = int(m.group(1))
        col = int(m.group(2)) if m.group(2) else 1
        return (line if line >= 1 else None), (col if col >= 1 else 1)
    return None, None


def _render_yaml_error(
    exc: Any,
    *,
    err_msg: str | None = None,
    toast_prefix: str | None = None,
    retarget: str | None = None,
):
    text = str(exc) if err_msg is None else err_msg
    line, col = _yaml_error_location(exc)
    resp = make_response(
        render_template(
            "partials/yaml_validate_result.html",
            ok=False,
            error=text,
            error_line=line,
            error_col=col,
        ),
        400,
    )
    if retarget:
        resp.headers["HX-Retarget"] = retarget
        resp.headers["HX-Reswap"] = "innerHTML"
    if toast_prefix is not None:
        resp.headers.update(_toast_headers(f"{toast_prefix}{text}", "error"))
    return resp


PAGINATION_PER_PAGE_OPTIONS = (25, 50, 100, 200)


def _parse_pagination(src: Any, default_per_page: int = 50) -> tuple[int, int]:
    """Parse ``(page, per_page)`` from request args/form using allowed page sizes."""
    page = _parse_int(src.get("p"), 1, min_val=1)
    per_page = _parse_int(src.get("per_page"), default_per_page)
    if per_page not in PAGINATION_PER_PAGE_OPTIONS:
        per_page = default_per_page
    return page, per_page


def _build_pagination(
    *,
    page: int,
    per_page: int,
    total: int | None = None,
    items_count: int = 0,
    has_next: bool | None = None,
    default_per_page: int = 50,
) -> dict[str, Any]:
    """Build template pagination metadata for exact-count or lookahead views."""
    if total is not None:
        total_pages = max(1, (total + per_page - 1) // per_page)
        page = max(1, min(page, total_pages))
        offset = (page - 1) * per_page
        has_prev = page > 1
        has_next = page < total_pages
        if total_pages <= 7:
            pages: list[int | None] = list(range(1, total_pages + 1))
        else:
            window = {1, total_pages}
            for n in range(max(1, page - 1), min(total_pages, page + 1) + 1):
                window.add(n)
            if page <= 3:
                window.update({2, 3, 4})
            if page >= total_pages - 2:
                window.update({total_pages - 3, total_pages - 2, total_pages - 1})
            sorted_nums = sorted(window)
            pages = []
            for prev_n, curr_n in zip([0, *sorted_nums], sorted_nums):
                if prev_n and curr_n - prev_n == 2:
                    pages.append(prev_n + 1)
                elif prev_n and curr_n - prev_n > 2:
                    pages.append(None)
                pages.append(curr_n)
    else:
        total_pages = None
        page = max(1, page)
        offset = (page - 1) * per_page
        has_prev = page > 1
        has_next = bool(has_next)
        pages = []

    start = offset + 1 if items_count > 0 else 0
    end = offset + items_count
    return {
        "page": page,
        "per_page": per_page,
        "default_per_page": default_per_page,
        "total": total,
        "total_pages": total_pages,
        "has_prev": has_prev,
        "has_next": has_next,
        "prev_page": page - 1 if has_prev else 1,
        "next_page": page + 1 if has_next else page,
        "start": start,
        "end": end,
        "items_count": items_count,
        "pages": pages,
        "exact": total is not None,
    }


def _paginate_list(
    items: list[Any], src: Any, *, default_per_page: int = 25
) -> tuple[list[Any], dict[str, Any]]:
    """Slice an in-memory filtered list and return ``(page_items, pg)``."""
    page, per_page = _parse_pagination(src, default_per_page=default_per_page)
    total = len(items)
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(page, total_pages))
    offset = (page - 1) * per_page
    slice_items = items[offset : offset + per_page]
    pg = _build_pagination(
        page=page,
        per_page=per_page,
        total=total,
        items_count=len(slice_items),
        default_per_page=default_per_page,
    )
    return slice_items, pg


def _replace_url_headers(
    endpoint: str,
    params: dict[str, Any],
    pg: dict[str, Any],
    *,
    defaults: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Build ``HX-Replace-Url`` header for a parent view, omitting empty/default params."""
    clean: dict[str, Any] = {}
    default_map = defaults or {}
    for k, v in params.items():
        if v is None or v == "" or v is False:
            continue
        if k in default_map and v == default_map[k]:
            continue
        clean[k] = v
    if pg["page"] > 1:
        clean["p"] = pg["page"]
    if pg["per_page"] != pg["default_per_page"]:
        clean["per_page"] = pg["per_page"]
    return {"HX-Replace-Url": url_for(endpoint, **clean)}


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


@ui_bp.app_template_filter("fmt_dur")
def fmt_dur(sec: int | None) -> str:
    s = int(sec or 0)
    if s <= 0:
        return "Perm"
    if s >= 86400:
        d, rem = divmod(s, 86400)
        h = rem // 3600
        return f"{d}d {h}h" if h else f"{d}d"
    if s >= 3600:
        h, rem = divmod(s, 3600)
        m = rem // 60
        return f"{h}h {m}m" if m else f"{h}h"
    if s >= 60:
        m, rem = divmod(s, 60)
        return f"{m}m {rem}s" if rem else f"{m}m"
    return f"{s}s"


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


_HUMAN_ACTION_LABELS: dict[str, str] = {
    # URL Rule & Scenario enforcement actions
    "instant_ban": "Instant Ban",
    "block_and_count": "Block & Ban",
    "block": "Block",
    "challenge": "PoW Challenge",
    "ban": "Ban",
    "allow": "Allow",
    "log_only": "Log Only",
    # Access Log outcomes
    "blocked": "Blocked",
    "allowed": "Allowed",
    "challenge_issued": "Challenge Sent",
    "challenge_passed": "Challenge Passed",
    "challenge_failed": "Challenge Failed",
    "rule_allow": "Allowed by Rule",
    "dry_run_rule": "Dry-Run Match",
    "trusted_proxy": "Trusted Proxy",
}


@ui_bp.app_template_filter("human_action")
def human_action(action: str | None) -> str:
    raw = (action or "").strip()
    if not raw:
        return "Unknown"
    mapped = _HUMAN_ACTION_LABELS.get(raw.lower())
    if mapped:
        return mapped
    return raw.replace("_", " ").title()


# ---------------------------------------------------------------------------
# Global Quick Search
# ---------------------------------------------------------------------------


def _model_dict(obj: Any) -> dict[str, Any]:
    """Convert a SQLAlchemy ORM instance into a plain dict of column attributes."""
    return {col.key: getattr(obj, col.key) for col in obj.__table__.columns}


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
        top_ips = [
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
                .limit(6)
            ).mappings().all()
        ]
        host_expr = func.coalesce(func.nullif(AccessLog.host, ""), "(no host)")
        total_col = func.count().label("total")
        top_hosts = [
            dict(r)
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
        rule_hits_col = func.count().label("hits")
        top_firing_rules_raw = l_session.execute(
            select(AccessLog.rule_id, rule_hits_col)
            .where(AccessLog.ts >= since, AccessLog.rule_id != "")
            .group_by(AccessLog.rule_id)
            .order_by(rule_hits_col.desc())
            .limit(6)
        ).mappings().all()

    total_reqs = int((log_stats["total"] if log_stats else 0) or 0)
    blocked_reqs = int((log_stats["blocked"] if log_stats else 0) or 0)
    challenged_reqs = int((log_stats["challenged"] if log_stats else 0) or 0)
    challenged_passed = int((log_stats["challenged_passed"] if log_stats else 0) or 0)
    block_rate = round((blocked_reqs / total_reqs) * 100, 1) if total_reqs > 0 else 0.0

    # Nodes online ratio + actionable fleet health (using live heartbeat overlay)
    overlay = ctx["heartbeats"].get_overlay()
    fleet_engine_cfg = get_fleet_engine_config(db)
    active_nodes = 0
    online_nodes = 0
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
        ls = int(nr["last_seen"])
        synced_cfg_etag = str(nr.get("synced_config_etag") or "")
        if nr["id"] in overlay:
            ls = max(ls, overlay[nr["id"]]["last_seen"])
            if overlay[nr["id"]].get("synced_config_etag"):
                synced_cfg_etag = str(overlay[nr["id"]]["synced_config_etag"])
        if ls > 0 and (now - ls) < 60:
            online_nodes += 1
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
        "blocked_reqs": blocked_reqs,
        "challenged_reqs": challenged_reqs,
        "challenged_passed": challenged_passed,
        "block_rate": block_rate,
        "online_nodes": online_nodes,
        "active_nodes": active_nodes,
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

    log_bucket = cast((AccessLog.ts - start) / step, BigInteger)
    with db.logs_session() as l_session:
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
                total_series[idx] = int(r["total"] or 0)
                blocked_series[idx] = int(r["blocked"] or 0)
                challenged_series[idx] = int(r["challenged"] or 0)

    alert_bucket = cast((Alert.created_at - start) / step, BigInteger)
    with db.fairway_session() as s_session:
        for r in s_session.execute(
            select(alert_bucket.label("b"), func.count().label("cnt"))
            .where(Alert.created_at >= start)
            .group_by(alert_bucket)
        ).mappings().all():
            idx = int(r["b"])
            if 0 <= idx < buckets:
                alert_series[idx] = int(r["cnt"] or 0)

    return jsonify(
        {
            "labels": labels,
            "total": total_series,
            "blocked": blocked_series,
            "challenged": challenged_series,
            "alerts": alert_series,
        }
    )


# ---------------------------------------------------------------------------
# 2. Alerts Feed & Slide-Over Inspector
# ---------------------------------------------------------------------------


def _query_alerts():
    db = _ctx()["db"]
    q = request.args.get("q", "").strip()
    node = request.args.get("node", "").strip()
    range_key = request.args.get("range", "24h")
    active_only = request.args.get("active_only", "") in ("1", "true", "on")
    page_num, per_page = _parse_pagination(request.args, default_per_page=50)
    now = int(time.time())

    conditions = []
    if range_key in RANGE_SECONDS:
        conditions.append(Alert.created_at >= now - RANGE_SECONDS[range_key])
    if node:
        conditions.append(Alert.node_name == node)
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
    has_filters = bool(q or node or range_key != "24h" or active_only)

    return {
        "alerts": alerts,
        "alerts_count": len(alerts),
        "has_more": pg["has_next"],
        "pg": pg,
        "has_filters": has_filters,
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


def _resolve_scenario_links(
    session, raw_ids: list[str]
) -> dict[str, tuple[str | None, str]]:
    """Map scenario / rule / policy identifiers to (target_url, tooltip) pairs."""
    unique_ids = sorted({str(x).strip() for x in raw_ids if x and str(x).strip()})
    if not unique_ids:
        return {}

    scenarios_by_id = {
        r["id"]: r["name"]
        for r in session.execute(
            select(Scenario.id, Scenario.name).where(Scenario.id.in_(unique_ids))
        ).mappings().all()
    }
    rules_by_id = {
        r["id"]: r["name"]
        for r in session.execute(
            select(URLRule.id, URLRule.name).where(URLRule.id.in_(unique_ids))
        ).mappings().all()
    }
    policies_by_id = {
        r["id"]: r["name"]
        for r in session.execute(
            select(PowPolicy.id, PowPolicy.name).where(PowPolicy.id.in_(unique_ids))
        ).mappings().all()
    }

    resolved: dict[str, tuple[str | None, str]] = {}
    for sid in unique_ids:
        if sid in scenarios_by_id:
            resolved[sid] = (
                url_for("ui.rules", tab="scenarios", q=sid),
                f"View behavioral scenario: {scenarios_by_id[sid]}",
            )
        elif sid in rules_by_id:
            resolved[sid] = (
                url_for("ui.rules", tab="url_rules", q=sid),
                f"View URL rule: {rules_by_id[sid]}",
            )
        elif sid in policies_by_id:
            resolved[sid] = (
                url_for("ui.compute_challenge"),
                f"View Compute Challenge policy: {policies_by_id[sid]}",
            )
        elif sid == "subnet_escalation":
            resolved[sid] = (
                url_for("ui.rules", tab="scenarios"),
                "View Subnet Escalation settings",
            )
        elif sid in ("decision_ban", "local_ban"):
            resolved[sid] = (
                url_for("ui.decisions", action="ban"),
                "View active ban decisions",
            )
        elif sid == "decision_challenge":
            resolved[sid] = (
                url_for("ui.decisions", action="challenge"),
                "View active challenge decisions",
            )
        elif sid in ("pow_verify", "caddyfile_challenge"):
            resolved[sid] = (
                url_for("ui.compute_challenge"),
                "View Compute Challenge settings",
            )
        elif sid.startswith(("rule_", "preset_")):
            resolved[sid] = (
                url_for("ui.rules", tab="url_rules", q=sid),
                "View in URL & Header Rules",
            )
        elif sid not in ("manual_ban", "manual_challenge"):
            resolved[sid] = (
                url_for("ui.rules", tab="scenarios", q=sid),
                "View in Behavioral Scenarios",
            )
        else:
            resolved[sid] = (None, "")
    return resolved


def _resolve_node_link(session, node_name: str, node_id: str = "") -> str | None:
    """Return a deep-link to Security Engines filtered to (and inspecting) the matching engine."""
    clean_name = (node_name or "").strip()
    clean_id = (node_id or "").strip()
    node_obj = None
    if clean_id:
        node_obj = session.get(Node, clean_id)
    if node_obj is None and clean_name:
        node_obj = session.scalar(select(Node).where(Node.name == clean_name))
    if node_obj is not None:
        return url_for("ui.node_detail", node_id=node_obj.id)
    if clean_name:
        return url_for("ui.nodes", q=clean_name)
    return None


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
# 3. Active Decisions
# ---------------------------------------------------------------------------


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
        or (tab == "active" and (source_filter != "all" or action_filter != "all"))
        or (tab == "blocklists" and feed_filter)
    )

    return {
        "tab": tab,
        "source_filter": source_filter,
        "action_filter": action_filter,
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
    else:
        params["feed"] = data["feed_filter"]
    return _replace_url_headers(
        "ui.decisions",
        params,
        data["pg"],
        defaults={"tab": "active", "source": "all", "action": "all"},
    )


@ui_bp.get("/decisions")
def decisions():
    data = _query_decisions()
    return render_template(
        "decisions.html",
        page="decisions",
        page_title="Active Decisions",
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

    verb = "Compute challenged" if decision_action == "challenge" else "Banned"
    is_shadowed = (
        cache.is_allowlisted(target)
        if scope == "ip"
        else cache.subnet_overlaps_allowlist(net)
    )
    toast_level = "warning" if is_shadowed else "success"
    if is_quick:
        msg = (
            f"{verb} {target} ({fmt_dur(duration_sec)}) — shadowed by Allowlist"
            if is_shadowed
            else f"{verb} {target} ({fmt_dur(duration_sec)})"
        )
        resp = Response("", status=200)
        resp.headers.update(_toast_headers(msg, toast_level))
        return resp
    if request.headers.get("HX-Request"):
        msg = (
            f"{verb} {target} — shadowed by Allowlist"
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
        if op == "revoke":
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
            msg = f"Updated TTL for {affected} {'decision' if affected == 1 else 'decisions'} ({fmt_dur(duration_sec)})"
        else:
            res = session.execute(
                update(Decision)
                .where(Decision.id.in_(dec_ids))
                .values(action=op, expires_at=expires_at)
            )
            affected = int(res.rowcount or 0)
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
        session.execute(
            delete(Decision).where(or_(Decision.target == target, Decision.target == raw_ip))
        )
    ctx["cache"].mark_decisions_dirty()
    resp = Response("", status=200)
    resp.headers.update(_toast_headers(f"Unbanned {target}", "success"))
    return resp


# ---------------------------------------------------------------------------
# 4. Access Logs Explorer
# ---------------------------------------------------------------------------


def _query_logs(*, include_hosts: bool = True):
    db = _ctx()["db"]

    q = request.args.get("q", "").strip()
    host = request.args.get("host", "").strip()
    node = request.args.get("node", "").strip()
    status_grp = request.args.get("status", "all")
    action = request.args.get("action", "all")
    live = request.args.get("live", "") in ("1", "true", "on")
    page_num, per_page = _parse_pagination(request.args, default_per_page=50)
    offset = (page_num - 1) * per_page

    stmt = select(AccessLog)
    if q:
        if _REF_ID_RE.match(q):
            stmt = stmt.where(AccessLog.ref_id == q.lower())
        else:
            exact_ip = None
            try:
                exact_ip = str(ipaddress.ip_address(q))
            except ValueError:
                pass
            if exact_ip is not None:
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

    with db.logs_session() as l_session:
        log_objs = l_session.scalars(
            stmt.order_by(AccessLog.ts.desc(), AccessLog.id.desc())
            .limit(per_page + 1)
            .offset(offset)
        ).all()
        has_more = len(log_objs) > per_page
        logs = [_model_dict(r) for r in log_objs[:per_page]]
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
                detail = f"{detail} — {reason_txt}"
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
    has_filters = bool(q or host or node or status_grp != "all" or action != "all")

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
        "q": q,
        "selected_host": host,
        "selected_node": node,
        "status_grp": status_grp,
        "selected_action": action,
        "live": live,
    }


@ui_bp.get("/logs")
def logs():
    data = _query_logs(include_hosts=True)
    return render_template(
        "logs.html",
        page="logs",
        page_title="Access Logs",
        page_subtitle="Real-time edge request stream with plain-English block diagnosis and one-click noise tuning.",
        **data,
    )


@ui_bp.get("/partials/logs/table")
def partial_logs_table():
    data = _query_logs(include_hosts=False)
    resp = make_response(render_template("partials/logs_table.html", **data))
    resp.headers.update(
        _replace_url_headers(
            "ui.logs",
            {
                "q": data["q"],
                "host": data["selected_host"],
                "node": data["selected_node"],
                "status": data["status_grp"],
                "action": data["selected_action"],
                "live": "1" if data["live"] else "",
            },
            data["pg"],
            defaults={"status": "all", "action": "all"},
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
) -> dict[str, Any]:
    item = dict(row)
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

    if not item["synced_etag"]:
        item["sync_state"] = "initial"
    elif fleet_etag and item["synced_etag"] == fleet_etag:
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
    now = int(time.time())
    since_24h = now - 86400

    health_filter = (
        request.args.get("health") or request.form.get("health") or ""
    ).strip().lower()
    if health_filter not in ("online", "stale", "offline", "pending", "revoked"):
        health_filter = ""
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
        )
        counts[item["health"]] += 1
        if item["status"] == "active":
            active_total += 1
            if item["sync_state"] == "synced":
                synced_active += 1
        all_nodes.append(item)

    nodes = []
    for item in all_nodes:
        if health_filter and item["health"] != health_filter:
            continue
        if q_low:
            hay = " ".join(
                [
                    item["name"],
                    item["id"],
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
        "active_total": active_total,
        "synced_active": synced_active,
        "health_filter": health_filter,
        "q": q,
        "enroll_token": enroll_token,
        "auto_approve": auto_approve,
        "fleet_etag": fleet_etag,
    }


def _nodes_replace_url(data: dict[str, Any]) -> dict[str, str]:
    return _replace_url_headers(
        "ui.nodes",
        {"health": data["health_filter"], "q": data["q"]},
        data["pg"],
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
        page_title="Security Engines",
        page_subtitle="Connected Caddy edge nodes, sync freshness, and per-engine bypass & logging overrides.",
        **data,
    )


@ui_bp.get("/partials/nodes/table")
def partial_nodes_table():
    data = _query_nodes()
    resp = make_response(render_template("partials/nodes_table.html", **data))
    resp.headers.update(_nodes_replace_url(data))
    return resp


def _parse_engine_config_form(form, *, is_fleet: bool = False) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "dry_run": form.get("dry_run", "").strip(),
        "block_mode": form.get("block_mode", "").strip(),
        "block_status": form.get("block_status", "").strip(),
        "log_static_assets": form.get("log_static_assets", "").strip(),
        "sync_interval_sec": form.get("sync_interval_sec", "").strip(),
        "flush_interval_sec": form.get("flush_interval_sec", "").strip(),
        "event_batch_max": form.get("event_batch_max", "").strip(),
        "bypass_paths": parse_lines_field(form.get("bypass_paths", "")),
        "ignore_log_paths": parse_lines_field(form.get("ignore_log_paths", "")),
        "bypass_hosts": parse_lines_field(form.get("bypass_hosts", "")),
    }
    raw_sample = form.get("allow_log_sample_rate", "").strip()
    if raw_sample != "":
        try:
            pct = float(raw_sample)
        except ValueError as exc:
            raise ValueError("Allow log sample rate must be a number between 0 and 100") from exc
        if pct < 0 or pct > 100:
            raise ValueError("Allow log sample rate must be between 0 and 100%")
        raw["allow_log_sample_rate"] = round(pct / 100.0, 4)
    if not is_fleet and form.get("replace_fleet_lists") in ("1", "true", "on", "yes"):
        raw["replace_fleet_lists"] = True
    return normalize_node_config(raw, is_fleet=is_fleet)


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
    )

    node_match = or_(AccessLog.node_id == node["id"], AccessLog.node_name == node["name"])
    hour_floor = (now // 3600) * 3600
    start_hour = hour_floor - 23 * 3600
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
    try:
        clean_cfg = _parse_engine_config_form(request.form, is_fleet=False)
    except ValueError as exc:
        return redirect(url_for("ui.node_detail", node_id=node_id, tab="config", error=str(exc)))

    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            update(Node)
            .where(Node.id == node_id)
            .values(
                description=description,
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
        "API key invalidated — node will re-enroll on next sync",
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


# ---------------------------------------------------------------------------
# 6. Blocklists Hub
# ---------------------------------------------------------------------------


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
            f"Added '{data['name']}' — {sync_msg}"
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
    action_changed = data["action"] != (existing["action"] or "ban")
    try:
        with ctx["db"].fairway_tx() as session:
            values: dict[str, Any] = {
                "name": data["name"],
                "kind": data["kind"],
                "url": data["url"],
                "format": data["format"],
                "auth_header": data["auth_header"],
                "action": data["action"],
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
            f"Updated '{data['name']}' — {sync_msg}"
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

    result = preview_feed_impact(
        ctx["db"],
        ctx["cache"],
        kind=kind,
        url=url,
        fmt=fmt,
        min_score=min_score,
        auth_header=auth_header,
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
                f"Installed '{feed_name}' — {sync_msg}"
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
# 7. URL Rules & Behavioral Scenarios + Live Tester + YAML I/O
# ---------------------------------------------------------------------------


def _parse_token_list(raw: str, *, lower: bool = False, upper: bool = False) -> list[str]:
    tokens: list[str] = []
    seen: set[str] = set()
    for part in re.split(r"[,\n\r]+", raw or ""):
        tok = part.strip()
        if not tok:
            continue
        if lower:
            tok = tok.lower()
        elif upper:
            tok = tok.upper()
        if tok not in seen:
            seen.add(tok)
            tokens.append(tok)
    return tokens


def _validate_url_rule_form(form, *, existing_expires_at: int = 0) -> tuple[dict[str, Any] | None, str | None]:
    name = form.get("name", "").strip()
    category = form.get("category", "custom").strip() or "custom"
    target = form.get("target", "path").strip()
    header_name = (
        form.get("header_name", "").strip()
        if target in ("header", "cookie")
        else ""
    )
    match_type = form.get("match_type", "prefix").strip()
    negate = 1 if form.get("negate", "") in ("1", "true", "on") else 0
    patterns = [p.strip() for p in form.get("patterns", "").splitlines() if p.strip()]
    methods = _parse_token_list(form.get("methods", ""), upper=True)
    # Also accept checkbox multi-values if submitted as method_opt
    for m in form.getlist("method_opt"):
        mu = m.strip().upper()
        if mu and mu not in methods:
            methods.append(mu)
    include_hosts = _parse_token_list(form.get("include_hosts", ""), lower=True)
    exclude_hosts = _parse_token_list(form.get("exclude_hosts", ""), lower=True)
    include_paths = _parse_token_list(form.get("include_paths", ""))
    exclude_paths = _parse_token_list(form.get("exclude_paths", ""))
    action = form.get("action", "instant_ban").strip()
    dry_run = 1 if form.get("dry_run", "") in ("1", "true", "on") else 0

    try:
        include_countries = normalize_country_codes(
            _parse_token_list(form.get("include_countries", ""), upper=True),
            ctx="Include Countries",
        )
        exclude_countries = normalize_country_codes(
            _parse_token_list(form.get("exclude_countries", ""), upper=True),
            ctx="Exclude Countries",
        )
        include_asns = normalize_asns(
            _parse_token_list(form.get("include_asns", ""), upper=True),
            ctx="Include ASNs",
        )
        exclude_asns = normalize_asns(
            _parse_token_list(form.get("exclude_asns", ""), upper=True),
            ctx="Exclude ASNs",
        )
        include_cidrs = normalize_cidrs(
            _parse_token_list(form.get("include_cidrs", "")),
            ctx="Include CIDRs",
        )
        exclude_cidrs = normalize_cidrs(
            _parse_token_list(form.get("exclude_cidrs", "")),
            ctx="Exclude CIDRs",
        )
    except ValueError as exc:
        return None, str(exc)

    try:
        count_threshold = max(1, int(form.get("count_threshold", "3") or "3"))
        count_window_sec = max(10, int(form.get("count_window_sec", "300") or "300"))
        ban_duration_sec = max(60, int(form.get("ban_duration_sec", "86400") or "86400"))
        challenge_difficulty = int(form.get("challenge_difficulty", "0") or "0")
        block_status = int(form.get("block_status", "0") or "0")
        rate_limit_requests = max(0, int(form.get("rate_limit_requests", "0") or "0"))
        rate_limit_window_sec = max(0, int(form.get("rate_limit_window_sec", "0") or "0"))
    except ValueError:
        return None, "Numeric fields (threshold, window, status, rate limit, difficulty, ban duration) must be integers"

    expires_in_raw = (form.get("expires_in_sec", "") or "").strip()
    expires_at_raw = (form.get("expires_at", "") or "").strip()
    expires_at = existing_expires_at
    if expires_in_raw == "keep":
        expires_at = existing_expires_at
    elif expires_in_raw == "0":
        expires_at = 0
    elif expires_in_raw:
        try:
            dur = int(expires_in_raw)
        except ValueError:
            return None, "Expiration duration must be an integer"
        expires_at = (int(time.time()) + dur) if dur > 0 else 0
    elif expires_at_raw:
        try:
            expires_at = max(0, int(expires_at_raw))
        except ValueError:
            return None, "expires_at must be a Unix timestamp integer"

    if challenge_difficulty < 0 or challenge_difficulty > 8:
        return None, "Challenge difficulty must be between 0 (default) and 8"
    if block_status != 0 and (block_status < 400 or block_status > 599):
        return None, "Block status must be 0 (global default) or between 400 and 599"
    if (rate_limit_requests > 0 and rate_limit_window_sec < 1) or (
        rate_limit_window_sec > 0 and rate_limit_requests < 1
    ):
        return None, "Edge rate limit requires both requests >= 1 and window >= 1s (or both 0)"

    if not name:
        return None, "Rule name is required"
    if match_type != "missing" and not patterns:
        return None, "At least one pattern is required (unless match type is 'missing')"
    if target not in VALID_TARGETS:
        return None, f"Invalid target: {target}"
    if target == "header" and (not header_name or not HEADER_NAME_RE.match(header_name)):
        return None, "Header target requires a valid HTTP header name (e.g. Referer)"
    if target == "cookie" and header_name and not HEADER_NAME_RE.match(header_name):
        return None, "Cookie name contains invalid characters"
    if match_type not in VALID_MATCH_TYPES:
        return None, f"Invalid match type: {match_type}"
    if action not in VALID_RULE_ACTIONS:
        return None, f"Invalid action: {action}"
    for m in methods:
        if m not in VALID_HTTP_METHODS:
            return None, f"Unsupported HTTP method: {m}"
    if match_type == "regex":
        try:
            for p in patterns:
                validate_re2_regex(p)
        except (re.error, ValueError) as exc:
            return None, f"Invalid regex: {exc}"
    if target == "content_length" and match_type != "missing":
        try:
            patterns = [validate_content_length_pattern(p) for p in patterns]
        except ValueError as exc:
            return None, str(exc)

    return {
        "name": name,
        "category": category,
        "target": target,
        "header_name": header_name,
        "match_type": match_type,
        "negate": negate,
        "patterns": patterns,
        "methods": methods,
        "include_hosts": include_hosts,
        "exclude_hosts": exclude_hosts,
        "include_paths": include_paths,
        "exclude_paths": exclude_paths,
        "include_countries": include_countries,
        "exclude_countries": exclude_countries,
        "include_asns": include_asns,
        "exclude_asns": exclude_asns,
        "include_cidrs": include_cidrs,
        "exclude_cidrs": exclude_cidrs,
        "action": action,
        "block_status": block_status,
        "challenge_difficulty": challenge_difficulty,
        "rate_limit_requests": rate_limit_requests,
        "rate_limit_window_sec": rate_limit_window_sec,
        "count_threshold": count_threshold,
        "count_window_sec": count_window_sec,
        "ban_duration_sec": ban_duration_sec,
        "expires_at": expires_at,
        "dry_run": dry_run,
    }, None


def _parse_status_tokens(raw: str) -> list[int | str]:
    tokens: list[int | str] = []
    for tok in _parse_token_list(raw):
        if tok.isdigit():
            tokens.append(int(tok))
        else:
            tokens.append(tok)
    return tokens


def _validate_scenario_form(
    form, *, existing_expires_at: int = 0
) -> tuple[dict[str, Any] | None, str | None]:
    name = form.get("name", "").strip()
    category = (form.get("category", "behavioral") or "behavioral").strip() or "behavioral"
    kind = form.get("kind", "404_probing").strip()
    group_by = (form.get("group_by", "ip") or "ip").strip().lower()
    metric = (form.get("metric", "") or "").strip().lower()
    action = (form.get("action", "ban") or "ban").strip().lower()
    if not name:
        return None, "Scenario name is required"
    if kind not in VALID_SCENARIO_KINDS:
        return None, f"Invalid scenario kind: {kind}"
    if group_by not in VALID_SCENARIO_GROUP_BYS:
        return None, f"Invalid group_by: {group_by}"
    if action not in VALID_SCENARIO_ACTIONS:
        return None, f"Invalid scenario action: {action}"
    try:
        threshold = max(1, int(form.get("threshold", "10") or "10"))
        window_sec = max(10, int(form.get("window_sec", "60") or "60"))
        ban_duration_sec = max(60, int(form.get("ban_duration_sec", "14400") or "14400"))
        challenge_difficulty = int(form.get("challenge_difficulty", "0") or "0")
        cooldown_sec = max(0, int(form.get("cooldown_sec", "0") or "0"))
    except ValueError:
        return None, "Threshold, window, difficulty, cooldown, and ban duration must be integers"

    if challenge_difficulty < 0 or challenge_difficulty > 8:
        return None, "Challenge difficulty must be between 0 (default) and 8"

    distinct_paths = 1 if form.get("distinct_paths", "") in ("1", "true", "on") else 0
    if not metric:
        metric = "distinct_paths" if distinct_paths else "count"
    if metric not in VALID_SCENARIO_METRICS:
        return None, f"Invalid scenario metric: {metric}"
    if metric == "distinct_paths":
        distinct_paths = 1
    elif metric != "count":
        distinct_paths = 0

    ignore_static_assets = 1 if form.get("ignore_static_assets", "") in ("1", "true", "on") else 0
    dry_run = 1 if form.get("dry_run", "") in ("1", "true", "on") else 0

    methods = _parse_token_list(form.get("methods", ""), upper=True)
    for m in methods:
        if m not in VALID_HTTP_METHODS:
            return None, f"Invalid HTTP method: {m}"

    include_hosts = _parse_token_list(form.get("include_hosts", ""), lower=True)
    exclude_hosts = _parse_token_list(form.get("exclude_hosts", ""), lower=True)
    include_paths = _parse_token_list(form.get("include_paths", ""))
    exclude_paths = _parse_token_list(form.get("exclude_paths", ""))

    try:
        include_countries = normalize_country_codes(
            _parse_token_list(form.get("include_countries", ""), upper=True),
            ctx="include_countries",
        )
        exclude_countries = normalize_country_codes(
            _parse_token_list(form.get("exclude_countries", ""), upper=True),
            ctx="exclude_countries",
        )
        include_asns = normalize_asns(
            _parse_token_list(form.get("include_asns", ""), upper=True),
            ctx="include_asns",
        )
        exclude_asns = normalize_asns(
            _parse_token_list(form.get("exclude_asns", ""), upper=True),
            ctx="exclude_asns",
        )
        include_cidrs = normalize_cidrs(
            _parse_token_list(form.get("include_cidrs", "")),
            ctx="include_cidrs",
        )
        exclude_cidrs = normalize_cidrs(
            _parse_token_list(form.get("exclude_cidrs", "")),
            ctx="exclude_cidrs",
        )
    except ValueError as exc:
        return None, str(exc)

    exp_raw = (form.get("expires_in_sec", "") or "").strip().lower()
    if exp_raw == "keep":
        expires_at = max(0, int(existing_expires_at or 0))
    elif exp_raw in ("", "0"):
        expires_at = 0
    else:
        try:
            exp_delta = max(0, int(exp_raw))
        except ValueError:
            return None, "Invalid expiration duration"
        expires_at = (int(time.time()) + exp_delta) if exp_delta > 0 else 0

    raw_match: dict[str, Any] = {}
    st_tokens = _parse_status_tokens(form.get("match_statuses", ""))
    if st_tokens:
        raw_match["statuses"] = st_tokens
    if form.get("match_path_regex", "").strip():
        raw_match["path_regex"] = form.get("match_path_regex", "").strip()
    if form.get("match_query_regex", "").strip():
        raw_match["query_regex"] = form.get("match_query_regex", "").strip()
    ua_pats = _parse_token_list(form.get("match_ua_patterns", ""))
    if ua_pats:
        raw_match["ua_patterns"] = ua_pats
    exc_ua_pats = _parse_token_list(form.get("match_exclude_ua_patterns", ""))
    if exc_ua_pats:
        raw_match["exclude_ua_patterns"] = exc_ua_pats
    raw_lat = (form.get("match_min_latency_ms", "") or "").strip()
    if raw_lat:
        try:
            lat_val = int(raw_lat)
        except ValueError:
            return None, "Minimum latency must be an integer"
        if lat_val > 0:
            raw_match["min_latency_ms"] = lat_val
    ev_actions = _parse_token_list(form.get("match_event_actions", ""), lower=True)
    if ev_actions:
        raw_match["event_actions"] = ev_actions
    rule_ids = _parse_token_list(form.get("match_rule_ids", ""))
    if rule_ids:
        raw_match["rule_ids"] = rule_ids

    if metric == "ratio":
        raw_rt = (form.get("match_ratio_threshold", "") or "").strip()
        if raw_rt:
            try:
                raw_match["ratio_threshold"] = float(raw_rt)
            except ValueError:
                return None, "Ratio threshold must be a decimal between 0.01 and 1.0"
        num_dict: dict[str, Any] = {}
        num_st = _parse_status_tokens(form.get("match_num_statuses", ""))
        if num_st:
            num_dict["statuses"] = num_st
        num_paths = _parse_token_list(form.get("match_num_include_paths", ""))
        if num_paths:
            num_dict["include_paths"] = num_paths
        if num_dict:
            raw_match["numerator"] = num_dict

    try:
        norm_match = _validate_and_normalize_match_dict(raw_match, ctx="scenario")
        if metric == "ratio" and not norm_match.get("numerator"):
            return None, "Ratio metric requires at least one numerator filter (e.g. Numerator Statuses: 404)"
    except ValueError as exc:
        return None, str(exc)

    return {
        "name": name,
        "category": category,
        "kind": kind,
        "group_by": group_by,
        "metric": metric,
        "match": norm_match,
        "action": action,
        "challenge_difficulty": challenge_difficulty,
        "threshold": threshold,
        "window_sec": window_sec,
        "distinct_paths": distinct_paths,
        "ignore_static_assets": ignore_static_assets,
        "methods": methods,
        "include_hosts": include_hosts,
        "exclude_hosts": exclude_hosts,
        "include_paths": include_paths,
        "exclude_paths": exclude_paths,
        "include_countries": include_countries,
        "exclude_countries": exclude_countries,
        "include_asns": include_asns,
        "exclude_asns": exclude_asns,
        "include_cidrs": include_cidrs,
        "exclude_cidrs": exclude_cidrs,
        "ban_duration_sec": ban_duration_sec,
        "cooldown_sec": cooldown_sec,
        "expires_at": expires_at,
        "dry_run": dry_run,
    }, None


STARTER_URL_RULE_YAML = """apiVersion: fairway.io/v1alpha1
kind: FairwayURLRule
metadata:
  name: custom-url-trap
  labels:
    fairway.io/category: exploit_trap
spec:
  displayName: Custom URL Trap
  target: path
  matchType: prefix
  patterns:
    - /xmlrpc.php
    - /wp-login.php
  methods: []
  includeHosts: []
  excludeHosts: []
  action: instant_ban
  countThreshold: 3
  countWindowSec: 300
  banDurationSec: 86400
  enabled: true
  dryRun: false
"""

STARTER_SCENARIO_YAML = """apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: custom-api-probe-detector
  labels:
    fairway.io/category: api_abuse
spec:
  displayName: Custom API Probe Detector
  kind: custom
  groupBy: subnet
  metric: distinct_queries
  threshold: 25
  windowSec: 120
  ignoreStaticAssets: true
  match:
    methods:
      - GET
    includePaths:
      - /api/
    statuses:
      - 400
      - 404
  includeHosts: []
  excludeHosts: []
  excludePaths:
    - /healthz
  action: challenge
  challengeDifficulty: 5
  banDurationSec: 3600
  enabled: true
  dryRun: true
"""


def _query_rules(*, tab_override: str | None = None, read_form_filters: bool = False):
    ctx = _ctx()
    db = ctx["db"]
    tab = tab_override or request.args.get("tab") or request.form.get("tab") or "url_rules"
    if tab not in ("url_rules", "scenarios", "yaml"):
        tab = "url_rules"

    yaml_scope = (request.args.get("scope") or request.form.get("scope") or "rules").strip()
    if yaml_scope not in ("rules", "full"):
        yaml_scope = "rules"
    from_tab = (request.args.get("from") or "url_rules").strip()
    if from_tab not in ("url_rules", "scenarios"):
        from_tab = "url_rules"

    q = (request.args.get("q") or (request.form.get("q") if read_form_filters else "") or "").strip()
    category_filter = (
        request.args.get("category")
        or (request.form.get("category") if read_form_filters else "")
        or ""
    ).strip()
    status_filter = (
        request.args.get("status")
        or (request.form.get("status") if read_form_filters else "")
        or "all"
    ).strip()
    origin_filter = (
        request.args.get("origin")
        or (request.form.get("origin") if read_form_filters else "")
        or "all"
    ).strip().lower()
    if origin_filter not in ("all", "custom", "builtin", "modified"):
        origin_filter = "all"
    action_filter = (
        request.args.get("action")
        or (request.form.get("action") if read_form_filters else "")
        or ""
    ).strip().lower()
    sort_by = (
        request.args.get("sort")
        or (request.form.get("sort") if read_form_filters else "")
        or "custom_first"
    ).strip().lower()
    if sort_by not in ("custom_first", "hits_desc", "category", "name"):
        sort_by = "custom_first"
    view_mode = (
        request.args.get("view")
        or (request.form.get("view") if read_form_filters else "")
        or "grouped"
    ).strip().lower()
    if view_mode not in ("grouped", "flat"):
        view_mode = "grouped"
    since_24h = int(time.time()) - 86400

    with db.logs_session() as l_session:
        rule_hits_map = {
            rule_id: int(cnt)
            for rule_id, cnt in l_session.execute(
                select(AccessLog.rule_id, func.count())
                .where(AccessLog.ts >= since_24h, AccessLog.rule_id != "")
                .group_by(AccessLog.rule_id)
            ).all()
        }

    with db.fairway_session() as s_session:
        alert_counts_map = {
            scenario: int(cnt)
            for scenario, cnt in s_session.execute(
                select(Alert.scenario, func.count())
                .where(Alert.created_at >= since_24h)
                .group_by(Alert.scenario)
            ).all()
        }
        url_rule_rows = [
            _model_dict(r)
            for r in s_session.scalars(
                select(URLRule).order_by(URLRule.category, URLRule.id)
            )
        ]
        scenario_rows = [
            _model_dict(r)
            for r in s_session.scalars(select(Scenario).order_by(Scenario.id))
        ]

    now_ts = int(time.time())
    catalog = get_builtin_catalog(ctx["config"].seed_dir)
    all_url_rules = []
    categories_set: set[str] = set()
    url_origin_counts = {"all": 0, "custom": 0, "builtin": 0, "modified": 0}
    for item in url_rule_rows:
        item["header_name"] = item.get("header_name") or ""
        item["negate"] = bool(item.get("negate"))
        item["patterns"] = json.loads(item["patterns_json"] or "[]")
        item["methods"] = json.loads(item.get("methods_json") or "[]")
        item["include_hosts"] = json.loads(item.get("include_hosts_json") or "[]")
        item["exclude_hosts"] = json.loads(item["exclude_hosts_json"] or "[]")
        item["include_paths"] = json.loads(item.get("include_paths_json") or "[]")
        item["exclude_paths"] = json.loads(item.get("exclude_paths_json") or "[]")
        item["include_countries"] = json.loads(item.get("include_countries_json") or "[]")
        item["exclude_countries"] = json.loads(item.get("exclude_countries_json") or "[]")
        item["include_asns"] = json.loads(item.get("include_asns_json") or "[]")
        item["exclude_asns"] = json.loads(item.get("exclude_asns_json") or "[]")
        item["include_cidrs"] = json.loads(item.get("include_cidrs_json") or "[]")
        item["exclude_cidrs"] = json.loads(item.get("exclude_cidrs_json") or "[]")
        item["block_status"] = int(item.get("block_status") or 0)
        item["rate_limit_requests"] = int(item.get("rate_limit_requests") or 0)
        item["rate_limit_window_sec"] = int(item.get("rate_limit_window_sec") or 0)
        item["expires_at"] = int(item.get("expires_at") or 0)
        item["is_expired"] = bool(item["expires_at"] > 0 and item["expires_at"] <= now_ts)
        item["hits_24h"] = rule_hits_map.get(item["id"], 0)
        item["alerts_24h"] = alert_counts_map.get(item["id"], 0)
        classify_url_rule(item, catalog)
        url_origin_counts["all"] += 1
        url_origin_counts[item["origin"]] += 1
        if item["is_modified"]:
            url_origin_counts["modified"] += 1
        categories_set.add(item["category"])
        all_url_rules.append(item)

    all_scenarios = []
    scenario_categories_set: set[str] = set()
    scenario_origin_counts = {"all": 0, "custom": 0, "builtin": 0, "modified": 0}
    for sc in scenario_rows:
        sc["category"] = sc.get("category") or "behavioral"
        sc["group_by"] = sc.get("group_by") or "ip"
        dist_p = bool(sc.get("distinct_paths"))
        sc_metric = (sc.get("metric") or "count").strip().lower()
        if dist_p and sc_metric == "count":
            sc_metric = "distinct_paths"
        sc["metric"] = sc_metric
        sc["match"] = json.loads(sc.get("match_json") or "{}")
        sc["methods"] = json.loads(sc.get("methods_json") or "[]")
        sc["include_hosts"] = json.loads(sc.get("include_hosts_json") or "[]")
        sc["exclude_hosts"] = json.loads(sc.get("exclude_hosts_json") or "[]")
        sc["include_paths"] = json.loads(sc.get("include_paths_json") or "[]")
        sc["exclude_paths"] = json.loads(sc.get("exclude_paths_json") or "[]")
        sc["include_countries"] = json.loads(sc.get("include_countries_json") or "[]")
        sc["exclude_countries"] = json.loads(sc.get("exclude_countries_json") or "[]")
        sc["include_asns"] = json.loads(sc.get("include_asns_json") or "[]")
        sc["exclude_asns"] = json.loads(sc.get("exclude_asns_json") or "[]")
        sc["include_cidrs"] = json.loads(sc.get("include_cidrs_json") or "[]")
        sc["exclude_cidrs"] = json.loads(sc.get("exclude_cidrs_json") or "[]")
        sc["cooldown_sec"] = int(sc.get("cooldown_sec") or 0)
        sc["expires_at"] = int(sc.get("expires_at") or 0)
        sc["is_expired"] = bool(sc["expires_at"] > 0 and sc["expires_at"] <= now_ts)
        sc["alerts_24h"] = alert_counts_map.get(sc["id"], 0)
        classify_scenario(sc, catalog)
        scenario_origin_counts["all"] += 1
        scenario_origin_counts[sc["origin"]] += 1
        if sc["is_modified"]:
            scenario_origin_counts["modified"] += 1
        scenario_categories_set.add(sc["category"])
        all_scenarios.append(sc)

    def _matches_status(obj: dict) -> bool:
        if status_filter == "enabled":
            return bool(obj["enabled"]) and not bool(obj["dry_run"])
        if status_filter == "dry_run":
            return bool(obj["enabled"]) and bool(obj["dry_run"])
        if status_filter == "disabled":
            return not bool(obj["enabled"])
        return True

    def _matches_origin(obj: dict) -> bool:
        if origin_filter == "custom":
            return obj.get("origin") == "custom"
        if origin_filter == "builtin":
            return obj.get("origin") == "builtin"
        if origin_filter == "modified":
            return bool(obj.get("is_modified"))
        return True

    q_low = q.lower()
    url_rules = []
    for item in all_url_rules:
        if category_filter and item["category"] != category_filter:
            continue
        if action_filter and str(item.get("action") or "").lower() != action_filter:
            continue
        if not _matches_origin(item):
            continue
        if not _matches_status(item):
            continue
        if q_low:
            hay = " ".join(
                [
                    item["id"],
                    item["name"],
                    item["category"],
                    item.get("pack_label") or "",
                    item.get("summary") or "",
                    item["target"],
                    item["header_name"],
                    *item["patterns"],
                    *item["methods"],
                    *item["include_hosts"],
                    *item["exclude_hosts"],
                    *item["include_paths"],
                    *item["exclude_paths"],
                    *item["include_countries"],
                    *item["exclude_countries"],
                    *item["include_asns"],
                    *item["exclude_asns"],
                    *item["include_cidrs"],
                    *item["exclude_cidrs"],
                ]
            ).lower()
            if q_low not in hay:
                continue
        url_rules.append(item)

    scenarios = []
    for sc in all_scenarios:
        if category_filter and sc["category"] != category_filter:
            continue
        if action_filter and str(sc.get("action") or "").lower() != action_filter:
            continue
        if not _matches_origin(sc):
            continue
        if not _matches_status(sc):
            continue
        if q_low:
            hay = " ".join(
                [
                    sc["id"],
                    sc["name"],
                    sc["category"],
                    sc.get("pack_label") or "",
                    sc.get("summary") or "",
                    sc["kind"],
                    sc["group_by"],
                    sc["metric"],
                    *sc["methods"],
                    *sc["include_hosts"],
                    *sc["exclude_hosts"],
                    *sc["include_paths"],
                    *sc["exclude_paths"],
                    *sc["include_countries"],
                    *sc["exclude_countries"],
                    *sc["include_asns"],
                    *sc["exclude_asns"],
                    *sc["include_cidrs"],
                    *sc["exclude_cidrs"],
                ]
            ).lower()
            if q_low not in hay:
                continue
        scenarios.append(sc)

    def _sort_items(items: list[dict[str, Any]], *, hits_key: str) -> None:
        if sort_by == "hits_desc":
            items.sort(
                key=lambda x: (
                    -int(x.get(hits_key) or 0),
                    0 if x.get("origin") == "custom" else 1,
                    str(x.get("name") or "").lower(),
                )
            )
        elif sort_by == "category":
            items.sort(
                key=lambda x: (
                    str(x.get("category") or "").lower(),
                    str(x.get("name") or "").lower(),
                )
            )
        elif sort_by == "name":
            items.sort(
                key=lambda x: (str(x.get("name") or "").lower(), str(x.get("id") or ""))
            )
        else:
            items.sort(
                key=lambda x: (
                    0 if x.get("origin") == "custom" else 1,
                    int(x.get("pack_order", 999)),
                    str(x.get("category") or "").lower(),
                    str(x.get("name") or "").lower(),
                )
            )

    _sort_items(url_rules, hits_key="hits_24h")
    _sort_items(scenarios, hits_key="alerts_24h")

    has_active_filter = bool(
        q_low
        or category_filter
        or action_filter
        or status_filter != "all"
        or origin_filter != "all"
    )

    def _build_groups(items: list[dict[str, Any]], *, hits_key: str) -> list[dict[str, Any]]:
        buckets: dict[str, dict[str, Any]] = {}
        for it in items:
            gkey = str(it.get("pack_key") or "custom")
            grp = buckets.get(gkey)
            if grp is None:
                origin = str(it.get("origin") or "custom")
                grp = {
                    "key": gkey,
                    "label": str(it.get("pack_label") or "Custom"),
                    "origin": origin,
                    "order": -1 if origin == "custom" else int(it.get("pack_order", 999)),
                    "entries": [],
                    "enabled_count": 0,
                    "modified_count": 0,
                    "hits_24h": 0,
                    "default_open": bool(origin == "custom" or has_active_filter),
                }
                buckets[gkey] = grp
            grp["entries"].append(it)
            if it.get("enabled"):
                grp["enabled_count"] += 1
            if it.get("is_modified"):
                grp["modified_count"] += 1
            grp["hits_24h"] += int(it.get(hits_key) or 0)
        ordered = sorted(buckets.values(), key=lambda g: (g["order"], g["label"].lower()))
        for grp in ordered:
            grp["total"] = len(grp["entries"])
            grp["ids_csv"] = ",".join(str(x["id"]) for x in grp["entries"])
        return ordered

    progressive = ctx["db"].get_setting("progressive_bans", "true").lower() == "true"
    subnet_esc = (
        ctx["db"].get_setting("subnet_escalation_enabled", "false").lower() == "true"
    )
    yaml_doc = ""
    if tab == "yaml":
        yaml_doc = (
            export_yaml(ctx["db"])
            if yaml_scope == "full"
            else dump_rules_only_yaml(ctx["db"])
        )

    filtered_url_rules = len(url_rules)
    filtered_scenarios = len(scenarios)
    pg_src = request.values if read_form_filters else request.args
    pg: dict[str, Any] | None = None
    if tab == "url_rules":
        url_rules, pg = _paginate_list(url_rules, pg_src, default_per_page=25)
    elif tab == "scenarios":
        scenarios, pg = _paginate_list(scenarios, pg_src, default_per_page=25)

    url_rule_groups = _build_groups(url_rules, hits_key="hits_24h")
    scenario_groups = _build_groups(scenarios, hits_key="alerts_24h")
    origin_counts = (
        scenario_origin_counts if tab == "scenarios" else url_origin_counts
    )
    active_categories = (
        sorted(scenario_categories_set)
        if tab == "scenarios"
        else sorted(categories_set)
    )

    return {
        "tab": tab,
        "url_rules": url_rules,
        "scenarios": scenarios,
        "url_rule_groups": url_rule_groups,
        "scenario_groups": scenario_groups,
        "total_url_rules": len(all_url_rules),
        "total_scenarios": len(all_scenarios),
        "filtered_url_rules": filtered_url_rules,
        "filtered_scenarios": filtered_scenarios,
        "origin_counts": origin_counts,
        "pg": pg,
        "per_page": pg["per_page"] if pg else 25,
        "categories": active_categories,
        "q": q,
        "category_filter": category_filter,
        "status_filter": status_filter,
        "origin_filter": origin_filter,
        "action_filter": action_filter,
        "sort_by": sort_by,
        "view_mode": view_mode,
        "has_active_filter": has_active_filter,
        "progressive_bans": progressive,
        "subnet_escalation_enabled": subnet_esc,
        "yaml_scope": yaml_scope,
        "yaml_doc": yaml_doc,
        "from_tab": from_tab,
        "starter_url_rule_yaml": STARTER_URL_RULE_YAML,
    }


def _rules_replace_url(data: dict[str, Any]) -> dict[str, str]:
    params: dict[str, Any] = {
        "tab": data["tab"],
        "q": data["q"],
        "category": data["category_filter"],
        "status": data["status_filter"],
        "origin": data["origin_filter"],
        "action": data["action_filter"],
        "sort": data["sort_by"],
        "view": data["view_mode"],
    }
    if data["tab"] == "yaml":
        params["scope"] = data["yaml_scope"]
        params["from"] = data["from_tab"]
        pg_stub = {"page": 1, "per_page": 25, "default_per_page": 25}
    else:
        pg_stub = data["pg"]
    return _replace_url_headers(
        "ui.rules",
        params,
        pg_stub,
        defaults={
            "tab": "url_rules",
            "status": "all",
            "origin": "all",
            "action": "",
            "sort": "custom_first",
            "view": "grouped",
            "scope": "rules",
            "from": "url_rules",
        },
    )


@ui_bp.get("/rules")
def rules():
    data = _query_rules()
    return render_template(
        "rules.html",
        page="rules",
        page_title="Rules & Scenarios",
        page_subtitle="Automatic URL/header edge rules and multi-request behavioral detectors that trigger blocks or bans.",
        **data,
    )


@ui_bp.get("/partials/rules/content")
def partial_rules_content():
    data = _query_rules()
    resp = make_response(render_template("partials/rules_content.html", **data))
    resp.headers.update(_rules_replace_url(data))
    return resp


def _hydrate_url_rule_dict(row: dict[str, Any], catalog: dict[str, Any]) -> dict[str, Any]:
    r = dict(row)
    r["header_name"] = r.get("header_name") or ""
    r["negate"] = bool(r.get("negate"))
    r["patterns"] = json.loads(r.get("patterns_json") or "[]")
    r["methods"] = json.loads(r.get("methods_json") or "[]")
    r["include_hosts"] = json.loads(r.get("include_hosts_json") or "[]")
    r["exclude_hosts"] = json.loads(r.get("exclude_hosts_json") or "[]")
    r["include_paths"] = json.loads(r.get("include_paths_json") or "[]")
    r["exclude_paths"] = json.loads(r.get("exclude_paths_json") or "[]")
    r["include_countries"] = json.loads(r.get("include_countries_json") or "[]")
    r["exclude_countries"] = json.loads(r.get("exclude_countries_json") or "[]")
    r["include_asns"] = json.loads(r.get("include_asns_json") or "[]")
    r["exclude_asns"] = json.loads(r.get("exclude_asns_json") or "[]")
    r["include_cidrs"] = json.loads(r.get("include_cidrs_json") or "[]")
    r["exclude_cidrs"] = json.loads(r.get("exclude_cidrs_json") or "[]")
    r["block_status"] = int(r.get("block_status") or 0)
    r["challenge_difficulty"] = int(r.get("challenge_difficulty") or 0)
    r["rate_limit_requests"] = int(r.get("rate_limit_requests") or 0)
    r["rate_limit_window_sec"] = int(r.get("rate_limit_window_sec") or 0)
    r["count_threshold"] = int(r.get("count_threshold") or 3)
    r["count_window_sec"] = int(r.get("count_window_sec") or 300)
    r["ban_duration_sec"] = int(r.get("ban_duration_sec") or 86400)
    r["expires_at"] = int(r.get("expires_at") or 0)
    r["enabled"] = bool(r.get("enabled", True))
    r["dry_run"] = bool(r.get("dry_run", False))
    classify_url_rule(r, catalog)
    return r


def _hydrate_scenario_dict(row: dict[str, Any], catalog: dict[str, Any]) -> dict[str, Any]:
    sc = dict(row)
    sc["category"] = sc.get("category") or "behavioral"
    sc["group_by"] = sc.get("group_by") or "ip"
    sc["distinct_paths"] = bool(sc.get("distinct_paths"))
    sc["ignore_static_assets"] = bool(sc.get("ignore_static_assets", True))
    sc["metric"] = (sc.get("metric") or ("distinct_paths" if sc["distinct_paths"] else "count")).strip().lower()
    sc["match"] = json.loads(sc.get("match_json") or "{}")
    sc["methods"] = json.loads(sc.get("methods_json") or "[]")
    sc["include_hosts"] = json.loads(sc.get("include_hosts_json") or "[]")
    sc["exclude_hosts"] = json.loads(sc.get("exclude_hosts_json") or "[]")
    sc["include_paths"] = json.loads(sc.get("include_paths_json") or "[]")
    sc["exclude_paths"] = json.loads(sc.get("exclude_paths_json") or "[]")
    sc["include_countries"] = json.loads(sc.get("include_countries_json") or "[]")
    sc["exclude_countries"] = json.loads(sc.get("exclude_countries_json") or "[]")
    sc["include_asns"] = json.loads(sc.get("include_asns_json") or "[]")
    sc["exclude_asns"] = json.loads(sc.get("exclude_asns_json") or "[]")
    sc["include_cidrs"] = json.loads(sc.get("include_cidrs_json") or "[]")
    sc["exclude_cidrs"] = json.loads(sc.get("exclude_cidrs_json") or "[]")
    sc["threshold"] = int(sc.get("threshold") or 10)
    sc["window_sec"] = int(sc.get("window_sec") or 60)
    sc["ban_duration_sec"] = int(sc.get("ban_duration_sec") or 14400)
    sc["challenge_difficulty"] = int(sc.get("challenge_difficulty") or 0)
    sc["cooldown_sec"] = int(sc.get("cooldown_sec") or 0)
    sc["expires_at"] = int(sc.get("expires_at") or 0)
    sc["enabled"] = bool(sc.get("enabled", True))
    sc["dry_run"] = bool(sc.get("dry_run", False))
    classify_scenario(sc, catalog)
    return sc


@ui_bp.get("/rules/url/new")
def new_url_rule_page():
    prefill_path = (request.args.get("path") or "").strip()
    prefill_host = (request.args.get("host") or "").strip()
    prefill_method = (request.args.get("method") or "").strip().upper()
    prefill_ua = (request.args.get("ua") or "").strip()
    prefill_target = (request.args.get("target") or "path").strip().lower()
    if prefill_target not in ("path", "query", "path_and_query", "user_agent", "header", "cookie", "http_version", "content_length"):
        prefill_target = "path"
    prefill_action = (request.args.get("action") or "instant_ban").strip().lower()
    if prefill_action not in ("allow", "block", "instant_ban", "block_and_count", "challenge", "log_only"):
        prefill_action = "instant_ban"
    prefill_name = (request.args.get("name") or "").strip()
    if not prefill_name and prefill_path:
        prefill_name = f"Rule for {prefill_path[:48]}"

    patterns = [prefill_ua] if (prefill_target == "user_agent" and prefill_ua) else ([prefill_path] if prefill_path else [])
    rule = {
        "id": "",
        "name": prefill_name,
        "category": "custom",
        "target": prefill_target,
        "header_name": "",
        "match_type": "prefix",
        "negate": False,
        "patterns": patterns,
        "methods": [prefill_method] if prefill_method else [],
        "include_hosts": [prefill_host] if prefill_host else [],
        "exclude_hosts": [],
        "include_paths": [],
        "exclude_paths": [],
        "include_countries": [],
        "exclude_countries": [],
        "include_asns": [],
        "exclude_asns": [],
        "include_cidrs": [],
        "exclude_cidrs": [],
        "action": prefill_action,
        "block_status": 0,
        "challenge_difficulty": 0,
        "count_threshold": 3,
        "count_window_sec": 300,
        "ban_duration_sec": 86400,
        "rate_limit_requests": 0,
        "rate_limit_window_sec": 0,
        "expires_at": 0,
        "enabled": True,
        "dry_run": bool(prefill_path),
        "origin": "custom",
        "pack_label": "Custom Rules",
        "is_modified": False,
    }
    return render_template(
        "url_rule_editor.html",
        page="rules",
        page_title="New URL Rule",
        is_new=True,
        rule=rule,
        rule_yaml=STARTER_URL_RULE_YAML,
        editor_mode=(request.args.get("mode") or "form").strip().lower(),
        has_scope=bool(prefill_host),
        prefill_host=prefill_host,
        prefill_url=prefill_path,
        prefill_ua=prefill_ua,
        hits_24h=0,
        alerts_24h=0,
        recent_alerts=[],
        saved_notice="",
        error_notice=(request.args.get("error") or "").strip(),
    )


@ui_bp.get("/rules/url/<rule_id>")
def edit_url_rule_page(rule_id: str):
    ctx = _ctx()
    db = ctx["db"]
    catalog = get_builtin_catalog(ctx["config"].seed_dir)
    since_24h = int(time.time()) - 86400
    with db.fairway_session() as session:
        row_obj = session.get(URLRule, rule_id)
        if row_obj is None:
            return redirect(url_for("ui.rules", tab="url_rules"))
        raw = _model_dict(row_obj)
        recent_alerts = [
            dict(a)
            for a in session.execute(
                select(Alert.id, Alert.ip, Alert.host, Alert.created_at)
                .where(Alert.scenario == rule_id)
                .order_by(Alert.created_at.desc(), Alert.id.desc())
                .limit(8)
            ).mappings().all()
        ]
        alerts_24h = int(
            session.scalar(
                select(func.count()).select_from(Alert).where(
                    Alert.scenario == rule_id, Alert.created_at >= since_24h
                )
            ) or 0
        )
    with db.logs_session() as l_sess:
        hits_24h = int(
            l_sess.scalar(
                select(func.count()).select_from(AccessLog).where(
                    AccessLog.rule_id == rule_id, AccessLog.ts >= since_24h
                )
            ) or 0
        )
    rule = _hydrate_url_rule_dict(raw, catalog)
    has_scope = any(
        rule.get(k)
        for k in (
            "include_hosts", "exclude_hosts", "include_paths", "exclude_paths",
            "include_countries", "exclude_countries", "include_asns", "exclude_asns",
            "include_cidrs", "exclude_cidrs",
        )
    )
    return render_template(
        "url_rule_editor.html",
        page="rules",
        page_title=f"Rule · {rule['name']}",
        is_new=False,
        rule=rule,
        rule_yaml=dump_url_rule_yaml(raw),
        editor_mode=(request.args.get("mode") or "form").strip().lower(),
        has_scope=has_scope,
        prefill_host=(rule["include_hosts"][0] if rule["include_hosts"] else ""),
        prefill_url=(rule["patterns"][0] if rule["target"] == "path" and rule["patterns"] else ""),
        prefill_ua=(rule["patterns"][0] if rule["target"] == "user_agent" and rule["patterns"] else ""),
        hits_24h=hits_24h,
        alerts_24h=alerts_24h,
        recent_alerts=recent_alerts,
        saved_notice=(request.args.get("saved") or "").strip(),
        error_notice=(request.args.get("error") or "").strip(),
    )


@ui_bp.get("/rules/scenarios/new")
def new_scenario_page():
    prefill_host = (request.args.get("host") or "").strip()
    prefill_path = (request.args.get("path") or "").strip()
    sc = {
        "id": "",
        "name": "",
        "category": "behavioral",
        "kind": (request.args.get("kind") or "404_probing").strip(),
        "group_by": "ip",
        "metric": "distinct_paths",
        "match": {},
        "threshold": 20,
        "window_sec": 60,
        "distinct_paths": True,
        "ignore_static_assets": True,
        "methods": [],
        "include_hosts": [prefill_host] if prefill_host else [],
        "exclude_hosts": [],
        "include_paths": [prefill_path] if prefill_path else [],
        "exclude_paths": [],
        "include_countries": [],
        "exclude_countries": [],
        "include_asns": [],
        "exclude_asns": [],
        "include_cidrs": [],
        "exclude_cidrs": [],
        "action": "ban",
        "challenge_difficulty": 0,
        "ban_duration_sec": 14400,
        "cooldown_sec": 0,
        "expires_at": 0,
        "enabled": True,
        "dry_run": False,
        "origin": "custom",
        "pack_label": "Custom Scenarios",
        "is_modified": False,
    }
    return render_template(
        "scenario_editor.html",
        page="rules",
        page_title="New Behavioral Scenario",
        is_new=True,
        scenario=sc,
        scenario_yaml=STARTER_SCENARIO_YAML,
        editor_mode=(request.args.get("mode") or "form").strip().lower(),
        has_scope=bool(prefill_host or prefill_path),
        alerts_24h=0,
        recent_alerts=[],
        saved_notice="",
        error_notice=(request.args.get("error") or "").strip(),
    )


@ui_bp.get("/rules/scenarios/<scenario_id>")
def edit_scenario_page(scenario_id: str):
    ctx = _ctx()
    db = ctx["db"]
    catalog = get_builtin_catalog(ctx["config"].seed_dir)
    since_24h = int(time.time()) - 86400
    with db.fairway_session() as session:
        row_obj = session.get(Scenario, scenario_id)
        if row_obj is None:
            return redirect(url_for("ui.rules", tab="scenarios"))
        raw = _model_dict(row_obj)
        recent_alerts = [
            dict(a)
            for a in session.execute(
                select(Alert.id, Alert.ip, Alert.host, Alert.created_at)
                .where(Alert.scenario == scenario_id)
                .order_by(Alert.created_at.desc(), Alert.id.desc())
                .limit(8)
            ).mappings().all()
        ]
        alerts_24h = int(
            session.scalar(
                select(func.count()).select_from(Alert).where(
                    Alert.scenario == scenario_id, Alert.created_at >= since_24h
                )
            ) or 0
        )
    sc = _hydrate_scenario_dict(raw, catalog)
    has_scope = any(
        sc.get(k)
        for k in (
            "methods", "include_hosts", "exclude_hosts", "include_paths", "exclude_paths",
            "include_countries", "exclude_countries", "include_asns", "exclude_asns",
            "include_cidrs", "exclude_cidrs",
        )
    )
    return render_template(
        "scenario_editor.html",
        page="rules",
        page_title=f"Scenario · {sc['name']}",
        is_new=False,
        scenario=sc,
        scenario_yaml=dump_scenario_yaml(raw),
        editor_mode=(request.args.get("mode") or "form").strip().lower(),
        has_scope=has_scope,
        alerts_24h=alerts_24h,
        recent_alerts=recent_alerts,
        saved_notice=(request.args.get("saved") or "").strip(),
        error_notice=(request.args.get("error") or "").strip(),
    )


@ui_bp.get("/partials/rules/url/<rule_id>/edit")
def partial_edit_url_rule_modal(rule_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        row_obj = session.get(URLRule, rule_id)
        rule = _model_dict(row_obj) if row_obj is not None else None
    if rule is None:
        return Response("Rule not found", status=404)
    rule_yaml = dump_url_rule_yaml(rule)
    rule["header_name"] = rule.get("header_name") or ""
    rule["negate"] = bool(rule.get("negate"))
    rule["patterns"] = json.loads(rule["patterns_json"] or "[]")
    rule["methods"] = json.loads(rule.get("methods_json") or "[]")
    rule["include_hosts"] = json.loads(rule.get("include_hosts_json") or "[]")
    rule["exclude_hosts"] = json.loads(rule["exclude_hosts_json"] or "[]")
    rule["include_paths"] = json.loads(rule.get("include_paths_json") or "[]")
    rule["exclude_paths"] = json.loads(rule.get("exclude_paths_json") or "[]")
    rule["include_countries"] = json.loads(rule.get("include_countries_json") or "[]")
    rule["exclude_countries"] = json.loads(rule.get("exclude_countries_json") or "[]")
    rule["include_asns"] = json.loads(rule.get("include_asns_json") or "[]")
    rule["exclude_asns"] = json.loads(rule.get("exclude_asns_json") or "[]")
    rule["include_cidrs"] = json.loads(rule.get("include_cidrs_json") or "[]")
    rule["exclude_cidrs"] = json.loads(rule.get("exclude_cidrs_json") or "[]")
    rule["block_status"] = int(rule.get("block_status") or 0)
    rule["rate_limit_requests"] = int(rule.get("rate_limit_requests") or 0)
    rule["rate_limit_window_sec"] = int(rule.get("rate_limit_window_sec") or 0)
    rule["expires_at"] = int(rule.get("expires_at") or 0)
    mode = request.args.get("mode", "form")
    if mode not in ("form", "yaml"):
        mode = "form"
    return render_template(
        "partials/url_rule_modal.html",
        rule=rule,
        rule_yaml=rule_yaml,
        initial_mode=mode,
    )


@ui_bp.post("/rules/url/yaml")
def create_url_rule_yaml():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    from_page = (request.form.get("source") or "").strip() == "page"
    try:
        names = upsert_url_rule_from_yaml(ctx["db"], yaml_text, cache=ctx["cache"])
        if from_page:
            return redirect(url_for("ui.rules", tab="url_rules"))
        label = names[0] if len(names) == 1 else f"{len(names)} rules"
        return _render_with_toast(
            "partials/rules_content.html",
            f"Saved URL rule YAML ({label})",
            "success",
            **_query_rules(tab_override="url_rules"),
        )
    except Exception as exc:
        if from_page:
            return redirect(url_for("ui.new_url_rule_page", mode="yaml", error=str(exc)))
        return _render_yaml_error(
            exc, toast_prefix="Invalid rule YAML: ", retarget="#add-rule-yaml-error"
        )


@ui_bp.post("/rules/url/<rule_id>/edit-yaml")
def edit_url_rule_yaml(rule_id: str):
    ctx = _ctx()
    from_page = (request.form.get("source") or "").strip() == "page"
    with ctx["db"].fairway_session() as session:
        exists = session.scalar(select(URLRule.id).where(URLRule.id == rule_id))
    if exists is None:
        return redirect(url_for("ui.rules", tab="url_rules")) if from_page else Response("Rule not found", status=404)
    yaml_text = request.form.get("yaml_text", "")
    try:
        names = upsert_url_rule_from_yaml(
            ctx["db"], yaml_text, expected_id=rule_id, cache=ctx["cache"]
        )
        if from_page:
            return redirect(url_for("ui.edit_url_rule_page", rule_id=rule_id, mode="yaml", saved="1"))
        return _render_with_toast(
            "partials/rules_content.html",
            f"Saved YAML for '{names[0]}'",
            "success",
            **_query_rules(tab_override="url_rules"),
        )
    except Exception as exc:
        if from_page:
            return redirect(url_for("ui.edit_url_rule_page", rule_id=rule_id, mode="yaml", error=str(exc)))
        return _render_yaml_error(
            exc, toast_prefix="Invalid rule YAML: ", retarget="#edit-rule-yaml-error"
        )


@ui_bp.post("/rules/url")
def create_url_rule():
    ctx = _ctx()
    from_page = (request.form.get("source") or "").strip() == "page"
    parsed, err = _validate_url_rule_form(request.form)
    if err or parsed is None:
        if from_page:
            return redirect(url_for("ui.new_url_rule_page", error=err or "Invalid URL rule"))
        return _render_with_toast(
            "partials/rules_content.html",
            err or "Invalid URL rule",
            "error",
            **_query_rules(tab_override="url_rules"),
        ), 400

    slug = re.sub(r"[^a-z0-9]+", "_", parsed["name"].lower()).strip("_") or "rule"
    rule_id = f"rule_{slug}_{secrets.token_hex(2)}"
    with ctx["db"].fairway_tx() as session:
        session.add(
            URLRule(
                id=rule_id,
                name=parsed["name"],
                category=parsed["category"],
                target=parsed["target"],
                header_name=parsed["header_name"],
                match_type=parsed["match_type"],
                negate=parsed["negate"],
                patterns_json=json.dumps(parsed["patterns"]),
                methods_json=json.dumps(parsed["methods"]),
                include_hosts_json=json.dumps(parsed["include_hosts"]),
                exclude_hosts_json=json.dumps(parsed["exclude_hosts"]),
                include_paths_json=json.dumps(parsed["include_paths"]),
                exclude_paths_json=json.dumps(parsed["exclude_paths"]),
                include_countries_json=json.dumps(parsed["include_countries"]),
                exclude_countries_json=json.dumps(parsed["exclude_countries"]),
                include_asns_json=json.dumps(parsed["include_asns"]),
                exclude_asns_json=json.dumps(parsed["exclude_asns"]),
                include_cidrs_json=json.dumps(parsed["include_cidrs"]),
                exclude_cidrs_json=json.dumps(parsed["exclude_cidrs"]),
                action=parsed["action"],
                block_status=parsed["block_status"],
                challenge_difficulty=parsed["challenge_difficulty"],
                rate_limit_requests=parsed["rate_limit_requests"],
                rate_limit_window_sec=parsed["rate_limit_window_sec"],
                count_threshold=parsed["count_threshold"],
                count_window_sec=parsed["count_window_sec"],
                ban_duration_sec=parsed["ban_duration_sec"],
                expires_at=parsed["expires_at"],
                enabled=1,
                dry_run=parsed["dry_run"],
            )
        )
    ctx["cache"].mark_rules_dirty()
    if from_page:
        return redirect(url_for("ui.edit_url_rule_page", rule_id=rule_id, saved="1"))
    return _render_with_toast(
        "partials/rules_content.html",
        f"Created rule '{parsed['name']}'",
        "success",
        **_query_rules(tab_override="url_rules"),
    )


@ui_bp.post("/rules/url/<rule_id>/edit")
def edit_url_rule(rule_id: str):
    ctx = _ctx()
    from_page = (request.form.get("source") or "").strip() == "page"
    with ctx["db"].fairway_session() as session:
        existing_exp = int(
            session.scalar(select(URLRule.expires_at).where(URLRule.id == rule_id)) or 0
        )
    parsed, err = _validate_url_rule_form(request.form, existing_expires_at=existing_exp)
    if err or parsed is None:
        if from_page:
            return redirect(url_for("ui.edit_url_rule_page", rule_id=rule_id, error=err or "Invalid URL rule"))
        return _render_with_toast(
            "partials/rules_content.html",
            err or "Invalid URL rule",
            "error",
            **_query_rules(tab_override="url_rules"),
        ), 400

    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            update(URLRule)
            .where(URLRule.id == rule_id)
            .values(
                name=parsed["name"],
                category=parsed["category"],
                target=parsed["target"],
                header_name=parsed["header_name"],
                match_type=parsed["match_type"],
                negate=parsed["negate"],
                patterns_json=json.dumps(parsed["patterns"]),
                methods_json=json.dumps(parsed["methods"]),
                include_hosts_json=json.dumps(parsed["include_hosts"]),
                exclude_hosts_json=json.dumps(parsed["exclude_hosts"]),
                include_paths_json=json.dumps(parsed["include_paths"]),
                exclude_paths_json=json.dumps(parsed["exclude_paths"]),
                include_countries_json=json.dumps(parsed["include_countries"]),
                exclude_countries_json=json.dumps(parsed["exclude_countries"]),
                include_asns_json=json.dumps(parsed["include_asns"]),
                exclude_asns_json=json.dumps(parsed["exclude_asns"]),
                include_cidrs_json=json.dumps(parsed["include_cidrs"]),
                exclude_cidrs_json=json.dumps(parsed["exclude_cidrs"]),
                action=parsed["action"],
                block_status=parsed["block_status"],
                challenge_difficulty=parsed["challenge_difficulty"],
                rate_limit_requests=parsed["rate_limit_requests"],
                rate_limit_window_sec=parsed["rate_limit_window_sec"],
                count_threshold=parsed["count_threshold"],
                count_window_sec=parsed["count_window_sec"],
                ban_duration_sec=parsed["ban_duration_sec"],
                expires_at=parsed["expires_at"],
                dry_run=parsed["dry_run"],
            )
        )
        if res.rowcount == 0:
            return _render_with_toast(
                "partials/rules_content.html",
                "URL rule not found",
                "error",
                **_query_rules(tab_override="url_rules"),
            ), 404
    ctx["cache"].mark_rules_dirty()
    if from_page:
        return redirect(url_for("ui.edit_url_rule_page", rule_id=rule_id, saved="1"))
    return _render_with_toast(
        "partials/rules_content.html",
        f"Saved changes to '{parsed['name']}'",
        "success",
        **_query_rules(tab_override="url_rules"),
    )


@ui_bp.post("/rules/url/<rule_id>/clone")
def clone_url_rule(rule_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        row_obj = session.get(URLRule, rule_id)
        row = _model_dict(row_obj) if row_obj is not None else None
    if row is None:
        return _render_with_toast(
            "partials/rules_content.html",
            "URL rule not found",
            "error",
            **_query_rules(tab_override="url_rules"),
        ), 404

    copy_name = f"{row['name']} (Copy)"
    slug = re.sub(r"[^a-z0-9]+", "_", copy_name.lower()).strip("_") or "rule"
    new_id = f"rule_{slug}_{secrets.token_hex(2)}"
    with ctx["db"].fairway_tx() as session:
        session.add(
            URLRule(
                id=new_id,
                name=copy_name,
                category=row["category"],
                target=row["target"],
                header_name=row["header_name"],
                match_type=row["match_type"],
                negate=int(row.get("negate") or 0),
                patterns_json=row["patterns_json"],
                methods_json=row["methods_json"],
                include_hosts_json=row["include_hosts_json"],
                exclude_hosts_json=row["exclude_hosts_json"],
                include_paths_json=row.get("include_paths_json", "[]"),
                exclude_paths_json=row.get("exclude_paths_json", "[]"),
                include_countries_json=row.get("include_countries_json", "[]"),
                exclude_countries_json=row.get("exclude_countries_json", "[]"),
                include_asns_json=row.get("include_asns_json", "[]"),
                exclude_asns_json=row.get("exclude_asns_json", "[]"),
                include_cidrs_json=row.get("include_cidrs_json", "[]"),
                exclude_cidrs_json=row.get("exclude_cidrs_json", "[]"),
                action=row["action"],
                block_status=int(row.get("block_status") or 0),
                challenge_difficulty=int(row["challenge_difficulty"] or 0),
                rate_limit_requests=int(row.get("rate_limit_requests") or 0),
                rate_limit_window_sec=int(row.get("rate_limit_window_sec") or 0),
                count_threshold=row["count_threshold"],
                count_window_sec=row["count_window_sec"],
                ban_duration_sec=row["ban_duration_sec"],
                expires_at=int(row.get("expires_at") or 0),
                enabled=1,
                dry_run=1,
            )
        )
    ctx["cache"].mark_rules_dirty()
    return _render_with_toast(
        "partials/rules_content.html",
        f"Cloned '{row['name']}' in Dry-Run mode",
        "success",
        **_query_rules(tab_override="url_rules", read_form_filters=True),
    )


@ui_bp.post("/rules/url/<rule_id>/update")
def update_url_rule(rule_id: str):
    ctx = _ctx()
    action = request.form.get("action")
    toggle = request.form.get("toggle")
    with ctx["db"].fairway_tx() as session:
        if toggle == "enabled":
            session.execute(
                update(URLRule)
                .where(URLRule.id == rule_id)
                .values(enabled=case((URLRule.enabled == 1, 0), else_=1))
            )
        elif toggle == "dry_run":
            session.execute(
                update(URLRule)
                .where(URLRule.id == rule_id)
                .values(dry_run=case((URLRule.dry_run == 1, 0), else_=1))
            )
        if action in VALID_RULE_ACTIONS:
            session.execute(
                update(URLRule).where(URLRule.id == rule_id).values(action=action)
            )
    ctx["cache"].mark_rules_dirty()
    return _render_with_toast(
        "partials/rules_content.html",
        "URL rule updated",
        "success",
        **_query_rules(tab_override="url_rules", read_form_filters=True),
    )


@ui_bp.delete("/rules/url/<rule_id>")
def delete_url_rule(rule_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        session.execute(delete(URLRule).where(URLRule.id == rule_id))
    ctx["cache"].mark_rules_dirty()
    return _render_with_toast(
        "partials/rules_content.html",
        "URL rule deleted",
        "success",
        **_query_rules(tab_override="url_rules", read_form_filters=True),
    )


@ui_bp.post("/rules/url/<rule_id>/delete")
def delete_url_rule_page(rule_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        session.execute(delete(URLRule).where(URLRule.id == rule_id))
    ctx["cache"].mark_rules_dirty()
    return redirect(url_for("ui.rules", tab="url_rules"))


@ui_bp.post("/rules/url/<rule_id>/reset")
def reset_url_rule_default(rule_id: str):
    ctx = _ctx()
    from_page = (request.form.get("source") or "").strip() == "page"
    ok = reset_url_rule_to_default(
        ctx["db"], ctx["cache"], rule_id, ctx["config"].seed_dir
    )
    if from_page:
        if not ok:
            return redirect(url_for("ui.edit_url_rule_page", rule_id=rule_id, error="Rule is not a built-in default"))
        return redirect(url_for("ui.edit_url_rule_page", rule_id=rule_id, saved="reset"))
    data = _query_rules(tab_override="url_rules", read_form_filters=True)
    if not ok:
        return _render_with_toast(
            "partials/rules_content.html",
            "Rule is not a built-in default",
            "error",
            **data,
        ), 404
    resp = _render_with_toast(
        "partials/rules_content.html",
        f"Reset '{rule_id}' to built-in default",
        "success",
        **data,
    )
    resp.headers.update(_rules_replace_url(data))
    return resp


@ui_bp.post("/rules/scenarios/<sc_id>/reset")
def reset_scenario_default(sc_id: str):
    ctx = _ctx()
    from_page = (request.form.get("source") or "").strip() == "page"
    ok = reset_scenario_to_default(
        ctx["db"], ctx["cache"], sc_id, ctx["config"].seed_dir
    )
    if from_page:
        if not ok:
            return redirect(url_for("ui.edit_scenario_page", scenario_id=sc_id, error="Scenario is not a built-in default"))
        return redirect(url_for("ui.edit_scenario_page", scenario_id=sc_id, saved="reset"))
    data = _query_rules(tab_override="scenarios", read_form_filters=True)
    if not ok:
        return _render_with_toast(
            "partials/rules_content.html",
            "Scenario is not a built-in default",
            "error",
            **data,
        ), 404
    resp = _render_with_toast(
        "partials/rules_content.html",
        f"Reset '{sc_id}' to built-in default",
        "success",
        **data,
    )
    resp.headers.update(_rules_replace_url(data))
    return resp


@ui_bp.post("/rules/scenarios/bulk-action")
def bulk_scenarios_action():
    """Apply enable or disable to a group of scenarios."""
    ctx = _ctx()
    op = (request.form.get("op") or "").strip().lower()
    tokens: list[str] = []
    for entry in request.form.getlist("ids"):
        for tok in re.split(r"[\s,]+", entry or ""):
            tok = tok.strip()
            if tok:
                tokens.append(tok)
    sc_ids = list(dict.fromkeys(tokens))[:200]
    if op not in ("enable", "disable") or not sc_ids:
        return _render_with_toast(
            "partials/rules_content.html",
            "Invalid scenario bulk operation",
            "error",
            **_query_rules(tab_override="scenarios", read_form_filters=True),
        ), 400
    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            update(Scenario)
            .where(Scenario.id.in_(sc_ids))
            .values(enabled=1 if op == "enable" else 0)
        )
        affected = int(res.rowcount or 0)
    ctx["cache"].mark_rules_dirty()
    data = _query_rules(tab_override="scenarios", read_form_filters=True)
    verb = "Enabled" if op == "enable" else "Disabled"
    resp = _render_with_toast(
        "partials/rules_content.html",
        f"{verb} {affected} scenario{'s' if affected != 1 else ''}",
        "success",
        **data,
    )
    resp.headers.update(_rules_replace_url(data))
    return resp


@ui_bp.post("/rules/url/bulk-action")
def bulk_url_rules_action():
    """Apply enable, disable, dry-run toggle, action change, or delete to selected URL rules."""
    ctx = _ctx()
    db = ctx["db"]
    cache = ctx["cache"]

    payload = request.get_json(silent=True) if request.is_json else None
    if isinstance(payload, dict):
        op = str(payload.get("op") or "").strip().lower()
        target_action = str(payload.get("rule_action") or "").strip().lower()
        raw_ids = payload.get("ids") or []
        if isinstance(raw_ids, str):
            tokens = [tok for tok in re.split(r"[\s,]+", raw_ids) if tok]
        elif isinstance(raw_ids, list):
            tokens = [str(x).strip() for x in raw_ids if str(x).strip()]
        else:
            tokens = []
    else:
        op = (request.form.get("op") or "").strip().lower()
        target_action = (request.form.get("rule_action") or "").strip().lower()
        tokens = []
        for entry in request.form.getlist("ids"):
            for tok in re.split(r"[\s,]+", entry or ""):
                tok = tok.strip()
                if tok:
                    tokens.append(tok)

    valid_ops = ("enable", "disable", "dry_run_on", "dry_run_off", "set_action", "delete")
    valid_actions = tuple(sorted(VALID_RULE_ACTIONS))
    if op not in valid_ops or (op == "set_action" and target_action not in valid_actions):
        return _render_with_toast(
            "partials/rules_content.html",
            "Invalid bulk URL rule operation",
            "error",
            **_query_rules(tab_override="url_rules", read_form_filters=True),
        ), 400

    rule_ids: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        if tok and tok not in seen:
            seen.add(tok)
            rule_ids.append(tok)
        if len(rule_ids) >= 200:
            break

    if not rule_ids:
        return _render_with_toast(
            "partials/rules_content.html",
            "No URL rules selected",
            "error",
            **_query_rules(tab_override="url_rules", read_form_filters=True),
        ), 400

    with db.fairway_tx() as session:
        if op == "enable":
            res = session.execute(update(URLRule).where(URLRule.id.in_(rule_ids)).values(enabled=1))
            affected = int(res.rowcount or 0)
            msg = f"Enabled {affected} URL {'rule' if affected == 1 else 'rules'}"
        elif op == "disable":
            res = session.execute(update(URLRule).where(URLRule.id.in_(rule_ids)).values(enabled=0))
            affected = int(res.rowcount or 0)
            msg = f"Disabled {affected} URL {'rule' if affected == 1 else 'rules'}"
        elif op == "dry_run_on":
            res = session.execute(update(URLRule).where(URLRule.id.in_(rule_ids)).values(dry_run=1))
            affected = int(res.rowcount or 0)
            msg = f"Set {affected} URL {'rule' if affected == 1 else 'rules'} to Dry-Run"
        elif op == "dry_run_off":
            res = session.execute(update(URLRule).where(URLRule.id.in_(rule_ids)).values(dry_run=0))
            affected = int(res.rowcount or 0)
            msg = f"Set {affected} URL {'rule' if affected == 1 else 'rules'} to Enforcing"
        elif op == "set_action":
            res = session.execute(
                update(URLRule).where(URLRule.id.in_(rule_ids)).values(action=target_action)
            )
            affected = int(res.rowcount or 0)
            msg = f"Updated action to {target_action} on {affected} URL {'rule' if affected == 1 else 'rules'}"
        else:
            res = session.execute(delete(URLRule).where(URLRule.id.in_(rule_ids)))
            affected = int(res.rowcount or 0)
            msg = f"Deleted {affected} URL {'rule' if affected == 1 else 'rules'}"

    cache.mark_rules_dirty()
    return _render_with_toast(
        "partials/rules_content.html",
        msg,
        "success",
        **_query_rules(tab_override="url_rules", read_form_filters=True),
    )


@ui_bp.get("/partials/rules/scenarios/new")
def partial_new_scenario_modal():
    mode = request.args.get("mode", "form")
    if mode not in ("form", "yaml"):
        mode = "form"
    return render_template(
        "partials/scenario_modal.html",
        sc=None,
        scenario_yaml=STARTER_SCENARIO_YAML,
        initial_mode=mode,
    )


@ui_bp.get("/partials/rules/scenarios/<scenario_id>/edit")
def partial_edit_scenario_modal(scenario_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        row_obj = session.get(Scenario, scenario_id)
        sc = _model_dict(row_obj) if row_obj is not None else None
    if sc is None:
        return Response("Scenario not found", status=404)
    scenario_yaml = dump_scenario_yaml(sc)
    sc["category"] = sc.get("category") or "behavioral"
    sc["group_by"] = sc.get("group_by") or "ip"
    dist_p = bool(sc.get("distinct_paths"))
    sc_metric = (sc.get("metric") or "count").strip().lower()
    if dist_p and sc_metric == "count":
        sc_metric = "distinct_paths"
    sc["metric"] = sc_metric
    sc["match"] = json.loads(sc.get("match_json") or "{}")
    sc["methods"] = json.loads(sc.get("methods_json") or "[]")
    sc["include_hosts"] = json.loads(sc.get("include_hosts_json") or "[]")
    sc["exclude_hosts"] = json.loads(sc.get("exclude_hosts_json") or "[]")
    sc["include_paths"] = json.loads(sc.get("include_paths_json") or "[]")
    sc["exclude_paths"] = json.loads(sc.get("exclude_paths_json") or "[]")
    sc["include_countries"] = json.loads(sc.get("include_countries_json") or "[]")
    sc["exclude_countries"] = json.loads(sc.get("exclude_countries_json") or "[]")
    sc["include_asns"] = json.loads(sc.get("include_asns_json") or "[]")
    sc["exclude_asns"] = json.loads(sc.get("exclude_asns_json") or "[]")
    sc["include_cidrs"] = json.loads(sc.get("include_cidrs_json") or "[]")
    sc["exclude_cidrs"] = json.loads(sc.get("exclude_cidrs_json") or "[]")
    sc["cooldown_sec"] = int(sc.get("cooldown_sec") or 0)
    sc["expires_at"] = int(sc.get("expires_at") or 0)
    mode = request.args.get("mode", "form")
    if mode not in ("form", "yaml"):
        mode = "form"
    return render_template(
        "partials/scenario_modal.html",
        sc=sc,
        scenario_yaml=scenario_yaml,
        initial_mode=mode,
    )


@ui_bp.post("/rules/scenarios/yaml")
def create_scenario_yaml():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    from_page = (request.form.get("source") or "").strip() == "page"
    try:
        names = upsert_scenario_from_yaml(ctx["db"], yaml_text, cache=ctx["cache"])
        if from_page:
            return redirect(url_for("ui.rules", tab="scenarios"))
        label = names[0] if len(names) == 1 else f"{len(names)} scenarios"
        return _render_with_toast(
            "partials/rules_content.html",
            f"Saved scenario YAML ({label})",
            "success",
            **_query_rules(tab_override="scenarios"),
        )
    except Exception as exc:
        if from_page:
            return redirect(url_for("ui.new_scenario_page", mode="yaml", error=str(exc)))
        return _render_yaml_error(
            exc, toast_prefix="Invalid scenario YAML: ", retarget="#scenario-yaml-error"
        )


@ui_bp.post("/rules/scenarios/<scenario_id>/edit-yaml")
def edit_scenario_yaml(scenario_id: str):
    ctx = _ctx()
    from_page = (request.form.get("source") or "").strip() == "page"
    with ctx["db"].fairway_session() as session:
        exists = session.scalar(select(Scenario.id).where(Scenario.id == scenario_id))
    if exists is None:
        return redirect(url_for("ui.rules", tab="scenarios")) if from_page else Response("Scenario not found", status=404)
    yaml_text = request.form.get("yaml_text", "")
    try:
        names = upsert_scenario_from_yaml(
            ctx["db"], yaml_text, expected_id=scenario_id, cache=ctx["cache"]
        )
        if from_page:
            return redirect(url_for("ui.edit_scenario_page", scenario_id=scenario_id, mode="yaml", saved="1"))
        return _render_with_toast(
            "partials/rules_content.html",
            f"Saved YAML for '{names[0]}'",
            "success",
            **_query_rules(tab_override="scenarios"),
        )
    except Exception as exc:
        if from_page:
            return redirect(url_for("ui.edit_scenario_page", scenario_id=scenario_id, mode="yaml", error=str(exc)))
        return _render_yaml_error(
            exc, toast_prefix="Invalid scenario YAML: ", retarget="#scenario-yaml-error"
        )


@ui_bp.post("/rules/scenarios")
def create_scenario():
    ctx = _ctx()
    from_page = (request.form.get("source") or "").strip() == "page"
    parsed, err = _validate_scenario_form(request.form)
    if err or parsed is None:
        if from_page:
            return redirect(url_for("ui.new_scenario_page", error=err or "Invalid scenario"))
        return _render_with_toast(
            "partials/rules_content.html",
            err or "Invalid scenario",
            "error",
            **_query_rules(tab_override="scenarios"),
        ), 400

    slug = re.sub(r"[^a-z0-9]+", "_", parsed["name"].lower()).strip("_") or "scenario"
    sc_id = f"sc_{slug}_{secrets.token_hex(2)}"
    with ctx["db"].fairway_tx() as session:
        session.add(
            Scenario(
                id=sc_id,
                name=parsed["name"],
                category=parsed["category"],
                kind=parsed["kind"],
                group_by=parsed["group_by"],
                metric=parsed["metric"],
                match_json=json.dumps(parsed["match"]),
                threshold=parsed["threshold"],
                window_sec=parsed["window_sec"],
                distinct_paths=parsed["distinct_paths"],
                ignore_static_assets=parsed["ignore_static_assets"],
                methods_json=json.dumps(parsed["methods"]),
                include_hosts_json=json.dumps(parsed["include_hosts"]),
                exclude_hosts_json=json.dumps(parsed["exclude_hosts"]),
                include_paths_json=json.dumps(parsed["include_paths"]),
                exclude_paths_json=json.dumps(parsed["exclude_paths"]),
                include_countries_json=json.dumps(parsed["include_countries"]),
                exclude_countries_json=json.dumps(parsed["exclude_countries"]),
                include_asns_json=json.dumps(parsed["include_asns"]),
                exclude_asns_json=json.dumps(parsed["exclude_asns"]),
                include_cidrs_json=json.dumps(parsed["include_cidrs"]),
                exclude_cidrs_json=json.dumps(parsed["exclude_cidrs"]),
                action=parsed["action"],
                challenge_difficulty=parsed["challenge_difficulty"],
                ban_duration_sec=parsed["ban_duration_sec"],
                cooldown_sec=parsed["cooldown_sec"],
                expires_at=parsed["expires_at"],
                enabled=1,
                dry_run=parsed["dry_run"],
            )
        )
    ctx["cache"].mark_rules_dirty()
    if from_page:
        return redirect(url_for("ui.edit_scenario_page", scenario_id=sc_id, saved="1"))
    return _render_with_toast(
        "partials/rules_content.html",
        f"Created scenario '{parsed['name']}'",
        "success",
        **_query_rules(tab_override="scenarios"),
    )


@ui_bp.post("/rules/scenarios/<scenario_id>/edit")
def edit_scenario(scenario_id: str):
    ctx = _ctx()
    from_page = (request.form.get("source") or "").strip() == "page"
    with ctx["db"].fairway_session() as session:
        existing_exp = session.scalar(
            select(Scenario.expires_at).where(Scenario.id == scenario_id)
        )
    if existing_exp is None:
        if from_page:
            return redirect(url_for("ui.rules", tab="scenarios"))
        return _render_with_toast(
            "partials/rules_content.html",
            "Scenario not found",
            "error",
            **_query_rules(tab_override="scenarios"),
        ), 404

    parsed, err = _validate_scenario_form(request.form, existing_expires_at=int(existing_exp or 0))
    if err or parsed is None:
        if from_page:
            return redirect(url_for("ui.edit_scenario_page", scenario_id=scenario_id, error=err or "Invalid scenario"))
        return _render_with_toast(
            "partials/rules_content.html",
            err or "Invalid scenario",
            "error",
            **_query_rules(tab_override="scenarios"),
        ), 400

    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            update(Scenario)
            .where(Scenario.id == scenario_id)
            .values(
                name=parsed["name"],
                category=parsed["category"],
                kind=parsed["kind"],
                group_by=parsed["group_by"],
                metric=parsed["metric"],
                match_json=json.dumps(parsed["match"]),
                threshold=parsed["threshold"],
                window_sec=parsed["window_sec"],
                distinct_paths=parsed["distinct_paths"],
                ignore_static_assets=parsed["ignore_static_assets"],
                methods_json=json.dumps(parsed["methods"]),
                include_hosts_json=json.dumps(parsed["include_hosts"]),
                exclude_hosts_json=json.dumps(parsed["exclude_hosts"]),
                include_paths_json=json.dumps(parsed["include_paths"]),
                exclude_paths_json=json.dumps(parsed["exclude_paths"]),
                include_countries_json=json.dumps(parsed["include_countries"]),
                exclude_countries_json=json.dumps(parsed["exclude_countries"]),
                include_asns_json=json.dumps(parsed["include_asns"]),
                exclude_asns_json=json.dumps(parsed["exclude_asns"]),
                include_cidrs_json=json.dumps(parsed["include_cidrs"]),
                exclude_cidrs_json=json.dumps(parsed["exclude_cidrs"]),
                action=parsed["action"],
                challenge_difficulty=parsed["challenge_difficulty"],
                ban_duration_sec=parsed["ban_duration_sec"],
                cooldown_sec=parsed["cooldown_sec"],
                expires_at=parsed["expires_at"],
                dry_run=parsed["dry_run"],
            )
        )
        if res.rowcount == 0:
            return _render_with_toast(
                "partials/rules_content.html",
                "Scenario not found",
                "error",
                **_query_rules(tab_override="scenarios"),
            ), 404
    ctx["cache"].mark_rules_dirty()
    if from_page:
        return redirect(url_for("ui.edit_scenario_page", scenario_id=scenario_id, saved="1"))
    return _render_with_toast(
        "partials/rules_content.html",
        f"Saved scenario '{parsed['name']}'",
        "success",
        **_query_rules(tab_override="scenarios", read_form_filters=True),
    )


@ui_bp.post("/rules/scenarios/<scenario_id>/delete")
def delete_scenario_page(scenario_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        session.execute(delete(Scenario).where(Scenario.id == scenario_id))
    ctx["cache"].mark_rules_dirty()
    return redirect(url_for("ui.rules", tab="scenarios"))


@ui_bp.post("/rules/scenarios/<scenario_id>/clone")
def clone_scenario(scenario_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_session() as session:
        row_obj = session.get(Scenario, scenario_id)
        row = _model_dict(row_obj) if row_obj is not None else None
    if row is None:
        return _render_with_toast(
            "partials/rules_content.html",
            "Scenario not found",
            "error",
            **_query_rules(tab_override="scenarios", read_form_filters=True),
        ), 404

    copy_name = f"{row['name']} (Copy)"
    slug = re.sub(r"[^a-z0-9]+", "_", copy_name.lower()).strip("_") or "scenario"
    new_id = f"sc_{slug}_{secrets.token_hex(2)}"
    with ctx["db"].fairway_tx() as session:
        session.add(
            Scenario(
                id=new_id,
                name=copy_name,
                category=row.get("category") or "behavioral",
                kind=row["kind"],
                group_by=row.get("group_by") or "ip",
                metric=row.get("metric") or "count",
                match_json=row.get("match_json") or "{}",
                threshold=row["threshold"],
                window_sec=row["window_sec"],
                distinct_paths=row["distinct_paths"],
                ignore_static_assets=row["ignore_static_assets"],
                methods_json=row.get("methods_json") or "[]",
                include_hosts_json=row["include_hosts_json"],
                exclude_hosts_json=row["exclude_hosts_json"],
                include_paths_json=row.get("include_paths_json") or "[]",
                exclude_paths_json=row["exclude_paths_json"],
                include_countries_json=row.get("include_countries_json") or "[]",
                exclude_countries_json=row.get("exclude_countries_json") or "[]",
                include_asns_json=row.get("include_asns_json") or "[]",
                exclude_asns_json=row.get("exclude_asns_json") or "[]",
                include_cidrs_json=row.get("include_cidrs_json") or "[]",
                exclude_cidrs_json=row.get("exclude_cidrs_json") or "[]",
                action=row["action"] or "ban",
                challenge_difficulty=int(row["challenge_difficulty"] or 0),
                ban_duration_sec=row["ban_duration_sec"],
                cooldown_sec=int(row.get("cooldown_sec") or 0),
                expires_at=int(row.get("expires_at") or 0),
                enabled=1,
                dry_run=1,
            )
        )
    ctx["cache"].mark_rules_dirty()
    return _render_with_toast(
        "partials/rules_content.html",
        f"Cloned '{row['name']}' in Dry-Run mode",
        "success",
        **_query_rules(tab_override="scenarios", read_form_filters=True),
    )


@ui_bp.post("/rules/scenarios/<scenario_id>")
def update_scenario(scenario_id: str):
    ctx = _ctx()
    toggle = request.form.get("toggle")
    with ctx["db"].fairway_tx() as session:
        if toggle == "enabled":
            session.execute(
                update(Scenario)
                .where(Scenario.id == scenario_id)
                .values(enabled=case((Scenario.enabled == 1, 0), else_=1))
            )
        elif toggle == "dry_run":
            session.execute(
                update(Scenario)
                .where(Scenario.id == scenario_id)
                .values(dry_run=case((Scenario.dry_run == 1, 0), else_=1))
            )
        elif toggle == "ignore_static_assets":
            session.execute(
                update(Scenario)
                .where(Scenario.id == scenario_id)
                .values(
                    ignore_static_assets=case(
                        (Scenario.ignore_static_assets == 1, 0), else_=1
                    )
                )
            )
        elif toggle == "distinct_paths":
            cur = session.get(Scenario, scenario_id)
            if cur is not None:
                new_dp = 0 if cur.distinct_paths else 1
                new_metric = "distinct_paths" if new_dp else ("count" if cur.metric == "distinct_paths" else cur.metric)
                session.execute(
                    update(Scenario)
                    .where(Scenario.id == scenario_id)
                    .values(distinct_paths=new_dp, metric=new_metric)
                )
        else:
            threshold = _parse_int(request.form.get("threshold"), 10, min_val=1)
            window_sec = _parse_int(request.form.get("window_sec"), 60, min_val=10)
            ban_dur = _parse_int(request.form.get("ban_duration_sec"), 3600, min_val=60)
            session.execute(
                update(Scenario)
                .where(Scenario.id == scenario_id)
                .values(
                    threshold=threshold,
                    window_sec=window_sec,
                    ban_duration_sec=ban_dur,
                )
            )
    ctx["cache"].mark_rules_dirty()
    return _render_with_toast(
        "partials/rules_content.html",
        "Scenario updated",
        "success",
        **_query_rules(tab_override="scenarios", read_form_filters=True),
    )


@ui_bp.delete("/rules/scenarios/<scenario_id>")
def delete_scenario(scenario_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        session.execute(delete(Scenario).where(Scenario.id == scenario_id))
    ctx["cache"].mark_rules_dirty()
    return _render_with_toast(
        "partials/rules_content.html",
        "Scenario deleted",
        "success",
        **_query_rules(tab_override="scenarios", read_form_filters=True),
    )


@ui_bp.get("/partials/rules/presets")
def partial_presets_modal():
    ctx = _ctx()
    presets_dir = default_presets_dir(ctx["config"].seed_file)
    packs = list_preset_packs(presets_dir, db=ctx["db"])
    return render_template("partials/presets_modal.html", packs=packs)


@ui_bp.post("/rules/presets/<pack_id>/install")
def install_preset(pack_id: str):
    ctx = _ctx()
    presets_dir = default_presets_dir(ctx["config"].seed_file)
    try:
        pack_name, counts = install_preset_pack(
            ctx["db"], presets_dir, pack_id, cache=ctx["cache"]
        )
        msg = (
            f"Installed '{pack_name}' "
            f"({counts['url_rules']} rules, {counts['scenarios']} scenarios)"
        )
        level = "success"
        status_code = 200
    except Exception as exc:
        msg = f"Failed to install preset: {exc}"
        level = "error"
        status_code = 400

    tab = request.form.get("tab") or request.args.get("tab") or "url_rules"
    return _render_with_toast(
        "partials/rules_content.html",
        msg,
        level,
        **_query_rules(tab_override=tab),
    ), status_code


@ui_bp.post("/rules/escalation")
def toggle_escalation_setting():
    ctx = _ctx()
    key = request.form.get("key", "")
    if key not in ("progressive_bans", "subnet_escalation_enabled"):
        return Response(status=400)
    cur = ctx["db"].get_setting(key, "false").lower() == "true"
    nxt = "false" if cur else "true"
    ctx["db"].set_setting(key, nxt)
    return _render_with_toast(
        "partials/rules_content.html",
        f"Updated {key.replace('_', ' ')}",
        "success",
        **_query_rules(tab_override="scenarios", read_form_filters=True),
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


def _eval_content_length_pat(cl_val: int, pat: str) -> bool:
    s = pat.strip()
    op = ">="
    for pfx in (">=", "<=", ">", "<", "="):
        if s.startswith(pfx):
            op = pfx
            s = s[len(pfx) :].strip()
            break
    try:
        v = int(s)
    except ValueError:
        return False
    if op == ">=":
        return cl_val >= v
    if op == "<=":
        return cl_val <= v
    if op == ">":
        return cl_val > v
    if op == "<":
        return cl_val < v
    return cl_val == v


def _ip_in_cidrs(ip_obj, cidrs: list[str]) -> bool:
    if ip_obj is None or not cidrs:
        return False
    for c in cidrs:
        try:
            if ip_obj in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False


@ui_bp.post("/partials/rules/test")
def test_url_rule_match():
    ctx = _ctx()
    method = (request.form.get("method", "GET") or "GET").strip().upper()
    host = _normalize_host(request.form.get("host", "app.example.com"))
    raw_url = request.form.get("url", "/").strip() or "/"
    ua = request.form.get("ua", "Mozilla/5.0").strip()
    test_header_name = request.form.get("header_name", "").strip().lower()
    test_header_value = request.form.get("header_value", "").strip()
    test_client_ip_str = request.form.get("client_ip", "").strip()
    test_http_version = (request.form.get("http_version", "HTTP/2.0") or "HTTP/2.0").strip()
    test_content_length_raw = request.form.get("content_length", "").strip()
    test_cookie_raw = request.form.get("cookie", "").strip()

    test_ip_obj = None
    test_country = ""
    test_asn = ""
    if test_client_ip_str:
        try:
            test_ip_obj = ipaddress.ip_address(test_client_ip_str)
            geoip = ctx.get("geoip")
            if geoip is not None:
                cc, asn_org = geoip.lookup(str(test_ip_obj))
                test_country = (cc or "").upper()
                if asn_org:
                    test_asn = asn_org.split(" ", 1)[0].upper()
        except ValueError:
            test_ip_obj = None

    test_cookies: dict[str, str] = {}
    if test_cookie_raw:
        for seg in test_cookie_raw.split(";"):
            if "=" in seg:
                ck, cv = seg.split("=", 1)
                ck = ck.strip()
                if ck:
                    test_cookies[ck] = cv.strip()

    test_cl_val: int | None = None
    if test_content_length_raw:
        try:
            parsed_cl = int(test_content_length_raw)
            if parsed_cl >= 0:
                test_cl_val = parsed_cl
        except ValueError:
            test_cl_val = None

    if "?" in raw_url:
        raw_path, raw_query = raw_url.split("?", 1)
    else:
        raw_path, raw_query = raw_url, ""
    if not raw_path.startswith("/"):
        raw_path = "/" + raw_path

    p1 = _lenient_decode_pass(raw_path, False)
    p2 = _lenient_decode_pass(p1, False)
    clean_p2 = posixpath.normpath(p2.replace("\\", "/"))
    if not clean_p2.startswith("/"):
        clean_p2 = "/" + clean_p2
    clean_p2_low = clean_p2.lower()
    path_candidates = list(dict.fromkeys([raw_path, p1, p2, clean_p2]))

    q1 = _lenient_decode_pass(raw_query, True)
    q2 = _lenient_decode_pass(q1, True)
    query_candidates = list(dict.fromkeys([raw_query, q1, q2])) if raw_query else [""]

    combined_candidates = []
    for p in path_candidates:
        for q in query_candidates:
            combined_candidates.append(f"{p}?{q}" if q else p)

    now_ts = int(time.time())
    with ctx["db"].fairway_session() as session:
        rows = [
            _model_dict(r)
            for r in session.scalars(
                select(URLRule).where(URLRule.enabled == 1).order_by(URLRule.id)
            )
        ]
    matches: list[dict[str, Any]] = []
    for r in rows:
        exp_at = int(r.get("expires_at") or 0)
        if exp_at > 0 and exp_at <= now_ts:
            continue
        methods = [m.upper() for m in json.loads(r["methods_json"] or "[]")]
        if methods and method not in methods:
            continue
        inc_hosts = json.loads(r["include_hosts_json"] or "[]")
        if inc_hosts and not host_matches_patterns(host, inc_hosts):
            continue
        exc_hosts = json.loads(r["exclude_hosts_json"] or "[]")
        if exc_hosts and host_matches_patterns(host, exc_hosts):
            continue
        inc_paths = [p.lower() for p in json.loads(r.get("include_paths_json") or "[]") if p]
        if inc_paths and not any(clean_p2_low.startswith(p) for p in inc_paths):
            continue
        exc_paths = [p.lower() for p in json.loads(r.get("exclude_paths_json") or "[]") if p]
        if exc_paths and any(clean_p2_low.startswith(p) for p in exc_paths):
            continue
        inc_cidrs = json.loads(r.get("include_cidrs_json") or "[]")
        if inc_cidrs and not _ip_in_cidrs(test_ip_obj, inc_cidrs):
            continue
        exc_cidrs = json.loads(r.get("exclude_cidrs_json") or "[]")
        if exc_cidrs and _ip_in_cidrs(test_ip_obj, exc_cidrs):
            continue
        inc_countries = [c.upper() for c in json.loads(r.get("include_countries_json") or "[]") if c]
        if inc_countries and test_country not in inc_countries:
            continue
        exc_countries = [c.upper() for c in json.loads(r.get("exclude_countries_json") or "[]") if c]
        if exc_countries and test_country in exc_countries:
            continue
        inc_asns = [a.upper() for a in json.loads(r.get("include_asns_json") or "[]") if a]
        if inc_asns and test_asn not in inc_asns:
            continue
        exc_asns = [a.upper() for a in json.loads(r.get("exclude_asns_json") or "[]") if a]
        if exc_asns and test_asn in exc_asns:
            continue

        target = r["target"]
        mtype = r["match_type"]
        negate = bool(r.get("negate"))
        patterns = json.loads(r["patterns_json"] or "[]")
        matched_pat: str | None = None
        matched_cand: str | None = None
        raw_hit = False

        if target == "content_length":
            if mtype == "missing":
                raw_hit = test_cl_val is None
                if raw_hit:
                    matched_pat, matched_cand = "(missing)", "(none)"
            elif test_cl_val is not None:
                for p in patterns:
                    if _eval_content_length_pat(test_cl_val, p):
                        raw_hit = True
                        matched_pat, matched_cand = p, str(test_cl_val)
                        break
        else:
            targets: list[str] = []
            if target == "path":
                targets = path_candidates
            elif target == "query":
                targets = query_candidates if raw_query else []
            elif target == "path_and_query":
                targets = combined_candidates
            elif target == "user_agent":
                targets = [ua] if ua else []
            elif target == "header":
                rule_hdr = (r["header_name"] or "").strip().lower()
                if not rule_hdr:
                    continue
                if rule_hdr == test_header_name and test_header_value:
                    targets = [test_header_value]
            elif target == "http_version":
                targets = [test_http_version] if test_http_version else []
            elif target == "cookie":
                cname = (r["header_name"] or "").strip()
                if cname:
                    if cname in test_cookies and test_cookies[cname]:
                        targets = [test_cookies[cname]]
                elif test_cookie_raw:
                    targets = [test_cookie_raw]
            else:
                continue

            if mtype == "missing":
                raw_hit = not targets
                if raw_hit:
                    matched_pat, matched_cand = "(missing)", "(empty)"
            else:
                for t in targets:
                    lt = t.lower()
                    for p in patterns:
                        hit = False
                        if mtype == "prefix":
                            hit = lt.startswith(p.lower())
                        elif mtype == "contains_ci":
                            hit = p.lower() in lt
                        elif mtype == "exact":
                            hit = t == p
                        elif mtype == "regex":
                            hit = bool(re.search(p, t))
                        if hit:
                            raw_hit = True
                            matched_pat = p
                            matched_cand = t
                            break
                    if raw_hit:
                        break

        final_hit = (not raw_hit) if negate else raw_hit
        if final_hit:
            rule_dict = dict(r)
            rule_dict["matched_pattern"] = (
                f"NOT ({', '.join(patterns) or mtype})" if negate else (matched_pat or mtype)
            )
            rule_dict["matched_candidate"] = matched_cand or "(negated match)"
            matches.append(rule_dict)

    def _rule_prec(r_dict: dict[str, Any]) -> tuple[int, str]:
        if r_dict.get("dry_run"):
            return (6, r_dict["id"])
        order = {
            "allow": 0,
            "instant_ban": 1,
            "block_and_count": 2,
            "block": 3,
            "challenge": 4,
            "log_only": 5,
        }
        return (order.get(r_dict.get("action", ""), 7), r_dict["id"])

    matches.sort(key=_rule_prec)

    return render_template(
        "partials/rule_test_result.html",
        method=method,
        host=host,
        normalized_path=clean_p2,
        decoded_path=p2,
        decoded_query=q2,
        test_client_ip=test_client_ip_str,
        test_country=test_country,
        test_asn=test_asn,
        matched_rule=matches[0] if matches else None,
        matches=matches,
    )


@ui_bp.get("/rules/export")
def export_rules_yaml():
    scope = request.args.get("scope", "full")
    if scope == "rules":
        yaml_text = dump_rules_only_yaml(_ctx()["db"])
        filename = "fairway-rules.yaml"
    else:
        yaml_text = export_yaml(_ctx()["db"])
        filename = "fairway-config.yaml"
    return Response(
        yaml_text,
        status=200,
        mimetype="application/x-yaml",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@ui_bp.post("/rules/yaml/validate")
def validate_rules_yaml_editor():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    scope = request.form.get("scope", "rules")
    replace = request.form.get("replace", "") in ("1", "true", "on")
    sections = {"url_rules", "scenarios"} if scope == "rules" else None
    try:
        diff = validate_yaml_diff(
            ctx["db"], yaml_text, replace=replace, sections=sections
        )
        return render_template(
            "partials/yaml_validate_result.html", ok=True, diff=diff, applied=False
        )
    except Exception as exc:
        return _render_yaml_error(exc)


@ui_bp.post("/rules/yaml/apply")
def apply_rules_yaml_editor():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    scope = request.form.get("scope", "rules")
    replace = request.form.get("replace", "") in ("1", "true", "on")
    sections = {"url_rules", "scenarios"} if scope == "rules" else None
    try:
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
        msg = (
            f"Applied YAML ({counts['url_rules']} URL rules, {counts['scenarios']} scenarios)"
            if scope == "rules"
            else f"Applied full YAML ({counts['url_rules']} rules, {counts['scenarios']} scenarios, {counts['blocklists']} feeds, {counts['allowlists']} allowlists)"
        )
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


@ui_bp.post("/rules/import")
def import_rules_yaml():
    ctx = _ctx()
    yaml_text = ""
    if "yaml_file" in request.files and request.files["yaml_file"].filename:
        yaml_text = request.files["yaml_file"].read().decode("utf-8", errors="replace")
    else:
        yaml_text = request.form.get("yaml_text", "")
    replace = request.form.get("replace", "") in ("1", "true", "on")

    status_code = 200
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
        status_code = 400

    if request.headers.get("HX-Request"):
        return _render_with_toast(
            "partials/rules_content.html", msg, level, **_query_rules()
        ), status_code
    return redirect(url_for("ui.rules"))


# ---------------------------------------------------------------------------
# 8. Settings (Allowlists, Tokens, Retention, Notifications, Backup)
# ---------------------------------------------------------------------------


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
        f"API token '{meta['name']}' created — copy it now",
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


# ---------------------------------------------------------------------------
# 9. Compute Challenge Policies, Global Settings & Live Preview
# ---------------------------------------------------------------------------

STARTER_POW_POLICY_YAML = """name: Public Web Compute Challenge
difficulty: 4
mode: auto
include_hosts:
  - app.example.com
exclude_hosts: []
exempt_paths:
  - /robots.txt
  - /favicon.ico
  - /.well-known/
  - /healthz
exempt_user_agents: []
exempt_static_assets: true
enabled: true
dry_run: true
"""


def _validate_pow_policy_form(form) -> tuple[dict[str, Any] | None, str | None]:
    name = form.get("name", "").strip()
    if not name:
        return None, "Policy name is required"
    try:
        difficulty = int(form.get("difficulty", "4") or "4")
    except ValueError:
        return None, "Difficulty must be an integer between 1 and 8"
    if difficulty < 1 or difficulty > 8:
        return None, "Difficulty must be between 1 and 8"

    mode = (form.get("mode", "auto") or "auto").strip().lower()
    if mode not in ("auto", "interactive"):
        return None, "Mode must be 'auto' or 'interactive'"

    include_hosts = _parse_token_list(form.get("include_hosts", ""), lower=True)
    exclude_hosts = _parse_token_list(form.get("exclude_hosts", ""), lower=True)
    raw_exempt_paths = form.get("exempt_paths", "")
    exempt_paths = [
        p.strip()
        for p in re.split(r"[\r\n,]+", raw_exempt_paths)
        if p.strip()
    ]
    exempt_user_agents = _parse_token_list(form.get("exempt_user_agents", ""))
    exempt_static_assets = (
        1 if form.get("exempt_static_assets", "") in ("1", "true", "on") else 0
    )
    dry_run = 1 if form.get("dry_run", "") in ("1", "true", "on") else 0

    return {
        "name": name,
        "difficulty": difficulty,
        "mode": mode,
        "include_hosts": include_hosts,
        "exclude_hosts": exclude_hosts,
        "exempt_paths": exempt_paths,
        "exempt_user_agents": exempt_user_agents,
        "exempt_static_assets": exempt_static_assets,
        "dry_run": dry_run,
    }, None


def _query_pow(*, tab_override: str | None = None):
    ctx = _ctx()
    db = ctx["db"]
    now = int(time.time())
    since_24h = now - 86400

    tab = tab_override or request.args.get("tab") or request.form.get("tab") or "policies"
    if tab == "visual":
        tab = "policies"
    if tab not in ("policies", "settings", "yaml"):
        tab = "policies"
    from_tab = request.args.get("from", "policies")
    if from_tab not in ("policies", "settings"):
        from_tab = "policies"

    policies: list[dict[str, Any]] = []
    with db.fairway_session() as s_session:
        for r in s_session.scalars(select(PowPolicy).order_by(PowPolicy.id.asc())):
            inc = json.loads(r.include_hosts_json or "[]")
            exc = json.loads(r.exclude_hosts_json or "[]")
            if not inc:
                specificity = "catch_all"
            elif any(h.startswith("*.") for h in inc) and not any(
                not h.startswith("*.") for h in inc
            ):
                specificity = "wildcard"
            else:
                specificity = "exact"
            pol_mode = str(r.mode or "auto").strip().lower()
            if pol_mode not in ("auto", "interactive"):
                pol_mode = "auto"
            policies.append(
                {
                    "id": r.id,
                    "name": r.name,
                    "difficulty": int(r.difficulty or 4),
                    "mode": pol_mode,
                    "include_hosts": inc,
                    "exclude_hosts": exc,
                    "exempt_paths": json.loads(r.exempt_paths_json or "[]"),
                    "exempt_user_agents": json.loads(r.exempt_user_agents_json or "[]"),
                    "exempt_static_assets": bool(r.exempt_static_assets),
                    "enabled": bool(r.enabled),
                    "dry_run": bool(r.dry_run),
                    "specificity": specificity,
                }
            )

        challenge_rules_count = int(
            s_session.scalar(
                select(func.count())
                .select_from(URLRule)
                .where(URLRule.enabled == 1, URLRule.action == "challenge")
            )
            or 0
        )
        challenge_feeds_count = int(
            s_session.scalar(
                select(func.count())
                .select_from(Blocklist)
                .where(Blocklist.enabled == 1, Blocklist.action == "challenge")
            )
            or 0
        )
        challenge_decisions_count = int(
            s_session.scalar(
                select(func.count())
                .select_from(Decision)
                .where(
                    Decision.action == "challenge",
                    or_(Decision.expires_at == 0, Decision.expires_at > now),
                )
            )
            or 0
        )

    with db.logs_session() as l_session:
        pow_stats = l_session.execute(
            select(
                func.sum(case((AccessLog.action == "challenge_issued", 1), else_=0)).label("issued"),
                func.sum(case((AccessLog.action == "challenge_passed", 1), else_=0)).label("passed"),
                func.sum(case((AccessLog.action == "challenge_failed", 1), else_=0)).label("failed"),
            ).where(
                AccessLog.ts >= since_24h,
                AccessLog.action.in_(
                    ("challenge_issued", "challenge_passed", "challenge_failed")
                ),
            )
        ).one()
    issued_24h = int(pow_stats.issued or 0)
    passed_24h = int(pow_stats.passed or 0)
    failed_24h = int(pow_stats.failed or 0)
    pass_rate = round((passed_24h / issued_24h) * 100.0, 1) if issued_24h > 0 else 0.0

    settings_all = db.get_all_settings()
    yaml_doc = export_pow_yaml(db) if tab == "yaml" else ""
    total_policies = len(policies)
    enabled_policies = sum(1 for p in policies if p["enabled"])
    pg: dict[str, Any] | None = None
    if tab == "policies":
        policies, pg = _paginate_list(policies, request.values, default_per_page=25)

    return {
        "tab": tab,
        "from_tab": from_tab,
        "policies": policies,
        "total_policies": total_policies,
        "enabled_policies": enabled_policies,
        "pg": pg,
        "per_page": pg["per_page"] if pg else 25,
        "issued_24h": issued_24h,
        "passed_24h": passed_24h,
        "failed_24h": failed_24h,
        "pass_rate": pass_rate,
        "challenge_rules_count": challenge_rules_count,
        "challenge_feeds_count": challenge_feeds_count,
        "challenge_decisions_count": challenge_decisions_count,
        "s": settings_all,
        "yaml_doc": yaml_doc,
        "default_exempt_paths": DEFAULT_POW_EXEMPT_PATHS,
    }


def _pow_replace_url(data: dict[str, Any]) -> dict[str, str]:
    params: dict[str, Any] = {"tab": data["tab"]}
    if data["tab"] == "yaml":
        params["from"] = data["from_tab"]
    pg_stub = data["pg"] or {"page": 1, "per_page": 25, "default_per_page": 25}
    return _replace_url_headers(
        "ui.compute_challenge",
        params,
        pg_stub,
        defaults={"tab": "policies", "from": "policies"},
    )


@ui_bp.get("/pow")
def compute_challenge():
    data = _query_pow()
    return render_template(
        "pow.html",
        page="pow",
        page_title="Compute Challenge",
        page_subtitle="Proof-of-Work browser challenges that stop automated scrapers without CAPTCHAs.",
        **data,
    )


@ui_bp.get("/partials/pow/content")
def partial_pow_content():
    data = _query_pow()
    resp = make_response(render_template("partials/pow_policies_content.html", **data))
    resp.headers.update(_pow_replace_url(data))
    return resp


@ui_bp.get("/partials/pow/policies/new")
def partial_new_pow_policy_modal():
    mode = request.args.get("mode", "form")
    if mode not in ("form", "yaml"):
        mode = "form"
    return render_template(
        "partials/pow_policy_modal.html",
        policy=None,
        policy_yaml=STARTER_POW_POLICY_YAML,
        initial_mode=mode,
        default_exempt_paths=DEFAULT_POW_EXEMPT_PATHS,
    )


@ui_bp.get("/partials/pow/policies/<policy_id>/edit")
def partial_edit_pow_policy_modal(policy_id: str):
    with _ctx()["db"].fairway_session() as session:
        row_obj = session.get(PowPolicy, policy_id)
        row = _model_dict(row_obj) if row_obj is not None else None
    if row is None:
        return Response("Challenge policy not found", status=404)
    pol_mode = str(row.get("mode") or "auto").strip().lower()
    if pol_mode not in ("auto", "interactive"):
        pol_mode = "auto"
    policy = {
        "id": row["id"],
        "name": row["name"],
        "difficulty": int(row["difficulty"] or 4),
        "mode": pol_mode,
        "include_hosts": json.loads(row["include_hosts_json"] or "[]"),
        "exclude_hosts": json.loads(row["exclude_hosts_json"] or "[]"),
        "exempt_paths": json.loads(row["exempt_paths_json"] or "[]"),
        "exempt_user_agents": json.loads(row["exempt_user_agents_json"] or "[]"),
        "exempt_static_assets": bool(row["exempt_static_assets"]),
        "enabled": bool(row["enabled"]),
        "dry_run": bool(row["dry_run"]),
    }
    mode = request.args.get("mode", "form")
    if mode not in ("form", "yaml"):
        mode = "form"
    return render_template(
        "partials/pow_policy_modal.html",
        policy=policy,
        policy_yaml=dump_pow_policy_yaml(row),
        initial_mode=mode,
        default_exempt_paths=DEFAULT_POW_EXEMPT_PATHS,
    )


@ui_bp.post("/pow/policies")
def create_pow_policy():
    ctx = _ctx()
    parsed, err = _validate_pow_policy_form(request.form)
    if err or parsed is None:
        return _render_with_toast(
            "partials/pow_policies_content.html",
            err or "Invalid challenge policy",
            "error",
            **_query_pow(tab_override="visual"),
        ), 400

    slug = re.sub(r"[^a-z0-9]+", "_", parsed["name"].lower()).strip("_") or "policy"
    pol_id = f"pow_{slug}_{secrets.token_hex(2)}"
    with ctx["db"].fairway_tx() as session:
        session.add(
            PowPolicy(
                id=pol_id,
                name=parsed["name"],
                difficulty=parsed["difficulty"],
                mode=parsed["mode"],
                include_hosts_json=json.dumps(parsed["include_hosts"]),
                exclude_hosts_json=json.dumps(parsed["exclude_hosts"]),
                exempt_paths_json=json.dumps(parsed["exempt_paths"]),
                exempt_user_agents_json=json.dumps(parsed["exempt_user_agents"]),
                exempt_static_assets=parsed["exempt_static_assets"],
                enabled=1,
                dry_run=parsed["dry_run"],
            )
        )
    ctx["cache"].mark_pow_dirty()
    return _render_with_toast(
        "partials/pow_policies_content.html",
        f"Created challenge policy '{parsed['name']}'",
        "success",
        **_query_pow(tab_override="visual"),
    )


@ui_bp.post("/pow/policies/<policy_id>/edit")
def edit_pow_policy(policy_id: str):
    ctx = _ctx()
    parsed, err = _validate_pow_policy_form(request.form)
    if err or parsed is None:
        return _render_with_toast(
            "partials/pow_policies_content.html",
            err or "Invalid challenge policy",
            "error",
            **_query_pow(tab_override="visual"),
        ), 400

    with ctx["db"].fairway_tx() as session:
        res = session.execute(
            update(PowPolicy)
            .where(PowPolicy.id == policy_id)
            .values(
                name=parsed["name"],
                difficulty=parsed["difficulty"],
                mode=parsed["mode"],
                include_hosts_json=json.dumps(parsed["include_hosts"]),
                exclude_hosts_json=json.dumps(parsed["exclude_hosts"]),
                exempt_paths_json=json.dumps(parsed["exempt_paths"]),
                exempt_user_agents_json=json.dumps(parsed["exempt_user_agents"]),
                exempt_static_assets=parsed["exempt_static_assets"],
                dry_run=parsed["dry_run"],
            )
        )
        if res.rowcount == 0:
            return _render_with_toast(
                "partials/pow_policies_content.html",
                "Challenge policy not found",
                "error",
                **_query_pow(tab_override="visual"),
            ), 404
    ctx["cache"].mark_pow_dirty()
    return _render_with_toast(
        "partials/pow_policies_content.html",
        f"Saved challenge policy '{parsed['name']}'",
        "success",
        **_query_pow(tab_override="visual"),
    )


@ui_bp.post("/pow/policies/yaml")
def create_pow_policy_yaml():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    try:
        names = upsert_pow_policy_from_yaml(ctx["db"], yaml_text, cache=ctx["cache"])
    except Exception as exc:
        return _render_yaml_error(
            exc, toast_prefix="Invalid YAML: ", retarget="#pow-policy-yaml-error"
        )
    msg = (
        f"Created challenge policy '{names[0]}'"
        if len(names) == 1
        else f"Imported {len(names)} challenge policies"
    )
    return _render_with_toast(
        "partials/pow_policies_content.html",
        msg,
        "success",
        **_query_pow(tab_override="visual"),
    )


@ui_bp.post("/pow/policies/<policy_id>/edit-yaml")
def edit_pow_policy_yaml(policy_id: str):
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    try:
        names = upsert_pow_policy_from_yaml(
            ctx["db"], yaml_text, expected_id=policy_id, cache=ctx["cache"]
        )
    except Exception as exc:
        return _render_yaml_error(
            exc, toast_prefix="Invalid YAML: ", retarget="#pow-policy-yaml-error"
        )
    return _render_with_toast(
        "partials/pow_policies_content.html",
        f"Saved challenge policy '{names[0]}'",
        "success",
        **_query_pow(tab_override="visual"),
    )


@ui_bp.post("/pow/policies/<policy_id>/update")
def update_pow_policy(policy_id: str):
    ctx = _ctx()
    toggle = request.form.get("toggle")
    with ctx["db"].fairway_tx() as session:
        if toggle == "enabled":
            session.execute(
                update(PowPolicy)
                .where(PowPolicy.id == policy_id)
                .values(enabled=case((PowPolicy.enabled == 1, 0), else_=1))
            )
        elif toggle == "dry_run":
            session.execute(
                update(PowPolicy)
                .where(PowPolicy.id == policy_id)
                .values(dry_run=case((PowPolicy.dry_run == 1, 0), else_=1))
            )
        elif toggle == "mode":
            session.execute(
                update(PowPolicy)
                .where(PowPolicy.id == policy_id)
                .values(
                    mode=case(
                        (PowPolicy.mode == "interactive", "auto"),
                        else_="interactive",
                    )
                )
            )
    ctx["cache"].mark_pow_dirty()
    return _render_with_toast(
        "partials/pow_policies_content.html",
        "Challenge policy updated",
        "success",
        **_query_pow(tab_override="visual"),
    )


@ui_bp.delete("/pow/policies/<policy_id>")
def delete_pow_policy(policy_id: str):
    ctx = _ctx()
    with ctx["db"].fairway_tx() as session:
        session.execute(delete(PowPolicy).where(PowPolicy.id == policy_id))
    ctx["cache"].mark_pow_dirty()
    data = _query_pow(tab_override="visual")
    resp = _render_with_toast(
        "partials/pow_policies_content.html",
        "Challenge policy deleted",
        "success",
        **data,
    )
    resp.headers.update(_pow_replace_url(data))
    return resp


@ui_bp.get("/pow/export")
def export_pow_yaml_route():
    yaml_text = export_pow_yaml(_ctx()["db"])
    return Response(
        yaml_text,
        mimetype="application/x-yaml",
        headers={"Content-Disposition": "attachment; filename=fairway-pow.yaml"},
    )


@ui_bp.post("/pow/yaml/validate")
def validate_pow_yaml_editor():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    replace = request.form.get("replace", "") in ("1", "true", "on")
    try:
        summary = validate_yaml_diff(
            ctx["db"], yaml_text, replace=replace, sections={"pow_policies"}
        )
    except Exception as exc:
        return _render_yaml_error(exc)
    return render_template(
        "partials/yaml_validate_result.html", ok=True, diff=summary, applied=False
    )


@ui_bp.post("/pow/yaml/apply")
def apply_pow_yaml_editor():
    ctx = _ctx()
    yaml_text = request.form.get("yaml_text", "")
    replace = request.form.get("replace", "") in ("1", "true", "on")
    try:
        summary = validate_yaml_diff(
            ctx["db"], yaml_text, replace=replace, sections={"pow_policies"}
        )
        import_yaml(
            ctx["db"],
            yaml_text,
            cache=ctx["cache"],
            replace=replace,
            sections={"pow_policies", "pow"},
        )
    except Exception as exc:
        return _render_yaml_error(exc, toast_prefix="YAML error: ")
    return _render_with_toast(
        "partials/yaml_validate_result.html",
        f"Applied {summary['pow_policies']['total']} challenge policies",
        "success",
        ok=True,
        diff=summary,
        applied=True,
    )


@ui_bp.post("/pow/settings")
def update_pow_settings():
    ctx = _ctx()
    db = ctx["db"]
    managed = db.managed_setting_keys()
    default_difficulty = _parse_int(request.form.get("pow_default_difficulty"), 4, min_val=1, max_val=8)
    default_mode = (request.form.get("pow_default_mode", "auto") or "auto").strip().lower()
    if default_mode not in ("auto", "interactive"):
        default_mode = "auto"
    cookie_ttl_sec = _parse_int(request.form.get("pow_cookie_ttl_sec"), 86400, min_val=60, max_val=30 * 86400)
    challenge_ttl_sec = _parse_int(request.form.get("pow_challenge_ttl_sec"), 300, min_val=30, max_val=3600)
    page_title = (request.form.get("pow_page_title", "").strip() or "Verifying your browser")[:120]
    page_subtitle = (
        request.form.get("pow_page_subtitle", "").strip()
        or "Please wait while we verify your browser."
    )[:240]

    updates = {
        "pow_default_difficulty": str(default_difficulty),
        "pow_default_mode": default_mode,
        "pow_cookie_ttl_sec": str(cookie_ttl_sec),
        "pow_challenge_ttl_sec": str(challenge_ttl_sec),
        "pow_page_title": page_title,
        "pow_page_subtitle": page_subtitle,
    }
    updates = {k: v for k, v in updates.items() if k not in managed}
    db.set_settings_bulk(updates)
    ctx["cache"].mark_pow_dirty()

    if request.headers.get("HX-Request"):
        resp = Response("", status=200)
        resp.headers.update(_toast_headers("Challenge settings saved & queued for fleet sync", "success"))
        return resp
    return redirect(url_for("ui.compute_challenge"))


@ui_bp.post("/pow/rotate-secret")
def rotate_pow_secret():
    ctx = _ctx()
    db = ctx["db"]
    if "pow_secret" not in db.managed_setting_keys():
        db.set_setting("pow_secret", secrets.token_hex(32))
        ctx["cache"].mark_pow_dirty()
    return redirect(url_for("ui.compute_challenge", tab="settings"))


@ui_bp.get("/pow/preview")
def pow_challenge_preview():
    """Live interactive PoW interstitial preview using current branding & difficulty."""
    db = _ctx()["db"]
    s = db.get_all_settings()
    difficulty = _parse_int(
        request.args.get("difficulty") or s.get("pow_default_difficulty"),
        4,
        min_val=1,
        max_val=8,
    )
    mode = (request.args.get("mode") or s.get("pow_default_mode", "auto") or "auto").strip().lower()
    if mode not in ("auto", "interactive"):
        mode = "auto"
    title = request.args.get("title") or s.get("pow_page_title", "Verifying your browser")
    subtitle = request.args.get("subtitle") or s.get(
        "pow_page_subtitle", "Please wait while we verify your browser."
    )
    preview_challenge = "preview." + secrets.token_hex(16)
    preview_ref = "fw-" + secrets.token_hex(4)
    return render_template(
        "pow_preview.html",
        page_title=title,
        page_subtitle=subtitle,
        difficulty=difficulty,
        mode=mode,
        interactive=(mode == "interactive"),
        challenge=preview_challenge,
        ref_id=preview_ref,
    )
