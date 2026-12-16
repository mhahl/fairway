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

from ..cache import (
    normalize_source_engines,
    normalize_tags,
    normalize_target_engines,
    normalize_target_selectors,
)
from ..engine import host_matches_patterns
from ..mgmt_api import ALL_API_SCOPES, create_api_token, serialize_api_token
from ..node_config import (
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
from ..rule_catalog import (
    classify_scenario,
    classify_url_rule,
    get_builtin_catalog,
    reset_scenario_to_default,
    reset_url_rule_to_default,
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
    Setting,
    URLRule,
)
from ..feeds import (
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
from ..yaml_io import (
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
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


@ui_bp.app_template_filter("fmt_compact")
def fmt_compact(val: int | float | None) -> str:
    n = int(val or 0)
    abs_n = abs(n)
    if abs_n >= 1_000_000_000:
        return f"{n / 1_000_000_000:.2f}".rstrip("0").rstrip(".") + "B"
    if abs_n >= 1_000_000:
        return f"{n / 1_000_000:.2f}".rstrip("0").rstrip(".") + "M"
    if abs_n >= 10_000:
        return f"{n / 1_000:.1f}".rstrip("0").rstrip(".") + "K"
    return f"{n:,}"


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
    "instant_ban": "Instant ban",
    "block_and_count": "Block & ban",
    "block": "Block",
    "challenge": "PoW challenge",
    "ban": "Ban",
    "allow": "Allow",
    "log_only": "Log only",
    # Access Log outcomes
    "blocked": "Blocked",
    "allowed": "Allowed",
    "challenge_issued": "Challenge sent",
    "challenge_passed": "Challenge passed",
    "challenge_failed": "Challenge failed",
    "rule_allow": "Allowed by rule",
    "dry_run_rule": "Dry-run match",
    "trusted_proxy": "Trusted proxy",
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


def _list_fleet_tags(db) -> list[str]:
    """Return sorted unique user-defined Engine Tags across all nodes."""
    tags: set[str] = set()
    with db.fairway_session() as session:
        for raw_json in session.scalars(select(Node.tags_json)).all():
            tags.update(normalize_tags(raw_json))
    return sorted(tags)


def _parse_engine_config_form(form, *, is_fleet: bool = False) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "dry_run": form.get("dry_run", "").strip(),
        "enforce_blocklists": form.get("enforce_blocklists", "").strip(),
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


def _list_active_services(db) -> list[dict[str, str]]:
    """Return ordered active telemetry services (always http + ssh, plus dynamic engines)."""
    from ..engines import format_service_label

    found: set[str] = {"http", "ssh"}
    with db.logs_session() as l_sess:
        for eng in l_sess.scalars(select(SecurityEvent.engine).distinct()).all():
            e = str(eng or "").strip().lower()
            if e:
                found.add(e)
    with db.fairway_session() as session:
        for raw_src in session.scalars(select(Scenario.source_engines_json)).all():
            for s in normalize_source_engines(raw_src):
                if s and s != "*":
                    found.add(s)
    ordered = ["http", "ssh"] + sorted(s for s in found if s not in ("http", "ssh"))
    return [{"id": svc, "label": format_service_label(svc)} for svc in ordered]
