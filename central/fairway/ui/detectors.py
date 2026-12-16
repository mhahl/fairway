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
from ..yaml_io import _validate_and_normalize_match_dict, is_valid_scenario_metric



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
    default_src = ("ssh",) if kind.startswith("ssh_") else ("http",)
    raw_src_engine = (form.get("source_engines", "") or "").strip().lower()
    if raw_src_engine == "__custom__":
        raw_src_engine = (form.get("source_engine_custom") or "").strip().lower()
    if raw_src_engine in ("*", "all"):
        source_engines = ["*"]
    elif raw_src_engine:
        norm_src = normalize_service_name(raw_src_engine)
        if not norm_src or not SERVICE_NAME_RE.match(norm_src):
            return None, f"Invalid detection source service '{raw_src_engine}' (use lowercase letters, digits, '_', or '-')"
        source_engines = [norm_src]
    else:
        source_engines = list(default_src)

    group_by = (form.get("group_by", "ip") or "ip").strip().lower()
    metric = (form.get("metric", "") or "").strip().lower()
    if metric == "distinct_attr":
        attr_key = (form.get("distinct_attr_key") or "").strip().lower()
        if not attr_key:
            return None, "Attribute name is required when using distinct attribute metric"
        metric = f"distinct_attr:{attr_key}"
    action = (form.get("action", "ban") or "ban").strip().lower()
    if source_engines and "http" not in source_engines and "*" not in source_engines and action == "challenge":
        return None, "Compute Challenge (PoW) is only supported on HTTP scenarios"
    raw_target_scope = form.get("target_tags") if "target_tags" in form else form.get("target_engines", "")
    try:
        target_engines = list(normalize_target_selectors(raw_target_scope, strict=True))
    except ValueError as exc:
        return None, str(exc)
    if action == "challenge" and target_engines == ["host"]:
        return None, "Compute Challenge (PoW) is not supported on host-only targets"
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
    if not is_valid_scenario_metric(metric):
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
    ev_types = _parse_token_list(form.get("match_event_types", ""), lower=True)
    if ev_types:
        raw_match["event_types"] = ev_types
    services = _parse_token_list(form.get("match_services", ""), lower=True)
    if services:
        raw_match["services"] = services
    usernames = _parse_token_list(form.get("match_usernames", ""), lower=True)
    if usernames:
        raw_match["usernames"] = usernames
    exc_usernames = _parse_token_list(form.get("match_exclude_usernames", ""), lower=True)
    if exc_usernames:
        raw_match["exclude_usernames"] = exc_usernames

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
        "source_engines": source_engines,
        "target_engines": target_engines,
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
    raw_tab = tab_override or request.args.get("tab") or request.form.get("tab") or "detectors"
    tab = "yaml" if raw_tab == "yaml" else "detectors"

    yaml_scope = (request.args.get("scope") or request.form.get("scope") or "rules").strip()
    if yaml_scope not in ("rules", "full"):
        yaml_scope = "rules"
    from_tab = "detectors"

    raw_dtype = (
        request.args.get("detector_type")
        or (request.form.get("detector_type") if read_form_filters else "")
        or ""
    ).strip().lower()
    if not raw_dtype and tab_override is None:
        if raw_tab == "url_rules":
            raw_dtype = "url_rule"
        elif raw_tab == "scenarios":
            raw_dtype = "scenario"
    detector_type_filter = raw_dtype if raw_dtype in ("all", "url_rule", "scenario") else "all"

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
    engine_filter = (
        request.args.get("service")
        or request.args.get("engine")
        or (request.form.get("service") if read_form_filters else "")
        or (request.form.get("engine") if read_form_filters else "")
        or "all"
    ).strip().lower()
    if engine_filter != "all" and not SERVICE_NAME_RE.match(engine_filter):
        engine_filter = "all"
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
        item["detector_type"] = "url_rule"
        item["uid"] = f"url:{item['id']}"
        item["service"] = "http"
        item["source_engines"] = ["http"]
        item["target_engines"] = []
        item["target_tags"] = []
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
    scenario_engine_counts = {"all": 0, "http": 0, "ssh": 0}
    for sc in scenario_rows:
        sc["category"] = sc.get("category") or "behavioral"
        sc["group_by"] = sc.get("group_by") or "ip"
        default_src = ("ssh",) if str(sc.get("kind") or "").startswith("ssh_") else ("http",)
        sc["source_engines"] = list(
            normalize_source_engines(sc.get("source_engines_json"), default=default_src)
        )
        sc["target_engines"] = list(normalize_target_selectors(sc.get("target_engines_json")))
        sc["target_tags"] = sc["target_engines"]
        sc["source_engine_primary"] = (
            "ssh"
            if sc["source_engines"] == ["ssh"]
            else ("all" if "*" in sc["source_engines"] else "http")
        )
        sc["detector_type"] = "scenario"
        sc["uid"] = f"sc:{sc['id']}"
        sc["service"] = (
            "ssh"
            if sc["source_engines"] == ["ssh"]
            else ("multi" if "*" in sc["source_engines"] else "http")
        )
        sc["target_scope_label"] = ", ".join(sc["target_tags"]) if sc["target_tags"] else ""
        scenario_engine_counts["all"] += 1
        if "*" in sc["source_engines"] or "http" in sc["source_engines"]:
            scenario_engine_counts["http"] += 1
        if "*" in sc["source_engines"] or "ssh" in sc["source_engines"]:
            scenario_engine_counts["ssh"] += 1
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
        sc["hits_24h"] = sc["alerts_24h"]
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
        if engine_filter != "all":
            srcs = sc.get("source_engines") or ["http"]
            if "*" not in srcs and engine_filter not in srcs:
                continue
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

    # Build unified Detectors list (URL rules + Scenarios) filtered by service & detector_type
    all_detectors_raw = [*all_url_rules, *all_scenarios]
    active_services = _list_active_services(db)
    service_counts: dict[str, int] = {"all": len(all_detectors_raw)}
    for svc_item in active_services:
        service_counts[svc_item["id"]] = 0
    unified_origin_counts = {"all": 0, "custom": 0, "builtin": 0, "modified": 0}
    for d in all_detectors_raw:
        srcs = d.get("source_engines") or ["http"]
        if "*" in srcs:
            for svc_item in active_services:
                service_counts[svc_item["id"]] = service_counts.get(svc_item["id"], 0) + 1
        else:
            for s in srcs:
                service_counts[s] = service_counts.get(s, 0) + 1
        unified_origin_counts["all"] += 1
        unified_origin_counts[d["origin"]] += 1
        if d.get("is_modified"):
            unified_origin_counts["modified"] += 1

    detectors: list[dict[str, Any]] = []
    if detector_type_filter in ("all", "url_rule") and engine_filter in ("all", "http"):
        detectors.extend(url_rules)
    if detector_type_filter in ("all", "scenario"):
        detectors.extend(scenarios)
    _sort_items(detectors, hits_key="hits_24h")

    has_active_filter = bool(
        q_low
        or category_filter
        or action_filter
        or status_filter != "all"
        or origin_filter != "all"
        or engine_filter != "all"
        or detector_type_filter != "all"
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
            grp["ids_csv"] = ",".join(str(x.get("uid") or x["id"]) for x in grp["entries"])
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
    filtered_detectors = len(detectors)
    pg_src = request.values if read_form_filters else request.args
    pg: dict[str, Any] | None = None
    if tab == "detectors":
        detectors, pg = _paginate_list(detectors, pg_src, default_per_page=25)

    detector_groups = _build_groups(detectors, hits_key="hits_24h")
    all_categories = sorted(categories_set | scenario_categories_set)

    return {
        "tab": tab,
        "detectors": detectors,
        "detector_groups": detector_groups,
        "url_rules": url_rules,
        "scenarios": scenarios,
        "url_rule_groups": detector_groups,
        "scenario_groups": detector_groups,
        "total_detectors": len(all_detectors_raw),
        "total_url_rules": len(all_url_rules),
        "total_scenarios": len(all_scenarios),
        "filtered_detectors": filtered_detectors,
        "filtered_url_rules": filtered_url_rules,
        "filtered_scenarios": filtered_scenarios,
        "origin_counts": unified_origin_counts,
        "service_counts": service_counts,
        "active_services": active_services,
        "scenario_engine_counts": service_counts,
        "engine_filter": engine_filter,
        "detector_type_filter": detector_type_filter,
        "pg": pg,
        "per_page": pg["per_page"] if pg else 25,
        "categories": all_categories,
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
        "service": data.get("engine_filter", "all"),
        "detector_type": data.get("detector_type_filter", "all"),
        "action": data["action_filter"],
        "sort": data["sort_by"],
        "view": data["view_mode"],
    }
    if data["tab"] == "yaml":
        params["scope"] = data["yaml_scope"]
        pg_stub = {"page": 1, "per_page": 25, "default_per_page": 25}
    else:
        pg_stub = data["pg"]
    return _replace_url_headers(
        "ui.rules",
        params,
        pg_stub,
        defaults={
            "tab": "detectors",
            "status": "all",
            "origin": "all",
            "service": "all",
            "detector_type": "all",
            "action": "",
            "sort": "custom_first",
            "view": "grouped",
            "scope": "rules",
        },
    )


@ui_bp.get("/rules")
def rules():
    data = _query_rules()
    return render_template(
        "rules.html",
        page="rules",
        page_title="Detectors",
        page_subtitle="Unified edge rules and behavioral scenarios across HTTP and SSH engines.",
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
    default_src = ("ssh",) if str(sc.get("kind") or "").startswith("ssh_") else ("http",)
    sc["source_engines"] = list(
        normalize_source_engines(sc.get("source_engines_json"), default=default_src)
    )
    sc_targets = list(normalize_target_selectors(sc.get("target_engines_json")))
    sc["target_engines"] = sc_targets
    sc["target_tags"] = sc_targets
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
        page_title="New URL rule",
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
    req_engine = (request.args.get("source") or request.args.get("engine") or "").strip().lower()
    req_kind = (request.args.get("kind") or ("ssh_bruteforce" if req_engine == "ssh" else "404_probing")).strip()
    is_ssh_new = req_engine == "ssh" or req_kind.startswith("ssh_")
    sc = {
        "id": "",
        "name": "",
        "category": "ssh" if is_ssh_new else "behavioral",
        "kind": req_kind,
        "source_engines": ["ssh"] if is_ssh_new else ["http"],
        "target_engines": [],
        "group_by": "ip",
        "metric": "count" if is_ssh_new else "distinct_paths",
        "match": {},
        "threshold": 6 if is_ssh_new else 20,
        "window_sec": 300 if is_ssh_new else 60,
        "distinct_paths": False if is_ssh_new else True,
        "ignore_static_assets": False if is_ssh_new else True,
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
        page_title="New behavioral scenario",
        is_new=True,
        scenario=sc,
        fleet_tags=_list_fleet_tags(_ctx()["db"]),
        active_services=_list_active_services(_ctx()["db"]),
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
        fleet_tags=_list_fleet_tags(db),
        active_services=_list_active_services(db),
        scenario_yaml=dump_scenario_yaml(raw),
        editor_mode=(request.args.get("mode") or "form").strip().lower(),
        has_scope=has_scope,
        alerts_24h=alerts_24h,
        recent_alerts=recent_alerts,
        saved_notice=(request.args.get("saved") or "").strip(),
        error_notice=(request.args.get("error") or "").strip(),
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
    sc_ids: list[str] = []
    seen_rules: set[str] = set()
    seen_scs: set[str] = set()
    for tok in tokens:
        if not tok:
            continue
        if tok.startswith("sc:"):
            sid = tok[3:]
            if sid and sid not in seen_scs:
                seen_scs.add(sid)
                sc_ids.append(sid)
        else:
            rid = tok[4:] if tok.startswith("url:") else tok
            if rid and rid not in seen_rules:
                seen_rules.add(rid)
                rule_ids.append(rid)
        if len(rule_ids) + len(sc_ids) >= 200:
            break

    if not rule_ids and not sc_ids:
        return _render_with_toast(
            "partials/rules_content.html",
            "No detectors selected",
            "error",
            **_query_rules(tab_override="detectors", read_form_filters=True),
        ), 400

    affected = 0
    with db.fairway_tx() as session:
        if op == "enable":
            if rule_ids:
                affected += int(session.execute(update(URLRule).where(URLRule.id.in_(rule_ids)).values(enabled=1)).rowcount or 0)
            if sc_ids:
                affected += int(session.execute(update(Scenario).where(Scenario.id.in_(sc_ids)).values(enabled=1)).rowcount or 0)
            msg = f"Enabled {affected} {'detector' if affected == 1 else 'detectors'}"
        elif op == "disable":
            if rule_ids:
                affected += int(session.execute(update(URLRule).where(URLRule.id.in_(rule_ids)).values(enabled=0)).rowcount or 0)
            if sc_ids:
                affected += int(session.execute(update(Scenario).where(Scenario.id.in_(sc_ids)).values(enabled=0)).rowcount or 0)
            msg = f"Disabled {affected} {'detector' if affected == 1 else 'detectors'}"
        elif op == "dry_run_on":
            if rule_ids:
                affected += int(session.execute(update(URLRule).where(URLRule.id.in_(rule_ids)).values(dry_run=1)).rowcount or 0)
            if sc_ids:
                affected += int(session.execute(update(Scenario).where(Scenario.id.in_(sc_ids)).values(dry_run=1)).rowcount or 0)
            msg = f"Set {affected} {'detector' if affected == 1 else 'detectors'} to Dry-Run"
        elif op == "dry_run_off":
            if rule_ids:
                affected += int(session.execute(update(URLRule).where(URLRule.id.in_(rule_ids)).values(dry_run=0)).rowcount or 0)
            if sc_ids:
                affected += int(session.execute(update(Scenario).where(Scenario.id.in_(sc_ids)).values(dry_run=0)).rowcount or 0)
            msg = f"Set {affected} {'detector' if affected == 1 else 'detectors'} to Enforcing"
        elif op == "set_action":
            if rule_ids:
                affected += int(
                    session.execute(
                        update(URLRule).where(URLRule.id.in_(rule_ids)).values(action=target_action)
                    ).rowcount or 0
                )
            msg = f"Updated action to {target_action} on {affected} edge {'rule' if affected == 1 else 'rules'}"
        else:
            if rule_ids:
                affected += int(session.execute(delete(URLRule).where(URLRule.id.in_(rule_ids))).rowcount or 0)
            if sc_ids:
                affected += int(session.execute(delete(Scenario).where(Scenario.id.in_(sc_ids))).rowcount or 0)
            msg = f"Deleted {affected} {'detector' if affected == 1 else 'detectors'}"

    cache.mark_rules_dirty()
    return _render_with_toast(
        "partials/rules_content.html",
        msg,
        "success",
        **_query_rules(tab_override="detectors", read_form_filters=True),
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
                source_engines_json=json.dumps(parsed["source_engines"]),
                target_engines_json=json.dumps(parsed["target_engines"]),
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
                source_engines_json=json.dumps(parsed["source_engines"]),
                target_engines_json=json.dumps(parsed["target_engines"]),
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
                source_engines_json=row.get("source_engines_json") or '["http"]',
                target_engines_json=row.get("target_engines_json") or "[]",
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
