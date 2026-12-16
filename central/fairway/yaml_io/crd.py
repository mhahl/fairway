"""Kubernetes CRD & YAML serialization/export helpers."""

import json
from typing import Any

from sqlalchemy import select
import yaml

from ..cache import (
    CF_AUTO_NOTE,
    normalize_source_engines,
    normalize_target_engines,
)
from ..models import Allowlist, Blocklist, Node, PowPolicy, Scenario, URLRule
from ..node_config import get_fleet_engine_config, parse_node_config_json
from .validators import (
    CRD_API_VERSION,
    DEFAULT_POW_EXEMPT_PATHS,
    VALID_POW_MODES,
    _crd_metadata,
    _k8s_dns_name,
    _match_dict_to_camel,
    _val,
)


def blocklist_row_to_yaml_dict(r, *, include_secrets: bool = False) -> dict[str, Any]:
    kind = (_val(r, "kind") or "http").strip().lower()
    action = (_val(r, "action") or "ban").strip().lower()
    targets = list(normalize_target_engines(_val(r, "target_engines_json", "[]")))
    d: dict[str, Any] = {
        "id": _val(r, "id"),
        "name": _val(r, "name"),
        "kind": kind,
        "url": _val(r, "url"),
        "action": action,
    }
    if targets:
        d["target_tags"] = targets
    if kind == "http":
        d["format"] = (_val(r, "format") or "lines").strip().lower()
        if include_secrets and _val(r, "auth_header"):
            d["auth_header"] = _val(r, "auth_header")
    d["enabled"] = bool(_val(r, "enabled"))
    d["refresh_minutes"] = int(_val(r, "refresh_minutes"))
    if kind == "http" or int(_val(r, "min_score") or 0) > 0:
        d["min_score"] = int(_val(r, "min_score") or 0)
    return d


def dump_blocklist_yaml(r, *, include_secrets: bool = False) -> str:
    return yaml.safe_dump(
        blocklist_row_to_yaml_dict(r, include_secrets=include_secrets),
        sort_keys=False,
        allow_unicode=False,
    )


def export_blocklists_yaml(db, *, include_secrets: bool = False) -> str:
    """Export blocklists only (for the Blocklists YAML editor). Never emits auth_header unless opted in."""
    with db.fairway_session() as session:
        rows = session.scalars(select(Blocklist).order_by(Blocklist.id)).all()
    blocklists = [blocklist_row_to_yaml_dict(r, include_secrets=include_secrets) for r in rows]
    doc = {
        "version": 1,
        "blocklists": blocklists,
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=False)


def rule_row_to_yaml_dict(r) -> dict[str, Any]:
    """Serialize a URLRule row as a Kubernetes FairwayURLRule CRD dict."""
    rid = str(_val(r, "id"))
    category = str(_val(r, "category") or "custom")
    spec: dict[str, Any] = {
        "displayName": str(_val(r, "name")),
        "target": _val(r, "target"),
    }
    header_name = _val(r, "header_name") or ""
    if header_name:
        spec["headerName"] = header_name
    spec["matchType"] = _val(r, "match_type")
    if bool(_val(r, "negate", 0)):
        spec["negate"] = True
    spec["patterns"] = json.loads(_val(r, "patterns_json") or "[]")
    spec["methods"] = json.loads(_val(r, "methods_json") or "[]")
    spec["includeHosts"] = json.loads(_val(r, "include_hosts_json") or "[]")
    spec["excludeHosts"] = json.loads(_val(r, "exclude_hosts_json") or "[]")
    for field, col in (
        ("includePaths", "include_paths_json"),
        ("excludePaths", "exclude_paths_json"),
        ("includeCountries", "include_countries_json"),
        ("excludeCountries", "exclude_countries_json"),
        ("includeAsns", "include_asns_json"),
        ("excludeAsns", "exclude_asns_json"),
        ("includeCidrs", "include_cidrs_json"),
        ("excludeCidrs", "exclude_cidrs_json"),
    ):
        vals = json.loads(_val(r, col, "[]") or "[]")
        if vals:
            spec[field] = vals
    spec["action"] = _val(r, "action")
    b_status = int(_val(r, "block_status", 0) or 0)
    if b_status:
        spec["blockStatus"] = b_status
    spec["challengeDifficulty"] = int(_val(r, "challenge_difficulty") or 0)
    rl_req = int(_val(r, "rate_limit_requests", 0) or 0)
    rl_win = int(_val(r, "rate_limit_window_sec", 0) or 0)
    if rl_req and rl_win:
        spec["rateLimitRequests"] = rl_req
        spec["rateLimitWindowSec"] = rl_win
    spec["countThreshold"] = int(_val(r, "count_threshold"))
    spec["countWindowSec"] = int(_val(r, "count_window_sec"))
    spec["banDurationSec"] = int(_val(r, "ban_duration_sec"))
    exp_at = int(_val(r, "expires_at", 0) or 0)
    if exp_at:
        spec["expiresAt"] = exp_at
    spec["enabled"] = bool(_val(r, "enabled"))
    spec["dryRun"] = bool(_val(r, "dry_run"))
    return {
        "apiVersion": CRD_API_VERSION,
        "kind": "FairwayURLRule",
        "metadata": _crd_metadata(rid, labels={"fairway.io/category": category}),
        "spec": spec,
    }


def scenario_row_to_yaml_dict(r) -> dict[str, Any]:
    """Serialize a Scenario row as a Kubernetes FairwayScenario CRD dict."""
    sid = str(_val(r, "id"))
    category = str(_val(r, "category", "behavioral") or "behavioral")
    dist_paths = bool(_val(r, "distinct_paths"))
    metric = str(_val(r, "metric", "count") or "count").strip().lower()
    if dist_paths and metric == "count":
        metric = "distinct_paths"
    elif metric == "distinct_paths":
        dist_paths = True

    default_src = ("ssh",) if str(_val(r, "kind") or "").startswith("ssh_") else ("http",)
    src_engines = list(
        normalize_source_engines(_val(r, "source_engines_json", None), default=default_src)
    )
    tgt_engines = list(normalize_target_engines(_val(r, "target_engines_json", "[]")))

    spec: dict[str, Any] = {
        "displayName": str(_val(r, "name")),
        "kind": _val(r, "kind"),
        "sourceEngines": src_engines,
        "groupBy": str(_val(r, "group_by", "ip") or "ip"),
        "metric": metric,
        "threshold": int(_val(r, "threshold")),
        "windowSec": int(_val(r, "window_sec")),
        "distinctPaths": dist_paths,
        "ignoreStaticAssets": bool(_val(r, "ignore_static_assets")),
    }
    if tgt_engines:
        spec["targetTags"] = tgt_engines
    raw_match = json.loads(_val(r, "match_json", "{}") or "{}")
    if isinstance(raw_match, dict) and raw_match:
        camel_match = _match_dict_to_camel(raw_match)
        if camel_match:
            spec["match"] = camel_match

    methods = json.loads(_val(r, "methods_json", "[]") or "[]")
    if methods:
        spec["methods"] = methods
    spec["includeHosts"] = json.loads(_val(r, "include_hosts_json") or "[]")
    spec["excludeHosts"] = json.loads(_val(r, "exclude_hosts_json") or "[]")
    inc_paths = json.loads(_val(r, "include_paths_json", "[]") or "[]")
    if inc_paths:
        spec["includePaths"] = inc_paths
    spec["excludePaths"] = json.loads(_val(r, "exclude_paths_json") or "[]")
    for field, col in (
        ("includeCountries", "include_countries_json"),
        ("excludeCountries", "exclude_countries_json"),
        ("includeAsns", "include_asns_json"),
        ("excludeAsns", "exclude_asns_json"),
        ("includeCidrs", "include_cidrs_json"),
        ("excludeCidrs", "exclude_cidrs_json"),
    ):
        vals = json.loads(_val(r, col, "[]") or "[]")
        if vals:
            spec[field] = vals
    spec["action"] = _val(r, "action") or "ban"
    spec["challengeDifficulty"] = int(_val(r, "challenge_difficulty") or 0)
    spec["banDurationSec"] = int(_val(r, "ban_duration_sec"))
    cd_sec = int(_val(r, "cooldown_sec", 0) or 0)
    if cd_sec:
        spec["cooldownSec"] = cd_sec
    exp_at = int(_val(r, "expires_at", 0) or 0)
    if exp_at:
        spec["expiresAt"] = exp_at
    spec["enabled"] = bool(_val(r, "enabled"))
    spec["dryRun"] = bool(_val(r, "dry_run"))
    return {
        "apiVersion": CRD_API_VERSION,
        "kind": "FairwayScenario",
        "metadata": _crd_metadata(sid, labels={"fairway.io/category": category}),
        "spec": spec,
    }


def blocklist_row_to_crd_dict(r, *, include_secrets: bool = False) -> dict[str, Any]:
    bid = str(_val(r, "id"))
    kind = (_val(r, "kind") or "http").strip().lower()
    action = (_val(r, "action") or "ban").strip().lower()
    targets = list(normalize_target_engines(_val(r, "target_engines_json", "[]")))
    spec: dict[str, Any] = {
        "displayName": str(_val(r, "name")),
        "kind": kind,
        "url": _val(r, "url"),
        "action": action,
    }
    if targets:
        spec["targetTags"] = targets
    if kind == "http":
        spec["format"] = (_val(r, "format") or "lines").strip().lower()
        if include_secrets and _val(r, "auth_header"):
            spec["authHeader"] = _val(r, "auth_header")
    spec["enabled"] = bool(_val(r, "enabled"))
    spec["refreshMinutes"] = int(_val(r, "refresh_minutes"))
    if kind == "http" or int(_val(r, "min_score") or 0) > 0:
        spec["minScore"] = int(_val(r, "min_score") or 0)
    return {
        "apiVersion": CRD_API_VERSION,
        "kind": "FairwayBlocklist",
        "metadata": _crd_metadata(bid),
        "spec": spec,
    }


def pow_policy_row_to_crd_dict(r) -> dict[str, Any]:
    pid = str(_val(r, "id"))
    pol_mode = str(_val(r, "mode", "auto") or "auto").strip().lower()
    if pol_mode not in VALID_POW_MODES:
        pol_mode = "auto"
    return {
        "apiVersion": CRD_API_VERSION,
        "kind": "FairwayPowPolicy",
        "metadata": _crd_metadata(pid),
        "spec": {
            "displayName": str(_val(r, "name")),
            "difficulty": int(_val(r, "difficulty") or 4),
            "mode": pol_mode,
            "includeHosts": json.loads(_val(r, "include_hosts_json") or "[]"),
            "excludeHosts": json.loads(_val(r, "exclude_hosts_json") or "[]"),
            "exemptPaths": json.loads(_val(r, "exempt_paths_json") or "[]"),
            "exemptUserAgents": json.loads(_val(r, "exempt_user_agents_json") or "[]"),
            "exemptStaticAssets": bool(_val(r, "exempt_static_assets")),
            "enabled": bool(_val(r, "enabled")),
            "dryRun": bool(_val(r, "dry_run")),
        },
    }


def pow_policy_row_to_yaml_dict(r) -> dict[str, Any]:
    pol_mode = str(_val(r, "mode", "auto") or "auto").strip().lower()
    if pol_mode not in VALID_POW_MODES:
        pol_mode = "auto"
    return {
        "id": _val(r, "id"),
        "name": _val(r, "name"),
        "difficulty": int(_val(r, "difficulty") or 4),
        "mode": pol_mode,
        "include_hosts": json.loads(_val(r, "include_hosts_json") or "[]"),
        "exclude_hosts": json.loads(_val(r, "exclude_hosts_json") or "[]"),
        "exempt_paths": json.loads(_val(r, "exempt_paths_json") or "[]"),
        "exempt_user_agents": json.loads(_val(r, "exempt_user_agents_json") or "[]"),
        "exempt_static_assets": bool(_val(r, "exempt_static_assets")),
        "enabled": bool(_val(r, "enabled")),
        "dry_run": bool(_val(r, "dry_run")),
    }


def dump_pow_policy_yaml(r) -> str:
    return yaml.safe_dump(pow_policy_row_to_yaml_dict(r), sort_keys=False, allow_unicode=False)


def export_pow_yaml(db) -> str:
    """Export non-secret PoW settings and pow_policies (never exports pow_secret)."""
    s = db.get_all_settings()
    with db.fairway_session() as session:
        pol_rows = session.scalars(select(PowPolicy).order_by(PowPolicy.id)).all()
    policies = [pow_policy_row_to_yaml_dict(r) for r in pol_rows]
    default_mode = str(s.get("pow_default_mode", "auto") or "auto").strip().lower()
    if default_mode not in VALID_POW_MODES:
        default_mode = "auto"
    doc = {
        "version": 1,
        "pow": {
            "default_difficulty": int(s.get("pow_default_difficulty", "4") or 4),
            "default_mode": default_mode,
            "cookie_ttl_sec": int(s.get("pow_cookie_ttl_sec", "86400") or 86400),
            "challenge_ttl_sec": int(s.get("pow_challenge_ttl_sec", "300") or 300),
            "page_title": s.get("pow_page_title", "Verifying your browser"),
            "page_subtitle": s.get(
                "pow_page_subtitle",
                "Please wait while we verify your browser.",
            ),
        },
        "pow_policies": policies,
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=False)


def dump_url_rule_yaml(r) -> str:
    return yaml.safe_dump(rule_row_to_yaml_dict(r), sort_keys=False, allow_unicode=False)


def dump_scenario_yaml(r) -> str:
    return yaml.safe_dump(scenario_row_to_yaml_dict(r), sort_keys=False, allow_unicode=False)


def export_rules_yaml(db) -> str:
    """Export url_rules and scenarios as multi-document Kubernetes CRD YAML."""
    with db.fairway_session() as session:
        rule_rows = session.scalars(select(URLRule).order_by(URLRule.id)).all()
        sc_rows = session.scalars(select(Scenario).order_by(Scenario.id)).all()
    docs = [rule_row_to_yaml_dict(r) for r in rule_rows] + [
        scenario_row_to_yaml_dict(r) for r in sc_rows
    ]
    if not docs:
        return yaml.safe_dump(
            {
                "apiVersion": CRD_API_VERSION,
                "kind": "FairwayRuleSet",
                "metadata": {"name": "fairway-rules"},
                "spec": {"urlRules": [], "scenarios": []},
            },
            sort_keys=False,
            allow_unicode=False,
        )
    return yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=False)


def export_engine_configs_yaml(db) -> str:
    """Export fleet engine defaults and per-node overrides as FairwayEngineConfig CRDs."""
    fleet_cfg = get_fleet_engine_config(db)
    docs: list[dict[str, Any]] = []
    if fleet_cfg:
        docs.append(
            {
                "apiVersion": CRD_API_VERSION,
                "kind": "FairwayEngineConfig",
                "metadata": {"name": "default"},
                "spec": {"scope": "fleet", "config": fleet_cfg},
            }
        )
    with db.fairway_session() as session:
        nodes = session.scalars(select(Node).order_by(Node.name)).all()
    for n in nodes:
        ncfg = parse_node_config_json(n.config_json)
        desc = (n.description or "").strip()
        if not ncfg and not desc:
            continue
        spec: dict[str, Any] = {"nodeName": n.name, "config": ncfg}
        if desc:
            spec["description"] = desc
        docs.append(
            {
                "apiVersion": CRD_API_VERSION,
                "kind": "FairwayEngineConfig",
                "metadata": {"name": _k8s_dns_name(f"node-{n.name}")},
                "spec": spec,
            }
        )
    if not docs:
        return ""
    return yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=False)


def export_yaml(db, *, include_secrets: bool = False) -> str:
    """Export all config as multi-document Kubernetes CRD YAML (FairwayURLRule, FairwayScenario, etc.)."""
    s = db.get_all_settings()
    with db.fairway_session() as session:
        bl_rows = session.scalars(select(Blocklist).order_by(Blocklist.id)).all()
        rule_rows = session.scalars(select(URLRule).order_by(URLRule.id)).all()
        sc_rows = session.scalars(select(Scenario).order_by(Scenario.id)).all()
        pol_rows = session.scalars(select(PowPolicy).order_by(PowPolicy.id)).all()
        al_rows = session.execute(
            select(Allowlist.cidr, Allowlist.kind, Allowlist.note).order_by(Allowlist.id)
        ).mappings().all()

    default_mode = str(s.get("pow_default_mode", "auto") or "auto").strip().lower()
    if default_mode not in VALID_POW_MODES:
        default_mode = "auto"

    docs: list[dict[str, Any]] = []
    docs.extend(blocklist_row_to_crd_dict(r, include_secrets=include_secrets) for r in bl_rows)
    docs.extend(rule_row_to_yaml_dict(r) for r in rule_rows)
    docs.extend(scenario_row_to_yaml_dict(r) for r in sc_rows)
    docs.append(
        {
            "apiVersion": CRD_API_VERSION,
            "kind": "FairwayPowConfig",
            "metadata": {"name": "default"},
            "spec": {
                "defaultDifficulty": int(s.get("pow_default_difficulty", "4") or 4),
                "defaultMode": default_mode,
                "cookieTtlSec": int(s.get("pow_cookie_ttl_sec", "86400") or 86400),
                "challengeTtlSec": int(s.get("pow_challenge_ttl_sec", "300") or 300),
                "pageTitle": s.get("pow_page_title", "Verifying your browser"),
                "pageSubtitle": s.get(
                    "pow_page_subtitle",
                    "Please wait while we verify your browser.",
                ),
            },
        }
    )
    docs.extend(pow_policy_row_to_crd_dict(r) for r in pol_rows)
    for idx, al in enumerate(al_rows, start=1):
        cidr = str(al["cidr"])
        docs.append(
            {
                "apiVersion": CRD_API_VERSION,
                "kind": "FairwayAllowlist",
                "metadata": {"name": _k8s_dns_name(f"allow-{idx}-{cidr.replace('/', '-')}")},
                "spec": {
                    "cidr": cidr,
                    "kind": al["kind"],
                    "note": al["note"],
                },
            }
        )
    fleet_cfg = get_fleet_engine_config(db)
    if fleet_cfg:
        docs.append(
            {
                "apiVersion": CRD_API_VERSION,
                "kind": "FairwayEngineConfig",
                "metadata": {"name": "default"},
                "spec": {"scope": "fleet", "config": fleet_cfg},
            }
        )
    with db.fairway_session() as session:
        node_rows = session.scalars(select(Node).order_by(Node.name)).all()
    for n in node_rows:
        ncfg = parse_node_config_json(n.config_json)
        desc = (n.description or "").strip()
        if not ncfg and not desc:
            continue
        spec: dict[str, Any] = {"nodeName": n.name, "config": ncfg}
        if desc:
            spec["description"] = desc
        docs.append(
            {
                "apiVersion": CRD_API_VERSION,
                "kind": "FairwayEngineConfig",
                "metadata": {"name": _k8s_dns_name(f"node-{n.name}")},
                "spec": spec,
            }
        )
    return yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=False)
