"""Built-in seed catalog index, origin/modification detection, and plain-English rule summaries."""

from __future__ import annotations

from functools import lru_cache
import json
import os
import re
from typing import Any

import yaml

from .yaml_io import (
    discover_seed_files,
    load_and_validate_yaml,
    upsert_scenario_from_yaml,
    upsert_url_rule_from_yaml,
)

_ACRONYMS = {
    "ai": "AI",
    "api": "API",
    "asn": "ASN",
    "cidr": "CIDR",
    "cms": "CMS",
    "cve": "CVE",
    "http": "HTTP",
    "ip": "IP",
    "owasp": "OWASP",
    "php": "PHP",
    "pow": "PoW",
    "rce": "RCE",
    "sql": "SQL",
    "ssh": "SSH",
    "ssrf": "SSRF",
    "ua": "UA",
    "url": "URL",
    "waf": "WAF",
    "xss": "XSS",
}

_KIND_LABELS = {
    "404_probing": "404 responses",
    "auth_bruteforce": "401/403 auth failures",
    "crawl_non_statics": "non-static requests",
    "rate_flood": "requests",
    "5xx_abuse": "5xx server errors",
    "pow_abuse": "PoW challenge failures",
    "ssh_bruteforce": "SSH auth failures",
    "ssh_user_enum": "SSH invalid-user probes",
    "ssh_preauth_scan": "SSH pre-auth scans/disconnects",
    "custom": "matching events",
}


def _fmt_dur(sec: int) -> str:
    s = max(0, int(sec or 0))
    if s == 0:
        return "0s"
    if s % 86400 == 0:
        return f"{s // 86400}d"
    if s % 3600 == 0:
        return f"{s // 3600}h"
    if s % 60 == 0:
        return f"{s // 60}m"
    return f"{s}s"


def _filename_to_pack_label(filepath: str) -> str:
    base = os.path.splitext(os.path.basename(filepath))[0]
    base = re.sub(r"^\d+[-_]+", "", base)
    words = [w for w in re.split(r"[-_]+", base) if w]
    if not words:
        return "Built-in"
    rendered: list[str] = []
    for w in words:
        low = w.lower()
        if low == "and":
            rendered.append("&")
        elif low in _ACRONYMS:
            rendered.append(_ACRONYMS[low])
        else:
            rendered.append(w.capitalize())
    return " ".join(rendered)


def _as_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [str(x) for x in val]
    if isinstance(val, str):
        try:
            parsed = json.loads(val or "[]")
            if isinstance(parsed, list):
                return [str(x) for x in parsed]
        except Exception:
            pass
    return []


def _as_dict(val: Any) -> dict[str, Any]:
    if isinstance(val, dict):
        return val
    if isinstance(val, str):
        try:
            parsed = json.loads(val or "{}")
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {}


def _rule_signature(r: dict[str, Any]) -> tuple[Any, ...]:
    return (
        str(r.get("name") or "").strip(),
        str(r.get("category") or "custom").strip(),
        str(r.get("target") or "path").strip(),
        str(r.get("header_name") or "").strip(),
        str(r.get("match_type") or "prefix").strip(),
        bool(r.get("negate", False)),
        tuple(_as_list(r.get("patterns") if "patterns" in r else r.get("patterns_json"))),
        tuple(m.upper() for m in _as_list(r.get("methods") if "methods" in r else r.get("methods_json"))),
        tuple(_as_list(r.get("include_hosts") if "include_hosts" in r else r.get("include_hosts_json"))),
        tuple(_as_list(r.get("exclude_hosts") if "exclude_hosts" in r else r.get("exclude_hosts_json"))),
        tuple(_as_list(r.get("include_paths") if "include_paths" in r else r.get("include_paths_json"))),
        tuple(_as_list(r.get("exclude_paths") if "exclude_paths" in r else r.get("exclude_paths_json"))),
        tuple(_as_list(r.get("include_countries") if "include_countries" in r else r.get("include_countries_json"))),
        tuple(_as_list(r.get("exclude_countries") if "exclude_countries" in r else r.get("exclude_countries_json"))),
        tuple(_as_list(r.get("include_asns") if "include_asns" in r else r.get("include_asns_json"))),
        tuple(_as_list(r.get("exclude_asns") if "exclude_asns" in r else r.get("exclude_asns_json"))),
        tuple(_as_list(r.get("include_cidrs") if "include_cidrs" in r else r.get("include_cidrs_json"))),
        tuple(_as_list(r.get("exclude_cidrs") if "exclude_cidrs" in r else r.get("exclude_cidrs_json"))),
        str(r.get("action") or "instant_ban").strip(),
        int(r.get("challenge_difficulty") or 0),
        int(r.get("block_status") or 0),
        int(r.get("rate_limit_requests") or 0),
        int(r.get("rate_limit_window_sec") or 0),
        int(r.get("count_threshold") or 3),
        int(r.get("count_window_sec") or 300),
        int(r.get("ban_duration_sec") or 86400),
        bool(r.get("enabled", True)),
        bool(r.get("dry_run", False)),
    )


def _scenario_signature(sc: dict[str, Any]) -> tuple[Any, ...]:
    dist_p = bool(sc.get("distinct_paths", False))
    metric = str(sc.get("metric") or ("distinct_paths" if dist_p else "count")).strip().lower()
    if dist_p and metric == "count":
        metric = "distinct_paths"
    match_obj = _as_dict(sc.get("match") if "match" in sc else sc.get("match_json"))
    default_src = ("ssh",) if str(sc.get("kind") or "").startswith("ssh_") else ("http",)
    src_list = _as_list(sc.get("source_engines") if "source_engines" in sc else sc.get("source_engines_json"))
    tgt_list = _as_list(sc.get("target_engines") if "target_engines" in sc else sc.get("target_engines_json"))
    return (
        str(sc.get("name") or "").strip(),
        str(sc.get("category") or "behavioral").strip(),
        str(sc.get("kind") or "custom").strip(),
        tuple(sorted(s.lower() for s in src_list)) if src_list else default_src,
        tuple(sorted(t.lower() for t in tgt_list)) if (sc.get("action") or "ban") != "challenge" else ("http",),
        str(sc.get("group_by") or "ip").strip(),
        metric,
        json.dumps(match_obj, sort_keys=True, separators=(",", ":")),
        int(sc.get("threshold") or 10),
        int(sc.get("window_sec") or 60),
        bool(sc.get("ignore_static_assets", True)),
        tuple(m.upper() for m in _as_list(sc.get("methods") if "methods" in sc else sc.get("methods_json"))),
        tuple(_as_list(sc.get("include_hosts") if "include_hosts" in sc else sc.get("include_hosts_json"))),
        tuple(_as_list(sc.get("exclude_hosts") if "exclude_hosts" in sc else sc.get("exclude_hosts_json"))),
        tuple(_as_list(sc.get("include_paths") if "include_paths" in sc else sc.get("include_paths_json"))),
        tuple(_as_list(sc.get("exclude_paths") if "exclude_paths" in sc else sc.get("exclude_paths_json"))),
        tuple(_as_list(sc.get("include_countries") if "include_countries" in sc else sc.get("include_countries_json"))),
        tuple(_as_list(sc.get("exclude_countries") if "exclude_countries" in sc else sc.get("exclude_countries_json"))),
        tuple(_as_list(sc.get("include_asns") if "include_asns" in sc else sc.get("include_asns_json"))),
        tuple(_as_list(sc.get("exclude_asns") if "exclude_asns" in sc else sc.get("exclude_asns_json"))),
        tuple(_as_list(sc.get("include_cidrs") if "include_cidrs" in sc else sc.get("include_cidrs_json"))),
        tuple(_as_list(sc.get("exclude_cidrs") if "exclude_cidrs" in sc else sc.get("exclude_cidrs_json"))),
        str(sc.get("action") or "ban").strip(),
        int(sc.get("challenge_difficulty") or 0),
        int(sc.get("ban_duration_sec") or 3600),
        int(sc.get("cooldown_sec") or 0),
        bool(sc.get("enabled", True)),
        bool(sc.get("dry_run", False)),
    )


@lru_cache(maxsize=8)
def get_builtin_catalog(seed_dir: str) -> dict[str, dict[str, dict[str, Any]]]:
    """Load and cache built-in URL rules and scenarios from seed_dir."""
    rules: dict[str, dict[str, Any]] = {}
    scenarios: dict[str, dict[str, Any]] = {}
    if not seed_dir:
        return {"url_rules": rules, "scenarios": scenarios}

    for order_idx, path in enumerate(discover_seed_files(seed_dir)):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw_text = fh.read()
            parsed = load_and_validate_yaml(raw_text)
        except Exception:
            continue
        pack_label = _filename_to_pack_label(path)
        pack_key = os.path.splitext(os.path.basename(path))[0]
        for r in parsed.get("url_rules", []):
            rid = str(r.get("id") or "").strip()
            if rid:
                rules[rid] = {
                    "pack_key": pack_key,
                    "pack_label": pack_label,
                    "pack_order": order_idx,
                    "default": r,
                    "signature": _rule_signature(r),
                }
        for sc in parsed.get("scenarios", []):
            sid = str(sc.get("id") or "").strip()
            if sid:
                scenarios[sid] = {
                    "pack_key": pack_key,
                    "pack_label": pack_label,
                    "pack_order": order_idx,
                    "default": sc,
                    "signature": _scenario_signature(sc),
                }
    return {"url_rules": rules, "scenarios": scenarios}


def summarize_url_rule(item: dict[str, Any]) -> str:
    """Build a concise plain-English one-liner explaining what a URL rule does."""
    action = str(item.get("action") or "instant_ban")
    dur = _fmt_dur(int(item.get("ban_duration_sec") or 0))
    if action == "instant_ban":
        act_str = f"Instant ban ({dur})"
    elif action == "block_and_count":
        th = int(item.get("count_threshold") or 3)
        win = _fmt_dur(int(item.get("count_window_sec") or 300))
        act_str = f"Block & ban ({dur}) after {th} hits/{win}"
    elif action == "block":
        st = int(item.get("block_status") or 0)
        act_str = f"Block (HTTP {st})" if st else "Block request"
    elif action == "challenge":
        diff = int(item.get("challenge_difficulty") or 0)
        act_str = f"PoW challenge (diff {diff})" if diff else "PoW challenge"
    elif action == "rate_limit":
        req_n = int(item.get("rate_limit_requests") or 0)
        win = _fmt_dur(int(item.get("rate_limit_window_sec") or 60))
        act_str = f"Rate limit ({req_n}/{win})"
    elif action == "allow":
        act_str = "Allow & bypass further rules"
    else:
        act_str = action.replace("_", " ").capitalize()

    target = str(item.get("target") or "path")
    if target == "header" and item.get("header_name"):
        target_lbl = f"header '{item['header_name']}'"
    elif target == "cookie" and item.get("header_name"):
        target_lbl = f"cookie '{item['header_name']}'"
    else:
        target_lbl = target.replace("_", " ")

    mtype = str(item.get("match_type") or "prefix")
    neg = "not " if item.get("negate") else ""
    verb_map = {
        "exact": f"equals",
        "prefix": f"starts with",
        "contains": f"contains",
        "regex": f"matches regex",
    }
    verb = verb_map.get(mtype, mtype)
    patterns = _as_list(item.get("patterns") if "patterns" in item else item.get("patterns_json"))
    if patterns:
        shown = ", ".join(p[:32] + ("…" if len(p) > 32 else "") for p in patterns[:2])
        extra = f" (+{len(patterns) - 2} more)" if len(patterns) > 2 else ""
        cond = f"when {target_lbl} {neg}{verb} {shown}{extra}"
    else:
        cond = f"on {target_lbl}"

    notes: list[str] = []
    inc_hosts = _as_list(item.get("include_hosts") if "include_hosts" in item else item.get("include_hosts_json"))
    if inc_hosts:
        notes.append(f"hosts: {', '.join(inc_hosts[:2])}")
    if item.get("dry_run"):
        notes.append("dry-run")
    suffix = f" · {' · '.join(notes)}" if notes else ""
    return f"{act_str} {cond}{suffix}"


def summarize_scenario(sc: dict[str, Any]) -> str:
    """Build a concise plain-English one-liner explaining what a Scenario detects."""
    action = str(sc.get("action") or "ban")
    dur = _fmt_dur(int(sc.get("ban_duration_sec") or 0))
    if action == "challenge":
        diff = int(sc.get("challenge_difficulty") or 0)
        act_str = f"PoW challenge (diff {diff}, {dur})" if diff else f"PoW challenge ({dur})"
    elif action == "log_only":
        act_str = "Alert only"
    else:
        tgt_list = _as_list(sc.get("target_engines") if "target_engines" in sc else sc.get("target_engines_json"))
        if tgt_list:
            scope_lbl = ", ".join(tgt_list)
        else:
            scope_lbl = "all engines"
        act_str = f"Ban on {scope_lbl} ({dur})"

    th = int(sc.get("threshold") or 0)
    win = _fmt_dur(int(sc.get("window_sec") or 60))
    kind = str(sc.get("kind") or "custom")
    kind_lbl = _KIND_LABELS.get(kind, kind.replace("_", " "))
    metric = str(sc.get("metric") or ("distinct_paths" if sc.get("distinct_paths") else "count"))
    if metric == "distinct_paths":
        metric_str = f"{th} distinct {kind_lbl}"
    elif metric == "distinct_ips":
        metric_str = f"{th} distinct IPs ({kind_lbl})"
    elif metric == "distinct_uas":
        metric_str = f"{th} distinct User-Agents ({kind_lbl})"
    elif metric == "distinct_queries":
        metric_str = f"{th} distinct queries ({kind_lbl})"
    elif metric == "distinct_users":
        metric_str = f"{th} distinct usernames ({kind_lbl})"
    elif metric.startswith("distinct_attr:"):
        attr_name = metric[len("distinct_attr:") :].strip() or "attribute"
        metric_str = f"{th} distinct {attr_name} ({kind_lbl})"
    else:
        metric_str = f"{th} {kind_lbl}"

    notes: list[str] = []
    src_list = _as_list(sc.get("source_engines") if "source_engines" in sc else sc.get("source_engines_json"))
    is_non_http = bool(src_list) and "http" not in [s.lower() for s in src_list] and "*" not in src_list
    group_by = str(sc.get("group_by") or "ip")
    if group_by != "ip":
        notes.append(f"per {group_by}")
    if not is_non_http and sc.get("ignore_static_assets"):
        notes.append("ignores static assets")
    if sc.get("dry_run"):
        notes.append("dry-run")
    suffix = f" · {' · '.join(notes)}" if notes else ""
    return f"{act_str} after {metric_str} in {win}{suffix}"


def classify_url_rule(item: dict[str, Any], catalog: dict[str, dict[str, dict[str, Any]]]) -> dict[str, Any]:
    """Attach origin, pack_label, pack_order, is_modified, and plain-English summary to a URLRule dict."""
    entry = catalog.get("url_rules", {}).get(str(item.get("id") or ""))
    if entry is not None:
        item["origin"] = "builtin"
        item["pack_key"] = entry["pack_key"]
        item["pack_label"] = entry["pack_label"]
        item["pack_order"] = entry["pack_order"]
        item["is_modified"] = _rule_signature(item) != entry["signature"]
    else:
        item["origin"] = "custom"
        item["pack_key"] = "custom"
        item["pack_label"] = "Custom Rules"
        item["pack_order"] = -1
        item["is_modified"] = False
    item["summary"] = summarize_url_rule(item)
    return item


def classify_scenario(sc: dict[str, Any], catalog: dict[str, dict[str, dict[str, Any]]]) -> dict[str, Any]:
    """Attach origin, pack_label, pack_order, is_modified, and plain-English summary to a Scenario dict."""
    entry = catalog.get("scenarios", {}).get(str(sc.get("id") or ""))
    if entry is not None:
        sc["origin"] = "builtin"
        sc["pack_key"] = entry["pack_key"]
        sc["pack_label"] = entry["pack_label"]
        sc["pack_order"] = entry["pack_order"]
        sc["is_modified"] = _scenario_signature(sc) != entry["signature"]
    else:
        sc["origin"] = "custom"
        sc["pack_key"] = "custom"
        sc["pack_label"] = "Custom Scenarios"
        sc["pack_order"] = -1
        sc["is_modified"] = False
    sc["summary"] = summarize_scenario(sc)
    return sc


def reset_url_rule_to_default(db, cache, rule_id: str, seed_dir: str) -> bool:
    """Restore a built-in URLRule back to its seed default. Returns True if found and reset."""
    entry = get_builtin_catalog(seed_dir).get("url_rules", {}).get(rule_id)
    if entry is None:
        return False
    yaml_text = yaml.safe_dump(entry["default"], sort_keys=False, allow_unicode=False)
    upsert_url_rule_from_yaml(db, yaml_text, expected_id=rule_id, cache=cache)
    return True


def reset_scenario_to_default(db, cache, sc_id: str, seed_dir: str) -> bool:
    """Restore a built-in Scenario back to its seed default. Returns True if found and reset."""
    entry = get_builtin_catalog(seed_dir).get("scenarios", {}).get(sc_id)
    if entry is None:
        return False
    yaml_text = yaml.safe_dump(entry["default"], sort_keys=False, allow_unicode=False)
    upsert_scenario_from_yaml(db, yaml_text, expected_id=sc_id, cache=cache)
    return True
