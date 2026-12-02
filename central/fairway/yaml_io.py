"""YAML configuration seed loader, exporter, and importer."""

import ipaddress
import json
import logging
import os
import re
import secrets
import time
from typing import Any

import yaml

logger = logging.getLogger(__name__)

from .feeds import (
    VALID_FEED_FORMATS,
    VALID_FEED_KINDS,
    parse_auth_header,
    parse_geo_tokens,
)

VALID_TARGETS = {"path", "query", "path_and_query", "user_agent", "header"}
VALID_MATCH_TYPES = {"prefix", "contains_ci", "exact", "regex"}
VALID_RULE_ACTIONS = {"instant_ban", "block_and_count", "log_only"}
VALID_HTTP_METHODS = {
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
    "TRACE",
    "CONNECT",
}
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
VALID_SCENARIO_KINDS = {
    "404_probing",
    "auth_bruteforce",
    "crawl_non_statics",
    "rate_flood",
    "5xx_abuse",
}
VALID_ALLOWLIST_KINDS = {"allow", "trusted_proxy"}


def validate_re2_regex(pattern: str) -> None:
    """Validate regex syntax and reject Python/PCRE features unsupported by Go's RE2 engine."""
    re.compile(pattern)

    i = 0
    n = len(pattern)
    in_class = False
    class_start = -1
    prev_unescaped = ""

    while i < n:
        c = pattern[i]
        if c == "\\":
            if i + 1 < n:
                nxt = pattern[i + 1]
                if not in_class and "1" <= nxt <= "9":
                    raise ValueError(
                        f"Regex pattern is not RE2-compatible (backreference \\{nxt} unsupported): {pattern}"
                    )
                i += 2
                prev_unescaped = ""
                continue
            i += 1
            prev_unescaped = ""
            continue

        if in_class:
            if c == "]" and i > class_start:
                in_class = False
            i += 1
            prev_unescaped = ""
            continue

        if c == "[":
            in_class = True
            class_start = i + 1
            if class_start < n and pattern[class_start] == "^":
                class_start += 1
            i += 1
            prev_unescaped = ""
            continue

        if c == "(" and i + 1 < n and pattern[i + 1] == "?":
            rest = pattern[i + 2 :]
            if rest.startswith(("=", "!", "<=", "<!")):
                raise ValueError(
                    f"Regex pattern is not RE2-compatible (lookahead/lookbehind unsupported): {pattern}"
                )
            if rest.startswith("P="):
                raise ValueError(
                    f"Regex pattern is not RE2-compatible (named backreference unsupported): {pattern}"
                )
            if rest.startswith(">"):
                raise ValueError(
                    f"Regex pattern is not RE2-compatible (atomic group unsupported): {pattern}"
                )
            if rest.startswith("("):
                raise ValueError(
                    f"Regex pattern is not RE2-compatible (conditional expression unsupported): {pattern}"
                )

        if c == "+" and prev_unescaped in ("*", "+", "?", "}"):
            raise ValueError(
                f"Regex pattern is not RE2-compatible (possessive quantifier '{prev_unescaped}+' unsupported): {pattern}"
            )

        if c == "?" and prev_unescaped == "(":
            prev_unescaped = ""
        else:
            prev_unescaped = c
        i += 1


def _validate_data(data: Any) -> dict:
    if not isinstance(data, dict):
        raise ValueError("YAML root must be a mapping")
    version = data.get("version", 1)
    if version != 1:
        raise ValueError(f"Unsupported YAML config version: {version}")

    for bl in data.get("blocklists", []):
        if not isinstance(bl, dict) or not bl.get("id") or not bl.get("name") or not bl.get("url"):
            raise ValueError("Each blocklist must include id, name, and url")
        kind = str(bl.get("kind", "http")).strip().lower()
        if kind not in VALID_FEED_KINDS:
            raise ValueError(f"Invalid blocklist kind: {kind}")
        fmt = str(bl.get("format", "lines")).strip().lower()
        if fmt not in VALID_FEED_FORMATS:
            raise ValueError(f"Invalid blocklist format: {fmt}")
        url_val = str(bl["url"]).strip()
        if kind == "http":
            if not url_val.startswith(("http://", "https://")):
                raise ValueError(f"Blocklist {bl.get('id')} URL must start with http:// or https://")
        else:
            parse_geo_tokens(kind, url_val)
        auth_hdr = str(bl.get("auth_header", "")).strip()
        if auth_hdr:
            parse_auth_header(auth_hdr)
        if int(bl.get("refresh_minutes", 60)) < 1:
            raise ValueError(f"Blocklist {bl.get('id')} refresh_minutes must be >= 1")
        if int(bl.get("min_score", 0)) < 0:
            raise ValueError(f"Blocklist {bl.get('id')} min_score must be >= 0")

    for rule in data.get("url_rules", []):
        if not isinstance(rule, dict) or not rule.get("id") or not rule.get("name"):
            raise ValueError("Each url_rule must include id and name")
        if rule.get("target") not in VALID_TARGETS:
            raise ValueError(f"Invalid url_rule target: {rule.get('target')}")
        header_name = str(rule.get("header_name", "")).strip()
        if rule.get("target") == "header":
            if not header_name or not HEADER_NAME_RE.match(header_name):
                raise ValueError(
                    f"url_rule {rule.get('id')} with target='header' requires a valid header_name"
                )
        if rule.get("match_type") not in VALID_MATCH_TYPES:
            raise ValueError(f"Invalid url_rule match_type: {rule.get('match_type')}")
        if rule.get("action", "instant_ban") not in VALID_RULE_ACTIONS:
            raise ValueError(f"Invalid url_rule action: {rule.get('action')}")
        methods = rule.get("methods", [])
        if not isinstance(methods, list):
            raise ValueError(f"url_rule {rule.get('id')} methods must be a list")
        for m in methods:
            if str(m).strip().upper() not in VALID_HTTP_METHODS:
                raise ValueError(f"Invalid HTTP method in url_rule {rule.get('id')}: {m}")
        patterns = rule.get("patterns", [])
        if not isinstance(patterns, list) or not patterns:
            raise ValueError(f"url_rule {rule.get('id')} must have a non-empty patterns list")
        if rule.get("match_type") == "regex":
            for p in patterns:
                validate_re2_regex(str(p))

    for sc in data.get("scenarios", []):
        if not isinstance(sc, dict) or not sc.get("id") or not sc.get("name"):
            raise ValueError("Each scenario must include id and name")
        if sc.get("kind") not in VALID_SCENARIO_KINDS:
            raise ValueError(f"Invalid scenario kind: {sc.get('kind')}")

    for al in data.get("allowlists", []):
        if not isinstance(al, dict) or not al.get("cidr"):
            raise ValueError("Each allowlist entry must include cidr")
        ipaddress.ip_network(str(al["cidr"]).strip(), strict=False)
        if al.get("kind", "allow") not in VALID_ALLOWLIST_KINDS:
            raise ValueError(f"Invalid allowlist kind: {al.get('kind')}")

    return data


def import_yaml(
    db,
    yaml_text: str,
    cache=None,
    replace: bool = False,
    *,
    sections: set[str] | None = None,
) -> dict[str, int]:
    """Parse, validate, and apply a YAML configuration into fairway.db.

    If `sections` is provided (e.g. {'url_rules', 'scenarios'}), only those sections
    are replaced/imported so editing rules YAML never touches blocklists/allowlists.
    """
    parsed = yaml.safe_load(yaml_text)
    data = _validate_data(parsed)
    now = int(time.time())
    counts = {"blocklists": 0, "url_rules": 0, "scenarios": 0, "allowlists": 0}
    active = sections if sections is not None else {"blocklists", "url_rules", "scenarios", "allowlists"}

    with db.fairway_tx() as conn:
        if replace:
            if "blocklists" in active:
                conn.execute("DELETE FROM blocklists")
            if "url_rules" in active:
                conn.execute("DELETE FROM url_rules")
            if "scenarios" in active:
                conn.execute("DELETE FROM scenarios")
            if "allowlists" in active:
                conn.execute("DELETE FROM allowlists")

        for bl in (data.get("blocklists", []) if "blocklists" in active else []):
            kind = str(bl.get("kind", "http")).strip().lower()
            fmt = str(bl.get("format", "lines")).strip().lower() if kind == "http" else "lines"
            auth_hdr = str(bl.get("auth_header", "")).strip() if kind == "http" else ""
            url_val = str(bl["url"]).strip()
            if kind in ("geo_country", "geo_asn"):
                url_val = ",".join(parse_geo_tokens(kind, url_val))
            conn.execute(
                """
                INSERT INTO blocklists(
                    id, name, kind, url, format, auth_header,
                    enabled, refresh_minutes, min_score
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    kind = excluded.kind,
                    url = excluded.url,
                    format = excluded.format,
                    auth_header = excluded.auth_header,
                    enabled = excluded.enabled,
                    refresh_minutes = excluded.refresh_minutes,
                    min_score = excluded.min_score,
                    etag = CASE
                        WHEN blocklists.url != excluded.url
                          OR blocklists.format != excluded.format
                          OR blocklists.kind != excluded.kind
                          OR blocklists.min_score != excluded.min_score
                        THEN '' ELSE blocklists.etag END,
                    last_modified = CASE
                        WHEN blocklists.url != excluded.url
                          OR blocklists.format != excluded.format
                          OR blocklists.kind != excluded.kind
                          OR blocklists.min_score != excluded.min_score
                        THEN '' ELSE blocklists.last_modified END
                """,
                (
                    str(bl["id"]),
                    str(bl["name"]).strip(),
                    kind,
                    url_val,
                    fmt,
                    auth_hdr,
                    1 if bl.get("enabled", True) else 0,
                    max(1, int(bl.get("refresh_minutes", 60))),
                    max(0, int(bl.get("min_score", 0))),
                ),
            )
            counts["blocklists"] += 1

        for rule in (data.get("url_rules", []) if "url_rules" in active else []):
            header_name = (
                str(rule.get("header_name", "")).strip()
                if rule.get("target") == "header"
                else ""
            )
            methods = [
                str(m).strip().upper()
                for m in rule.get("methods", [])
                if str(m).strip()
            ]
            include_hosts = [
                str(h).strip().lower()
                for h in rule.get("include_hosts", [])
                if str(h).strip()
            ]
            exclude_hosts = [
                str(h).strip().lower()
                for h in rule.get("exclude_hosts", [])
                if str(h).strip()
            ]
            conn.execute(
                """
                INSERT INTO url_rules(
                    id, name, category, target, header_name, match_type, patterns_json,
                    methods_json, include_hosts_json, exclude_hosts_json, action,
                    count_threshold, count_window_sec, ban_duration_sec, enabled, dry_run
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    category = excluded.category,
                    target = excluded.target,
                    header_name = excluded.header_name,
                    match_type = excluded.match_type,
                    patterns_json = excluded.patterns_json,
                    methods_json = excluded.methods_json,
                    include_hosts_json = excluded.include_hosts_json,
                    exclude_hosts_json = excluded.exclude_hosts_json,
                    action = excluded.action,
                    count_threshold = excluded.count_threshold,
                    count_window_sec = excluded.count_window_sec,
                    ban_duration_sec = excluded.ban_duration_sec,
                    enabled = excluded.enabled,
                    dry_run = excluded.dry_run
                """,
                (
                    str(rule["id"]),
                    str(rule["name"]),
                    str(rule.get("category", "custom")),
                    str(rule["target"]),
                    header_name,
                    str(rule["match_type"]),
                    json.dumps([str(p) for p in rule.get("patterns", [])]),
                    json.dumps(methods),
                    json.dumps(include_hosts),
                    json.dumps(exclude_hosts),
                    str(rule.get("action", "instant_ban")),
                    int(rule.get("count_threshold", 3)),
                    int(rule.get("count_window_sec", 300)),
                    int(rule.get("ban_duration_sec", 86400)),
                    1 if rule.get("enabled", True) else 0,
                    1 if rule.get("dry_run", False) else 0,
                ),
            )
            counts["url_rules"] += 1

        for sc in (data.get("scenarios", []) if "scenarios" in active else []):
            inc_hosts = [
                str(h).strip().lower()
                for h in sc.get("include_hosts", [])
                if str(h).strip()
            ]
            exc_hosts = [
                str(h).strip().lower()
                for h in sc.get("exclude_hosts", [])
                if str(h).strip()
            ]
            exc_paths = [
                str(p).strip()
                for p in sc.get("exclude_paths", [])
                if str(p).strip()
            ]
            conn.execute(
                """
                INSERT INTO scenarios(
                    id, name, kind, threshold, window_sec, distinct_paths,
                    ignore_static_assets, include_hosts_json, exclude_hosts_json,
                    exclude_paths_json, ban_duration_sec, enabled, dry_run
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    kind = excluded.kind,
                    threshold = excluded.threshold,
                    window_sec = excluded.window_sec,
                    distinct_paths = excluded.distinct_paths,
                    ignore_static_assets = excluded.ignore_static_assets,
                    include_hosts_json = excluded.include_hosts_json,
                    exclude_hosts_json = excluded.exclude_hosts_json,
                    exclude_paths_json = excluded.exclude_paths_json,
                    ban_duration_sec = excluded.ban_duration_sec,
                    enabled = excluded.enabled,
                    dry_run = excluded.dry_run
                """,
                (
                    str(sc["id"]),
                    str(sc["name"]),
                    str(sc["kind"]),
                    int(sc["threshold"]),
                    int(sc["window_sec"]),
                    1 if sc.get("distinct_paths", False) else 0,
                    1 if sc.get("ignore_static_assets", True) else 0,
                    json.dumps(inc_hosts),
                    json.dumps(exc_hosts),
                    json.dumps(exc_paths),
                    int(sc.get("ban_duration_sec", 14400)),
                    1 if sc.get("enabled", True) else 0,
                    1 if sc.get("dry_run", False) else 0,
                ),
            )
            counts["scenarios"] += 1

        for al in (data.get("allowlists", []) if "allowlists" in active else []):
            norm_cidr = str(ipaddress.ip_network(str(al["cidr"]).strip(), strict=False))
            conn.execute(
                """
                INSERT INTO allowlists(cidr, kind, note, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cidr) DO UPDATE SET
                    kind = excluded.kind,
                    note = excluded.note
                """,
                (
                    norm_cidr,
                    str(al.get("kind", "allow")),
                    str(al.get("note", "")),
                    now,
                ),
            )
            counts["allowlists"] += 1

    if cache is not None:
        if active == {"url_rules", "scenarios"}:
            cache.mark_rules_dirty()
        elif active == {"blocklists"}:
            cache.mark_blocklists_dirty()
        else:
            cache.mark_dirty()
    return counts


def blocklist_row_to_yaml_dict(r) -> dict[str, Any]:
    kind = (r["kind"] or "http").strip().lower()
    d: dict[str, Any] = {
        "id": r["id"],
        "name": r["name"],
        "kind": kind,
        "url": r["url"],
    }
    if kind == "http":
        d["format"] = (r["format"] or "lines").strip().lower()
        if r["auth_header"]:
            d["auth_header"] = r["auth_header"]
    d["enabled"] = bool(r["enabled"])
    d["refresh_minutes"] = int(r["refresh_minutes"])
    if kind == "http" or int(r["min_score"]) > 0:
        d["min_score"] = int(r["min_score"])
    return d


def dump_blocklist_yaml(r) -> str:
    return yaml.safe_dump(blocklist_row_to_yaml_dict(r), sort_keys=False, allow_unicode=False)


def export_blocklists_yaml(db) -> str:
    """Export blocklists only (for the Blocklists YAML editor)."""
    conn = db.get_fairway_conn()
    blocklists = [
        blocklist_row_to_yaml_dict(r)
        for r in conn.execute("SELECT * FROM blocklists ORDER BY id").fetchall()
    ]
    doc = {
        "version": 1,
        "blocklists": blocklists,
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=False)


def rule_row_to_yaml_dict(r) -> dict[str, Any]:
    return {
        "id": r["id"],
        "name": r["name"],
        "category": r["category"],
        "target": r["target"],
        "header_name": r["header_name"],
        "match_type": r["match_type"],
        "patterns": json.loads(r["patterns_json"]),
        "methods": json.loads(r["methods_json"] or "[]"),
        "include_hosts": json.loads(r["include_hosts_json"] or "[]"),
        "exclude_hosts": json.loads(r["exclude_hosts_json"] or "[]"),
        "action": r["action"],
        "count_threshold": int(r["count_threshold"]),
        "count_window_sec": int(r["count_window_sec"]),
        "ban_duration_sec": int(r["ban_duration_sec"]),
        "enabled": bool(r["enabled"]),
        "dry_run": bool(r["dry_run"]),
    }


def scenario_row_to_yaml_dict(r) -> dict[str, Any]:
    return {
        "id": r["id"],
        "name": r["name"],
        "kind": r["kind"],
        "threshold": int(r["threshold"]),
        "window_sec": int(r["window_sec"]),
        "distinct_paths": bool(r["distinct_paths"]),
        "ignore_static_assets": bool(r["ignore_static_assets"]),
        "include_hosts": json.loads(r["include_hosts_json"] or "[]"),
        "exclude_hosts": json.loads(r["exclude_hosts_json"] or "[]"),
        "exclude_paths": json.loads(r["exclude_paths_json"] or "[]"),
        "ban_duration_sec": int(r["ban_duration_sec"]),
        "enabled": bool(r["enabled"]),
        "dry_run": bool(r["dry_run"]),
    }


def dump_url_rule_yaml(r) -> str:
    return yaml.safe_dump(rule_row_to_yaml_dict(r), sort_keys=False, allow_unicode=False)


def dump_scenario_yaml(r) -> str:
    return yaml.safe_dump(scenario_row_to_yaml_dict(r), sort_keys=False, allow_unicode=False)


def export_rules_yaml(db) -> str:
    """Export url_rules and scenarios only (for the Rules & Scenarios YAML editor)."""
    conn = db.get_fairway_conn()
    url_rules = [
        rule_row_to_yaml_dict(r)
        for r in conn.execute("SELECT * FROM url_rules ORDER BY id").fetchall()
    ]
    scenarios = [
        scenario_row_to_yaml_dict(r)
        for r in conn.execute("SELECT * FROM scenarios ORDER BY id").fetchall()
    ]
    doc = {
        "version": 1,
        "url_rules": url_rules,
        "scenarios": scenarios,
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=False)


def export_yaml(db) -> str:
    """Export blocklists, url_rules, scenarios, and allowlists to YAML."""
    conn = db.get_fairway_conn()
    blocklists = [
        blocklist_row_to_yaml_dict(r)
        for r in conn.execute("SELECT * FROM blocklists ORDER BY id").fetchall()
    ]

    url_rules = [
        rule_row_to_yaml_dict(r)
        for r in conn.execute("SELECT * FROM url_rules ORDER BY id").fetchall()
    ]
    scenarios = [
        scenario_row_to_yaml_dict(r)
        for r in conn.execute("SELECT * FROM scenarios ORDER BY id").fetchall()
    ]

    allowlists = [
        {
            "cidr": r["cidr"],
            "kind": r["kind"],
            "note": r["note"],
        }
        for r in conn.execute("SELECT cidr, kind, note FROM allowlists ORDER BY id").fetchall()
    ]

    doc = {
        "version": 1,
        "blocklists": blocklists,
        "url_rules": url_rules,
        "scenarios": scenarios,
        "allowlists": allowlists,
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=False)


def validate_yaml_diff(
    db,
    yaml_text: str,
    *,
    replace: bool = True,
    sections: set[str] | None = None,
) -> dict[str, Any]:
    """Validate YAML and compute added/updated/removed summary without modifying the DB."""
    parsed = yaml.safe_load(yaml_text)
    data = _validate_data(parsed)
    active = sections if sections is not None else {"blocklists", "url_rules", "scenarios", "allowlists"}
    conn = db.get_fairway_conn()

    summary: dict[str, Any] = {}
    if "url_rules" in active:
        existing = {r["id"] for r in conn.execute("SELECT id FROM url_rules").fetchall()}
        incoming = {str(r["id"]) for r in data.get("url_rules", [])}
        summary["url_rules"] = {
            "total": len(incoming),
            "added": len(incoming - existing),
            "updated": len(incoming & existing),
            "removed": len(existing - incoming) if replace else 0,
        }
    if "scenarios" in active:
        existing = {r["id"] for r in conn.execute("SELECT id FROM scenarios").fetchall()}
        incoming = {str(s["id"]) for s in data.get("scenarios", [])}
        summary["scenarios"] = {
            "total": len(incoming),
            "added": len(incoming - existing),
            "updated": len(incoming & existing),
            "removed": len(existing - incoming) if replace else 0,
        }
    if "blocklists" in active:
        existing = {r["id"] for r in conn.execute("SELECT id FROM blocklists").fetchall()}
        incoming = {str(b["id"]) for b in data.get("blocklists", [])}
        summary["blocklists"] = {
            "total": len(incoming),
            "added": len(incoming - existing),
            "updated": len(incoming & existing),
            "removed": len(existing - incoming) if replace else 0,
        }
    if "allowlists" in active:
        existing = {r["cidr"] for r in conn.execute("SELECT cidr FROM allowlists").fetchall()}
        incoming = {
            str(ipaddress.ip_network(str(a["cidr"]).strip(), strict=False))
            for a in data.get("allowlists", [])
        }
        summary["allowlists"] = {
            "total": len(incoming),
            "added": len(incoming - existing),
            "updated": len(incoming & existing),
            "removed": len(existing - incoming) if replace else 0,
        }
    return summary


def upsert_url_rule_from_yaml(
    db,
    yaml_text: str,
    *,
    expected_id: str | None = None,
    cache=None,
) -> list[str]:
    """Parse, validate, and upsert one or more URL rules from YAML.

    Accepts either a single rule mapping (`name: ...`) or a `url_rules: [...]` document.
    When `expected_id` is provided, pins the edited rule's ID so editing never creates an orphan.
    """
    parsed = yaml.safe_load(yaml_text)
    if isinstance(parsed, dict) and "url_rules" in parsed:
        rules_list = parsed.get("url_rules")
        if not isinstance(rules_list, list) or not rules_list:
            raise ValueError("url_rules must be a non-empty list")
    elif isinstance(parsed, dict):
        rules_list = [parsed]
    elif isinstance(parsed, list) and parsed:
        rules_list = parsed
    else:
        raise ValueError("YAML must be a URL rule mapping or a url_rules list")

    if expected_id is not None:
        if len(rules_list) != 1 or not isinstance(rules_list[0], dict):
            raise ValueError("Editing a single rule requires exactly one YAML rule mapping")
        rules_list[0] = dict(rules_list[0])
        rules_list[0]["id"] = expected_id
    else:
        normalized: list[dict] = []
        for item in rules_list:
            if not isinstance(item, dict):
                raise ValueError("Each URL rule must be a YAML mapping")
            copy_item = dict(item)
            if not copy_item.get("id"):
                slug = re.sub(r"[^a-z0-9]+", "_", str(copy_item.get("name", "rule")).lower()).strip("_") or "rule"
                copy_item["id"] = f"rule_{slug}_{secrets.token_hex(2)}"
            normalized.append(copy_item)
        rules_list = normalized

    doc_yaml = yaml.safe_dump({"version": 1, "url_rules": rules_list}, sort_keys=False)
    import_yaml(db, doc_yaml, cache=cache, replace=False, sections={"url_rules"})
    return [str(r["name"]) for r in rules_list]


def upsert_scenario_from_yaml(
    db,
    yaml_text: str,
    *,
    expected_id: str | None = None,
    cache=None,
) -> list[str]:
    """Parse, validate, and upsert one or more behavioral scenarios from YAML."""
    parsed = yaml.safe_load(yaml_text)
    if isinstance(parsed, dict) and "scenarios" in parsed:
        sc_list = parsed.get("scenarios")
        if not isinstance(sc_list, list) or not sc_list:
            raise ValueError("scenarios must be a non-empty list")
    elif isinstance(parsed, dict):
        sc_list = [parsed]
    elif isinstance(parsed, list) and parsed:
        sc_list = parsed
    else:
        raise ValueError("YAML must be a scenario mapping or a scenarios list")

    if expected_id is not None:
        if len(sc_list) != 1 or not isinstance(sc_list[0], dict):
            raise ValueError("Editing a single scenario requires exactly one YAML scenario mapping")
        sc_list[0] = dict(sc_list[0])
        sc_list[0]["id"] = expected_id
    else:
        normalized: list[dict] = []
        for item in sc_list:
            if not isinstance(item, dict):
                raise ValueError("Each scenario must be a YAML mapping")
            copy_item = dict(item)
            if not copy_item.get("id"):
                slug = re.sub(r"[^a-z0-9]+", "_", str(copy_item.get("name", "scenario")).lower()).strip("_") or "scenario"
                copy_item["id"] = f"sc_{slug}_{secrets.token_hex(2)}"
            normalized.append(copy_item)
        sc_list = normalized

    doc_yaml = yaml.safe_dump({"version": 1, "scenarios": sc_list}, sort_keys=False)
    import_yaml(db, doc_yaml, cache=cache, replace=False, sections={"scenarios"})
    return [str(s["name"]) for s in sc_list]


def upsert_blocklist_from_yaml(
    db,
    yaml_text: str,
    *,
    expected_id: str | None = None,
    cache=None,
) -> list[tuple[str, str]]:
    """Parse, validate, and upsert one or more blocklists from YAML.

    Returns list of (id, name) tuples upserted.
    """
    parsed = yaml.safe_load(yaml_text)
    if isinstance(parsed, dict) and "blocklists" in parsed:
        bl_list = parsed.get("blocklists")
        if not isinstance(bl_list, list) or not bl_list:
            raise ValueError("blocklists must be a non-empty list")
    elif isinstance(parsed, dict):
        bl_list = [parsed]
    elif isinstance(parsed, list) and parsed:
        bl_list = parsed
    else:
        raise ValueError("YAML must be a blocklist mapping or a blocklists list")

    if expected_id is not None:
        if len(bl_list) != 1 or not isinstance(bl_list[0], dict):
            raise ValueError("Editing a single blocklist requires exactly one YAML mapping")
        bl_list[0] = dict(bl_list[0])
        bl_list[0]["id"] = expected_id
    else:
        normalized: list[dict] = []
        for item in bl_list:
            if not isinstance(item, dict):
                raise ValueError("Each blocklist must be a YAML mapping")
            copy_item = dict(item)
            if not copy_item.get("id"):
                slug = re.sub(r"[^a-z0-9]+", "_", str(copy_item.get("name", "feed")).lower()).strip("_") or "feed"
                copy_item["id"] = f"custom_{slug}_{secrets.token_hex(2)}"
            normalized.append(copy_item)
        bl_list = normalized

    doc_yaml = yaml.safe_dump({"version": 1, "blocklists": bl_list}, sort_keys=False)
    import_yaml(db, doc_yaml, cache=cache, replace=False, sections={"blocklists"})
    return [(str(b["id"]), str(b["name"])) for b in bl_list]


def default_catalog_path(seed_file: str = "") -> str:
    if seed_file:
        cand = os.path.join(os.path.dirname(os.path.abspath(seed_file)), "blocklist_catalog.yaml")
        if os.path.isfile(cand):
            return cand
    return os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "seed", "blocklist_catalog.yaml")
    )


def list_blocklist_catalog(catalog_path: str, db=None) -> list[dict[str, Any]]:
    """Load curated opt-in blocklist catalog entries with install status."""
    if not catalog_path or not os.path.isfile(catalog_path):
        return []
    try:
        with open(catalog_path, "r", encoding="utf-8") as fh:
            parsed = yaml.safe_load(fh.read())
        data = _validate_data(parsed)
    except Exception as exc:
        logger.warning("Failed to load blocklist catalog %s: %s", catalog_path, exc)
        return []

    existing_ids: set[str] = set()
    existing_urls: set[str] = set()
    if db is not None:
        rows = db.get_fairway_conn().execute("SELECT id, url FROM blocklists").fetchall()
        existing_ids = {r["id"] for r in rows}
        existing_urls = {r["url"] for r in rows}

    items: list[dict[str, Any]] = []
    for bl in data.get("blocklists", []):
        fid = str(bl["id"])
        url_val = str(bl["url"]).strip()
        items.append(
            {
                "id": fid,
                "name": str(bl["name"]),
                "description": str(bl.get("description") or ""),
                "category": str(bl.get("category") or "reputation"),
                "kind": str(bl.get("kind", "http")).strip().lower(),
                "format": str(bl.get("format", "lines")).strip().lower(),
                "url": url_val,
                "refresh_minutes": int(bl.get("refresh_minutes", 60)),
                "min_score": int(bl.get("min_score", 0)),
                "installed": fid in existing_ids or url_val in existing_urls,
            }
        )
    return items


def install_catalog_feed(db, catalog_path: str, feed_id: str, cache=None) -> tuple[str, str]:
    """Install a single curated blocklist feed from blocklist_catalog.yaml (enabled by default)."""
    if not re.match(r"^[a-zA-Z0-9_-]+$", feed_id):
        raise ValueError("Invalid catalog feed ID")
    if not catalog_path or not os.path.isfile(catalog_path):
        raise FileNotFoundError("Blocklist catalog not found")
    with open(catalog_path, "r", encoding="utf-8") as fh:
        data = _validate_data(yaml.safe_load(fh.read()))
    for bl in data.get("blocklists", []):
        if str(bl["id"]) == feed_id:
            entry = dict(bl)
            entry["enabled"] = True
            doc = yaml.safe_dump({"version": 1, "blocklists": [entry]}, sort_keys=False)
            import_yaml(db, doc, cache=cache, replace=False, sections={"blocklists"})
            return str(entry["id"]), str(entry["name"])
    raise FileNotFoundError(f"Catalog feed '{feed_id}' not found")


def seed_if_empty(db, seed_path: str, cache=None) -> bool:
    """Load defaults.yaml on first boot when configuration tables are empty."""
    if not seed_path or not os.path.exists(seed_path):
        return False
    if not db.is_empty_config():
        return False
    with open(seed_path, "r", encoding="utf-8") as fh:
        import_yaml(db, fh.read(), cache=cache, replace=False)
    return True


def default_presets_dir(seed_file: str = "") -> str:
    if seed_file:
        cand = os.path.join(os.path.dirname(os.path.abspath(seed_file)), "presets")
        if os.path.isdir(cand):
            return cand
    return os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "seed", "presets")
    )


def list_preset_packs(presets_dir: str, db=None) -> list[dict[str, Any]]:
    """Discover curated YAML preset packs in presets_dir with install status."""
    if not presets_dir or not os.path.isdir(presets_dir):
        return []

    existing_rules: set[str] = set()
    existing_scenarios: set[str] = set()
    if db is not None:
        conn = db.get_fairway_conn()
        existing_rules = {
            r["id"] for r in conn.execute("SELECT id FROM url_rules").fetchall()
        }
        existing_scenarios = {
            r["id"] for r in conn.execute("SELECT id FROM scenarios").fetchall()
        }

    packs: list[dict[str, Any]] = []
    for fname in sorted(os.listdir(presets_dir)):
        if not fname.endswith((".yaml", ".yml")):
            continue
        pack_id = os.path.splitext(fname)[0]
        full_path = os.path.join(presets_dir, fname)
        try:
            with open(full_path, "r", encoding="utf-8") as fh:
                parsed = yaml.safe_load(fh.read())
            data = _validate_data(parsed)
        except Exception as exc:
            logger.warning("Skipping invalid preset pack %s: %s", full_path, exc)
            continue

        meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
        url_rules = data.get("url_rules", [])
        scenarios = data.get("scenarios", [])
        rule_ids = [str(r["id"]) for r in url_rules]
        sc_ids = [str(s["id"]) for s in scenarios]
        total_items = len(rule_ids) + len(sc_ids)
        installed_items = sum(1 for rid in rule_ids if rid in existing_rules) + sum(
            1 for sid in sc_ids if sid in existing_scenarios
        )

        packs.append(
            {
                "id": pack_id,
                "name": str(meta.get("name") or pack_id.replace("_", " ").title()),
                "description": str(meta.get("description") or ""),
                "category": str(meta.get("category") or "general"),
                "url_rules_count": len(url_rules),
                "scenarios_count": len(scenarios),
                "installed": total_items > 0 and installed_items == total_items,
                "partial": 0 < installed_items < total_items,
                "path": full_path,
            }
        )
    return packs


def install_preset_pack(
    db, presets_dir: str, pack_id: str, cache=None
) -> tuple[str, dict[str, int]]:
    """Install a curated preset pack by ID (non-destructive upsert)."""
    if not re.match(r"^[a-zA-Z0-9_-]+$", pack_id):
        raise ValueError("Invalid preset pack ID")
    for ext in (".yaml", ".yml"):
        full_path = os.path.join(presets_dir, pack_id + ext)
        if os.path.isfile(full_path):
            with open(full_path, "r", encoding="utf-8") as fh:
                text = fh.read()
            parsed = yaml.safe_load(text)
            meta = parsed.get("meta") if isinstance(parsed, dict) and isinstance(parsed.get("meta"), dict) else {}
            pack_name = str(meta.get("name") or pack_id)
            counts = import_yaml(db, text, cache=cache, replace=False)
            return pack_name, counts
    raise FileNotFoundError(f"Preset pack '{pack_id}' not found")
