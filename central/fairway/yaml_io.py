"""YAML configuration seed loader, exporter, and importer."""

import ipaddress
import json
import os
import re
import time
from typing import Any

import yaml

VALID_TARGETS = {"path", "query", "path_and_query", "user_agent"}
VALID_MATCH_TYPES = {"prefix", "contains_ci", "exact", "regex"}
VALID_RULE_ACTIONS = {"instant_ban", "block_and_count", "log_only"}
VALID_SCENARIO_KINDS = {
    "404_probing",
    "auth_bruteforce",
    "crawl_non_statics",
    "rate_flood",
    "5xx_abuse",
}
VALID_ALLOWLIST_KINDS = {"allow", "trusted_proxy"}


def _validate_data(data: Any) -> dict:
    if not isinstance(data, dict):
        raise ValueError("YAML root must be a mapping")
    version = data.get("version", 1)
    if version != 1:
        raise ValueError(f"Unsupported YAML config version: {version}")

    for bl in data.get("blocklists", []):
        if not isinstance(bl, dict) or not bl.get("id") or not bl.get("name") or not bl.get("url"):
            raise ValueError("Each blocklist must include id, name, and url")

    for rule in data.get("url_rules", []):
        if not isinstance(rule, dict) or not rule.get("id") or not rule.get("name"):
            raise ValueError("Each url_rule must include id and name")
        if rule.get("target") not in VALID_TARGETS:
            raise ValueError(f"Invalid url_rule target: {rule.get('target')}")
        if rule.get("match_type") not in VALID_MATCH_TYPES:
            raise ValueError(f"Invalid url_rule match_type: {rule.get('match_type')}")
        if rule.get("action", "instant_ban") not in VALID_RULE_ACTIONS:
            raise ValueError(f"Invalid url_rule action: {rule.get('action')}")
        patterns = rule.get("patterns", [])
        if not isinstance(patterns, list) or not patterns:
            raise ValueError(f"url_rule {rule.get('id')} must have a non-empty patterns list")
        if rule.get("match_type") == "regex":
            for p in patterns:
                re.compile(str(p))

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


def import_yaml(db, yaml_text: str, cache=None, replace: bool = False) -> dict[str, int]:
    """Parse, validate, and apply a YAML configuration into fairway.db."""
    parsed = yaml.safe_load(yaml_text)
    data = _validate_data(parsed)
    now = int(time.time())
    counts = {"blocklists": 0, "url_rules": 0, "scenarios": 0, "allowlists": 0}

    with db.fairway_tx() as conn:
        if replace:
            conn.execute("DELETE FROM blocklists")
            conn.execute("DELETE FROM url_rules")
            conn.execute("DELETE FROM scenarios")
            conn.execute("DELETE FROM allowlists")

        for bl in data.get("blocklists", []):
            conn.execute(
                """
                INSERT INTO blocklists(id, name, url, enabled, refresh_minutes, min_score)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    url = excluded.url,
                    enabled = excluded.enabled,
                    refresh_minutes = excluded.refresh_minutes,
                    min_score = excluded.min_score
                """,
                (
                    str(bl["id"]),
                    str(bl["name"]),
                    str(bl["url"]),
                    1 if bl.get("enabled", True) else 0,
                    int(bl.get("refresh_minutes", 60)),
                    int(bl.get("min_score", 0)),
                ),
            )
            counts["blocklists"] += 1

        for rule in data.get("url_rules", []):
            conn.execute(
                """
                INSERT INTO url_rules(
                    id, name, category, target, match_type, patterns_json,
                    exclude_hosts_json, action, count_threshold, count_window_sec,
                    ban_duration_sec, enabled, dry_run
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    category = excluded.category,
                    target = excluded.target,
                    match_type = excluded.match_type,
                    patterns_json = excluded.patterns_json,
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
                    str(rule["match_type"]),
                    json.dumps([str(p) for p in rule.get("patterns", [])]),
                    json.dumps([str(h).lower() for h in rule.get("exclude_hosts", [])]),
                    str(rule.get("action", "instant_ban")),
                    int(rule.get("count_threshold", 3)),
                    int(rule.get("count_window_sec", 300)),
                    int(rule.get("ban_duration_sec", 86400)),
                    1 if rule.get("enabled", True) else 0,
                    1 if rule.get("dry_run", False) else 0,
                ),
            )
            counts["url_rules"] += 1

        for sc in data.get("scenarios", []):
            conn.execute(
                """
                INSERT INTO scenarios(
                    id, name, kind, threshold, window_sec, distinct_paths,
                    ignore_static_assets, ban_duration_sec, enabled, dry_run
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    kind = excluded.kind,
                    threshold = excluded.threshold,
                    window_sec = excluded.window_sec,
                    distinct_paths = excluded.distinct_paths,
                    ignore_static_assets = excluded.ignore_static_assets,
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
                    int(sc.get("ban_duration_sec", 14400)),
                    1 if sc.get("enabled", True) else 0,
                    1 if sc.get("dry_run", False) else 0,
                ),
            )
            counts["scenarios"] += 1

        for al in data.get("allowlists", []):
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
        cache.mark_dirty()
    return counts


def export_yaml(db) -> str:
    """Export blocklists, url_rules, scenarios, and allowlists to YAML."""
    conn = db.get_fairway_conn()
    blocklists = [
        {
            "id": r["id"],
            "name": r["name"],
            "url": r["url"],
            "enabled": bool(r["enabled"]),
            "refresh_minutes": int(r["refresh_minutes"]),
            "min_score": int(r["min_score"]),
        }
        for r in conn.execute(
            "SELECT id, name, url, enabled, refresh_minutes, min_score FROM blocklists ORDER BY id"
        ).fetchall()
    ]

    url_rules = [
        {
            "id": r["id"],
            "name": r["name"],
            "category": r["category"],
            "target": r["target"],
            "match_type": r["match_type"],
            "patterns": json.loads(r["patterns_json"]),
            "exclude_hosts": json.loads(r["exclude_hosts_json"]),
            "action": r["action"],
            "count_threshold": int(r["count_threshold"]),
            "count_window_sec": int(r["count_window_sec"]),
            "ban_duration_sec": int(r["ban_duration_sec"]),
            "enabled": bool(r["enabled"]),
            "dry_run": bool(r["dry_run"]),
        }
        for r in conn.execute("SELECT * FROM url_rules ORDER BY id").fetchall()
    ]

    scenarios = [
        {
            "id": r["id"],
            "name": r["name"],
            "kind": r["kind"],
            "threshold": int(r["threshold"]),
            "window_sec": int(r["window_sec"]),
            "distinct_paths": bool(r["distinct_paths"]),
            "ignore_static_assets": bool(r["ignore_static_assets"]),
            "ban_duration_sec": int(r["ban_duration_sec"]),
            "enabled": bool(r["enabled"]),
            "dry_run": bool(r["dry_run"]),
        }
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


def seed_if_empty(db, seed_path: str, cache=None) -> bool:
    """Load defaults.yaml on first boot when configuration tables are empty."""
    if not seed_path or not os.path.exists(seed_path):
        return False
    if not db.is_empty_config():
        return False
    with open(seed_path, "r", encoding="utf-8") as fh:
        import_yaml(db, fh.read(), cache=cache, replace=False)
    return True
