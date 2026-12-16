"""YAML import, transactional upsert, and diff preview helpers."""

from collections.abc import Mapping
import ipaddress
import json
import re
import secrets
import time
from typing import Any

from sqlalchemy import case, delete, or_, select
import yaml

from ..cache import (
    CF_AUTO_NOTE,
    normalize_source_engines,
    normalize_target_engines,
)
from ..feeds import _url_origin, parse_geo_tokens
from ..models import Allowlist, Blocklist, Node, PowPolicy, Scenario, Setting, URLRule
from ..node_config import dump_node_config_json, get_fleet_engine_config, normalize_node_config
from .validators import (
    DEFAULT_POW_EXEMPT_PATHS,
    VALID_POW_MODES,
    _is_crd_doc,
    _merge_docs_to_internal,
    _normalize_mapping_keys,
    _safe_load_all_bounded,
    _validate_data,
    load_and_validate_yaml,
    normalize_asns,
    normalize_cidrs,
    normalize_country_codes,
    validate_content_length_pattern,
)


def _apply_validated_data(
    db,
    session,
    data: dict,
    active: set[str],
    now: int,
    counts: dict[str, int],
    *,
    existing_bl_auth: dict[str, tuple[str, str]] | None = None,
) -> None:
    """Apply a single validated YAML config mapping inside an open SQLAlchemy transaction."""
    if "blocklists" in active and existing_bl_auth is None:
        existing_bl_auth = {
            r["id"]: (r["url"] or "", r["auth_header"] or "")
            for r in session.execute(
                select(Blocklist.id, Blocklist.url, Blocklist.auth_header)
            ).mappings().all()
        }

    for bl in (data.get("blocklists", []) if "blocklists" in active else []):
        bl_id = str(bl["id"])
        kind = str(bl.get("kind", "http")).strip().lower()
        fmt = str(bl.get("format", "lines")).strip().lower() if kind == "http" else "lines"
        bl_action = str(bl.get("action", "ban")).strip().lower()
        url_val = str(bl["url"]).strip()
        if kind in ("geo_country", "geo_asn"):
            url_val = ",".join(parse_geo_tokens(kind, url_val))
        if kind == "http":
            if "auth_header" in bl:
                auth_hdr = str(bl.get("auth_header") or "").strip()
            else:
                prev_url, prev_auth = (existing_bl_auth or {}).get(bl_id, ("", ""))
                if prev_auth and _url_origin(url_val) == _url_origin(prev_url):
                    auth_hdr = prev_auth
                else:
                    auth_hdr = ""
        else:
            auth_hdr = ""
        bl_targets = (
            ("http",)
            if bl_action == "challenge"
            else normalize_target_engines(bl.get("target_engines"))
        )
        stmt = db.upsert(Blocklist).values(
            id=bl_id,
            name=str(bl["name"]).strip(),
            kind=kind,
            url=url_val,
            format=fmt,
            auth_header=auth_hdr,
            action=bl_action,
            target_engines_json=json.dumps(list(bl_targets)),
            enabled=1 if bl.get("enabled", True) else 0,
            refresh_minutes=max(1, int(bl.get("refresh_minutes", 60))),
            min_score=max(0, int(bl.get("min_score", 0))),
        )
        changed = or_(
            Blocklist.url != stmt.excluded.url,
            Blocklist.format != stmt.excluded.format,
            Blocklist.kind != stmt.excluded.kind,
            Blocklist.min_score != stmt.excluded.min_score,
        )
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=[Blocklist.id],
                set_={
                    "name": stmt.excluded.name,
                    "kind": stmt.excluded.kind,
                    "url": stmt.excluded.url,
                    "format": stmt.excluded.format,
                    "auth_header": stmt.excluded.auth_header,
                    "action": stmt.excluded.action,
                    "target_engines_json": stmt.excluded.target_engines_json,
                    "enabled": stmt.excluded.enabled,
                    "refresh_minutes": stmt.excluded.refresh_minutes,
                    "min_score": stmt.excluded.min_score,
                    "etag": case((changed, ""), else_=Blocklist.etag),
                    "last_modified": case((changed, ""), else_=Blocklist.last_modified),
                },
            )
        )
        counts["blocklists"] += 1

    for rule in (data.get("url_rules", []) if "url_rules" in active else []):
        header_name = (
            str(rule.get("header_name", "")).strip()
            if rule.get("target") in ("header", "cookie")
            else ""
        )
        methods = [
            str(m).strip().upper()
            for m in (rule.get("methods") or [])
            if str(m).strip()
        ]
        include_hosts = [
            str(h).strip().lower()
            for h in (rule.get("include_hosts") or [])
            if str(h).strip()
        ]
        exclude_hosts = [
            str(h).strip().lower()
            for h in (rule.get("exclude_hosts") or [])
            if str(h).strip()
        ]
        include_paths = [
            str(p).strip()
            for p in (rule.get("include_paths") or [])
            if str(p).strip()
        ]
        exclude_paths = [
            str(p).strip()
            for p in (rule.get("exclude_paths") or [])
            if str(p).strip()
        ]
        include_countries = normalize_country_codes(rule.get("include_countries") or [])
        exclude_countries = normalize_country_codes(rule.get("exclude_countries") or [])
        include_asns = normalize_asns(rule.get("include_asns") or [])
        exclude_asns = normalize_asns(rule.get("exclude_asns") or [])
        include_cidrs = normalize_cidrs(rule.get("include_cidrs") or [])
        exclude_cidrs = normalize_cidrs(rule.get("exclude_cidrs") or [])
        patterns = [str(p) for p in (rule.get("patterns") or [])]
        if rule.get("target") == "content_length" and rule.get("match_type") != "missing":
            patterns = [validate_content_length_pattern(p) for p in patterns]
        stmt = db.upsert(URLRule).values(
            id=str(rule["id"]),
            name=str(rule["name"]),
            category=str(rule.get("category", "custom")),
            target=str(rule["target"]),
            header_name=header_name,
            match_type=str(rule["match_type"]),
            negate=1 if rule.get("negate", False) else 0,
            patterns_json=json.dumps(patterns),
            methods_json=json.dumps(methods),
            include_hosts_json=json.dumps(include_hosts),
            exclude_hosts_json=json.dumps(exclude_hosts),
            include_paths_json=json.dumps(include_paths),
            exclude_paths_json=json.dumps(exclude_paths),
            include_countries_json=json.dumps(include_countries),
            exclude_countries_json=json.dumps(exclude_countries),
            include_asns_json=json.dumps(include_asns),
            exclude_asns_json=json.dumps(exclude_asns),
            include_cidrs_json=json.dumps(include_cidrs),
            exclude_cidrs_json=json.dumps(exclude_cidrs),
            action=str(rule.get("action", "instant_ban")),
            block_status=int(rule.get("block_status", 0) or 0),
            challenge_difficulty=max(0, min(8, int(rule.get("challenge_difficulty", 0) or 0))),
            rate_limit_requests=max(0, int(rule.get("rate_limit_requests", 0) or 0)),
            rate_limit_window_sec=max(0, int(rule.get("rate_limit_window_sec", 0) or 0)),
            count_threshold=int(rule.get("count_threshold", 3)),
            count_window_sec=int(rule.get("count_window_sec", 300)),
            ban_duration_sec=int(rule.get("ban_duration_sec", 86400)),
            expires_at=max(0, int(rule.get("expires_at", 0) or 0)),
            enabled=1 if rule.get("enabled", True) else 0,
            dry_run=1 if rule.get("dry_run", False) else 0,
        )
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=[URLRule.id],
                set_={
                    "name": stmt.excluded.name,
                    "category": stmt.excluded.category,
                    "target": stmt.excluded.target,
                    "header_name": stmt.excluded.header_name,
                    "match_type": stmt.excluded.match_type,
                    "negate": stmt.excluded.negate,
                    "patterns_json": stmt.excluded.patterns_json,
                    "methods_json": stmt.excluded.methods_json,
                    "include_hosts_json": stmt.excluded.include_hosts_json,
                    "exclude_hosts_json": stmt.excluded.exclude_hosts_json,
                    "include_paths_json": stmt.excluded.include_paths_json,
                    "exclude_paths_json": stmt.excluded.exclude_paths_json,
                    "include_countries_json": stmt.excluded.include_countries_json,
                    "exclude_countries_json": stmt.excluded.exclude_countries_json,
                    "include_asns_json": stmt.excluded.include_asns_json,
                    "exclude_asns_json": stmt.excluded.exclude_asns_json,
                    "include_cidrs_json": stmt.excluded.include_cidrs_json,
                    "exclude_cidrs_json": stmt.excluded.exclude_cidrs_json,
                    "action": stmt.excluded.action,
                    "block_status": stmt.excluded.block_status,
                    "challenge_difficulty": stmt.excluded.challenge_difficulty,
                    "rate_limit_requests": stmt.excluded.rate_limit_requests,
                    "rate_limit_window_sec": stmt.excluded.rate_limit_window_sec,
                    "count_threshold": stmt.excluded.count_threshold,
                    "count_window_sec": stmt.excluded.count_window_sec,
                    "ban_duration_sec": stmt.excluded.ban_duration_sec,
                    "expires_at": stmt.excluded.expires_at,
                    "enabled": stmt.excluded.enabled,
                    "dry_run": stmt.excluded.dry_run,
                },
            )
        )
        counts["url_rules"] += 1

    for sc in (data.get("scenarios", []) if "scenarios" in active else []):
        methods = [
            str(m).strip().upper()
            for m in (sc.get("methods") or [])
            if str(m).strip()
        ]
        inc_hosts = [
            str(h).strip().lower()
            for h in (sc.get("include_hosts") or [])
            if str(h).strip()
        ]
        exc_hosts = [
            str(h).strip().lower()
            for h in (sc.get("exclude_hosts") or [])
            if str(h).strip()
        ]
        inc_paths = [
            str(p).strip()
            for p in (sc.get("include_paths") or [])
            if str(p).strip()
        ]
        exc_paths = [
            str(p).strip()
            for p in (sc.get("exclude_paths") or [])
            if str(p).strip()
        ]
        inc_countries = normalize_country_codes(sc.get("include_countries") or [])
        exc_countries = normalize_country_codes(sc.get("exclude_countries") or [])
        inc_asns = normalize_asns(sc.get("include_asns") or [])
        exc_asns = normalize_asns(sc.get("exclude_asns") or [])
        inc_cidrs = normalize_cidrs(sc.get("include_cidrs") or [])
        exc_cidrs = normalize_cidrs(sc.get("exclude_cidrs") or [])

        group_by = str(sc.get("group_by", "ip") or "ip").strip().lower()
        raw_metric = sc.get("metric")
        dist_paths = bool(sc.get("distinct_paths", False))
        if raw_metric:
            metric = str(raw_metric).strip().lower()
            if metric == "distinct_paths":
                dist_paths = True
        else:
            metric = "distinct_paths" if dist_paths else "count"

        match_dict = sc.get("match") if isinstance(sc.get("match"), dict) else {}
        sc_action = str(sc.get("action", "ban")).strip().lower()
        default_src = ("ssh",) if str(sc["kind"]).startswith("ssh_") else ("http",)
        sc_sources = normalize_source_engines(sc.get("source_engines"), default=default_src)
        sc_targets = (
            ("http",)
            if sc_action == "challenge"
            else normalize_target_engines(sc.get("target_engines"))
        )

        stmt = db.upsert(Scenario).values(
            id=str(sc["id"]),
            name=str(sc["name"]),
            category=str(sc.get("category", "behavioral") or "behavioral"),
            kind=str(sc["kind"]),
            source_engines_json=json.dumps(list(sc_sources)),
            target_engines_json=json.dumps(list(sc_targets)),
            group_by=group_by,
            metric=metric,
            match_json=json.dumps(match_dict),
            threshold=int(sc.get("threshold", 10)),
            window_sec=int(sc.get("window_sec", 60)),
            distinct_paths=1 if dist_paths else 0,
            ignore_static_assets=1 if sc.get("ignore_static_assets", True) else 0,
            methods_json=json.dumps(methods),
            include_hosts_json=json.dumps(inc_hosts),
            exclude_hosts_json=json.dumps(exc_hosts),
            include_paths_json=json.dumps(inc_paths),
            exclude_paths_json=json.dumps(exc_paths),
            include_countries_json=json.dumps(inc_countries),
            exclude_countries_json=json.dumps(exc_countries),
            include_asns_json=json.dumps(inc_asns),
            exclude_asns_json=json.dumps(exc_asns),
            include_cidrs_json=json.dumps(inc_cidrs),
            exclude_cidrs_json=json.dumps(exc_cidrs),
            action=sc_action,
            challenge_difficulty=max(0, min(8, int(sc.get("challenge_difficulty", 0) or 0))),
            ban_duration_sec=int(sc.get("ban_duration_sec", 14400)),
            cooldown_sec=max(0, int(sc.get("cooldown_sec", 0) or 0)),
            expires_at=max(0, int(sc.get("expires_at", 0) or 0)),
            enabled=1 if sc.get("enabled", True) else 0,
            dry_run=1 if sc.get("dry_run", False) else 0,
        )
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=[Scenario.id],
                set_={
                    "name": stmt.excluded.name,
                    "category": stmt.excluded.category,
                    "kind": stmt.excluded.kind,
                    "source_engines_json": stmt.excluded.source_engines_json,
                    "target_engines_json": stmt.excluded.target_engines_json,
                    "group_by": stmt.excluded.group_by,
                    "metric": stmt.excluded.metric,
                    "match_json": stmt.excluded.match_json,
                    "threshold": stmt.excluded.threshold,
                    "window_sec": stmt.excluded.window_sec,
                    "distinct_paths": stmt.excluded.distinct_paths,
                    "ignore_static_assets": stmt.excluded.ignore_static_assets,
                    "methods_json": stmt.excluded.methods_json,
                    "include_hosts_json": stmt.excluded.include_hosts_json,
                    "exclude_hosts_json": stmt.excluded.exclude_hosts_json,
                    "include_paths_json": stmt.excluded.include_paths_json,
                    "exclude_paths_json": stmt.excluded.exclude_paths_json,
                    "include_countries_json": stmt.excluded.include_countries_json,
                    "exclude_countries_json": stmt.excluded.exclude_countries_json,
                    "include_asns_json": stmt.excluded.include_asns_json,
                    "exclude_asns_json": stmt.excluded.exclude_asns_json,
                    "include_cidrs_json": stmt.excluded.include_cidrs_json,
                    "exclude_cidrs_json": stmt.excluded.exclude_cidrs_json,
                    "action": stmt.excluded.action,
                    "challenge_difficulty": stmt.excluded.challenge_difficulty,
                    "ban_duration_sec": stmt.excluded.ban_duration_sec,
                    "cooldown_sec": stmt.excluded.cooldown_sec,
                    "expires_at": stmt.excluded.expires_at,
                    "enabled": stmt.excluded.enabled,
                    "dry_run": stmt.excluded.dry_run,
                },
            )
        )
        counts["scenarios"] += 1

    for pol in (data.get("pow_policies", []) if "pow_policies" in active else []):
        inc_hosts = [
            str(h).strip().lower()
            for h in (pol.get("include_hosts") or [])
            if str(h).strip()
        ]
        exc_hosts = [
            str(h).strip().lower()
            for h in (pol.get("exclude_hosts") or [])
            if str(h).strip()
        ]
        raw_exempt_paths = pol.get("exempt_paths")
        if raw_exempt_paths is None:
            exempt_paths = list(DEFAULT_POW_EXEMPT_PATHS)
        else:
            exempt_paths = [str(p).strip() for p in raw_exempt_paths if str(p).strip()]
        exempt_uas = [
            str(u).strip()
            for u in (pol.get("exempt_user_agents") or [])
            if str(u).strip()
        ]
        p_mode = str(pol.get("mode", "auto") or "auto").strip().lower()
        if p_mode not in VALID_POW_MODES:
            p_mode = "auto"
        stmt = db.upsert(PowPolicy).values(
            id=str(pol["id"]),
            name=str(pol["name"]).strip(),
            difficulty=max(1, min(8, int(pol.get("difficulty", 4)))),
            mode=p_mode,
            include_hosts_json=json.dumps(inc_hosts),
            exclude_hosts_json=json.dumps(exc_hosts),
            exempt_paths_json=json.dumps(exempt_paths),
            exempt_user_agents_json=json.dumps(exempt_uas),
            exempt_static_assets=1 if pol.get("exempt_static_assets", True) else 0,
            enabled=1 if pol.get("enabled", True) else 0,
            dry_run=1 if pol.get("dry_run", False) else 0,
        )
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=[PowPolicy.id],
                set_={
                    "name": stmt.excluded.name,
                    "difficulty": stmt.excluded.difficulty,
                    "mode": stmt.excluded.mode,
                    "include_hosts_json": stmt.excluded.include_hosts_json,
                    "exclude_hosts_json": stmt.excluded.exclude_hosts_json,
                    "exempt_paths_json": stmt.excluded.exempt_paths_json,
                    "exempt_user_agents_json": stmt.excluded.exempt_user_agents_json,
                    "exempt_static_assets": stmt.excluded.exempt_static_assets,
                    "enabled": stmt.excluded.enabled,
                    "dry_run": stmt.excluded.dry_run,
                },
            )
        )
        counts["pow_policies"] += 1

    if "pow" in active and isinstance(data.get("pow"), dict):
        pow_cfg = data["pow"]
        setting_map = {
            "default_difficulty": "pow_default_difficulty",
            "default_mode": "pow_default_mode",
            "cookie_ttl_sec": "pow_cookie_ttl_sec",
            "challenge_ttl_sec": "pow_challenge_ttl_sec",
            "page_title": "pow_page_title",
            "page_subtitle": "pow_page_subtitle",
        }
        setting_rows = [
            {"key": db_key, "value": str(pow_cfg[yaml_key]).strip()}
            for yaml_key, db_key in setting_map.items()
            if yaml_key in pow_cfg and pow_cfg[yaml_key] is not None
        ]
        if setting_rows:
            s_stmt = db.upsert(Setting).values(setting_rows)
            session.execute(
                s_stmt.on_conflict_do_update(
                    index_elements=[Setting.key],
                    set_={"value": s_stmt.excluded.value},
                )
            )

    for al in (data.get("allowlists", []) if "allowlists" in active else []):
        norm_cidr = str(ipaddress.ip_network(str(al["cidr"]).strip(), strict=False))
        stmt = db.upsert(Allowlist).values(
            cidr=norm_cidr,
            kind=str(al.get("kind", "allow")),
            note=str(al.get("note", "")),
            created_at=now,
        )
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=[Allowlist.cidr],
                set_={"kind": stmt.excluded.kind, "note": stmt.excluded.note},
            )
        )
        counts["allowlists"] += 1

    if "engine_configs" in active:
        if "fleet_engine_config" in data and data["fleet_engine_config"] is not None:
            f_stmt = db.upsert(Setting).values(
                key="fleet_engine_config",
                value=dump_node_config_json(data["fleet_engine_config"]),
            )
            session.execute(
                f_stmt.on_conflict_do_update(
                    index_elements=[Setting.key],
                    set_={"value": f_stmt.excluded.value},
                )
            )
            counts["engine_configs"] = counts.get("engine_configs", 0) + 1
        for nc in data.get("node_configs", []):
            existing_node = session.scalar(
                select(Node).where(Node.name == nc["node_name"])
            )
            if existing_node is not None:
                existing_node.config_json = dump_node_config_json(nc["config"])
                if nc.get("description"):
                    existing_node.description = nc["description"]
                counts["engine_configs"] = counts.get("engine_configs", 0) + 1


def import_yaml(
    db,
    yaml_text: str,
    cache=None,
    replace: bool = False,
    *,
    sections: set[str] | None = None,
) -> dict[str, int]:
    """Parse, validate, and apply a YAML configuration into Postgres (CRD or legacy v1)."""
    data = load_and_validate_yaml(yaml_text)
    now = int(time.time())
    counts = {
        "blocklists": 0,
        "url_rules": 0,
        "scenarios": 0,
        "allowlists": 0,
        "pow_policies": 0,
        "engine_configs": 0,
    }
    active = (
        sections
        if sections is not None
        else {
            "blocklists",
            "url_rules",
            "scenarios",
            "allowlists",
            "pow_policies",
            "pow",
            "engine_configs",
        }
    )

    with db.fairway_tx() as session:
        existing_bl_auth: dict[str, tuple[str, str]] | None = None
        if "blocklists" in active:
            existing_bl_auth = {
                r["id"]: (r["url"] or "", r["auth_header"] or "")
                for r in session.execute(
                    select(Blocklist.id, Blocklist.url, Blocklist.auth_header)
                ).mappings().all()
            }
        if replace:
            if "blocklists" in active:
                keep_bl_ids = [str(bl["id"]) for bl in data.get("blocklists", [])]
                if keep_bl_ids:
                    session.execute(delete(Blocklist).where(Blocklist.id.notin_(keep_bl_ids)))
                else:
                    session.execute(delete(Blocklist))
            if "url_rules" in active:
                session.execute(delete(URLRule))
            if "scenarios" in active:
                session.execute(delete(Scenario))
            if "allowlists" in active:
                session.execute(delete(Allowlist))
            if "pow_policies" in active:
                session.execute(delete(PowPolicy))

        _apply_validated_data(
            db, session, data, active, now, counts, existing_bl_auth=existing_bl_auth
        )

    if cache is not None:
        if active == {"url_rules", "scenarios"} or active == {"url_rules"} or active == {"scenarios"}:
            cache.mark_rules_dirty()
        elif active == {"blocklists"}:
            cache.mark_blocklists_dirty()
        elif active <= {"pow_policies", "pow"}:
            cache.mark_pow_dirty()
        else:
            cache.mark_dirty()
    return counts


def validate_yaml_diff(
    db,
    yaml_text: str,
    *,
    replace: bool = True,
    sections: set[str] | None = None,
) -> dict[str, Any]:
    """Validate YAML and compute added/updated/removed summary without modifying the DB."""
    data = load_and_validate_yaml(yaml_text)
    active = (
        sections
        if sections is not None
        else {
            "blocklists",
            "url_rules",
            "scenarios",
            "allowlists",
            "pow_policies",
            "engine_configs",
        }
    )

    summary: dict[str, Any] = {}
    with db.fairway_session() as session:
        if "url_rules" in active:
            existing = set(session.scalars(select(URLRule.id)).all())
            incoming = {str(r["id"]) for r in data.get("url_rules", [])}
            summary["url_rules"] = {
                "total": len(incoming),
                "added": len(incoming - existing),
                "updated": len(incoming & existing),
                "removed": len(existing - incoming) if replace else 0,
            }
        if "scenarios" in active:
            existing = set(session.scalars(select(Scenario.id)).all())
            incoming = {str(s["id"]) for s in data.get("scenarios", [])}
            summary["scenarios"] = {
                "total": len(incoming),
                "added": len(incoming - existing),
                "updated": len(incoming & existing),
                "removed": len(existing - incoming) if replace else 0,
            }
        if "blocklists" in active:
            existing = set(session.scalars(select(Blocklist.id)).all())
            incoming = {str(b["id"]) for b in data.get("blocklists", [])}
            summary["blocklists"] = {
                "total": len(incoming),
                "added": len(incoming - existing),
                "updated": len(incoming & existing),
                "removed": len(existing - incoming) if replace else 0,
            }
        if "pow_policies" in active:
            existing = set(session.scalars(select(PowPolicy.id)).all())
            incoming = {str(p["id"]) for p in data.get("pow_policies", [])}
            summary["pow_policies"] = {
                "total": len(incoming),
                "added": len(incoming - existing),
                "updated": len(incoming & existing),
                "removed": len(existing - incoming) if replace else 0,
            }
        if "allowlists" in active:
            existing = set(session.scalars(select(Allowlist.cidr)).all())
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
        if "engine_configs" in active:
            existing_nodes = set(session.scalars(select(Node.name)).all())
            incoming_nodes = {str(nc["node_name"]) for nc in data.get("node_configs", [])}
            has_fleet = int("fleet_engine_config" in data and data["fleet_engine_config"] is not None)
            summary["engine_configs"] = {
                "total": len(incoming_nodes) + has_fleet,
                "fleet_updated": bool(has_fleet),
                "matched_nodes": len(incoming_nodes & existing_nodes),
                "unknown_nodes": sorted(incoming_nodes - existing_nodes),
            }
    return summary


def upsert_url_rule_from_yaml(
    db,
    yaml_text: str,
    *,
    expected_id: str | None = None,
    cache=None,
) -> list[str]:
    """Parse, validate, and upsert one or more URL rules from CRD or flat YAML."""
    docs = [d for d in _safe_load_all_bounded(yaml_text) if d is not None]
    if not docs:
        raise ValueError("YAML must be a FairwayURLRule CRD, URL rule mapping, or list")

    is_crd = any(_is_crd_doc(d) for d in docs)
    if is_crd:
        merged = _merge_docs_to_internal(docs)
        rules_list = merged.get("url_rules", [])
        if not rules_list:
            raise ValueError("No FairwayURLRule resources found in YAML")
    else:
        parsed = docs[0]
        if isinstance(parsed, dict) and ("url_rules" in parsed or "urlRules" in parsed):
            rules_list = parsed.get("url_rules") or parsed.get("urlRules")
            if not isinstance(rules_list, list) or not rules_list:
                raise ValueError("url_rules must be a non-empty list")
        elif isinstance(parsed, dict):
            rules_list = [parsed]
        elif isinstance(parsed, list) and parsed:
            rules_list = parsed
        else:
            raise ValueError("YAML must be a URL rule mapping or a url_rules list")
        rules_list = [_normalize_mapping_keys(r) if isinstance(r, Mapping) else r for r in rules_list]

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
    """Parse, validate, and upsert one or more behavioral scenarios from CRD or flat YAML."""
    docs = [d for d in _safe_load_all_bounded(yaml_text) if d is not None]
    if not docs:
        raise ValueError("YAML must be a FairwayScenario CRD, scenario mapping, or list")

    is_crd = any(_is_crd_doc(d) for d in docs)
    if is_crd:
        merged = _merge_docs_to_internal(docs)
        sc_list = merged.get("scenarios", [])
        if not sc_list:
            raise ValueError("No FairwayScenario resources found in YAML")
    else:
        parsed = docs[0]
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
        sc_list = [_normalize_mapping_keys(s) if isinstance(s, Mapping) else s for s in sc_list]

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
    """Parse, validate, and upsert one or more blocklists from YAML."""
    docs = [d for d in _safe_load_all_bounded(yaml_text) if d is not None]
    if not docs:
        raise ValueError("YAML must be a blocklist mapping or a blocklists list")

    is_crd = any(_is_crd_doc(d) for d in docs)
    if is_crd:
        bl_list = _merge_docs_to_internal(docs).get("blocklists", [])
        if not bl_list:
            raise ValueError("No FairwayBlocklist resources found in YAML")
    else:
        parsed = docs[0]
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
        bl_list = [_normalize_mapping_keys(b) if isinstance(b, Mapping) else b for b in bl_list]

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


def upsert_pow_policy_from_yaml(
    db,
    yaml_text: str,
    *,
    expected_id: str | None = None,
    cache=None,
) -> list[str]:
    """Parse, validate, and upsert one or more Compute Challenge policies from YAML."""
    docs = [d for d in _safe_load_all_bounded(yaml_text) if d is not None]
    if not docs:
        raise ValueError("YAML must be a PoW policy mapping or a pow_policies list")

    is_crd = any(_is_crd_doc(d) for d in docs)
    if is_crd:
        pol_list = _merge_docs_to_internal(docs).get("pow_policies", [])
        if not pol_list:
            raise ValueError("No FairwayPowPolicy resources found in YAML")
    else:
        parsed = docs[0]
        if isinstance(parsed, dict) and ("pow_policies" in parsed or "powPolicies" in parsed):
            pol_list = parsed.get("pow_policies") or parsed.get("powPolicies")
            if not isinstance(pol_list, list) or not pol_list:
                raise ValueError("pow_policies must be a non-empty list")
        elif isinstance(parsed, dict):
            pol_list = [parsed]
        elif isinstance(parsed, list) and parsed:
            pol_list = parsed
        else:
            raise ValueError("YAML must be a PoW policy mapping or a pow_policies list")
        pol_list = [_normalize_mapping_keys(p) if isinstance(p, Mapping) else p for p in pol_list]

    if expected_id is not None:
        if len(pol_list) != 1 or not isinstance(pol_list[0], dict):
            raise ValueError("Editing a single PoW policy requires exactly one YAML mapping")
        pol_list[0] = dict(pol_list[0])
        pol_list[0]["id"] = expected_id
    else:
        normalized: list[dict] = []
        for item in pol_list:
            if not isinstance(item, dict):
                raise ValueError("Each PoW policy must be a YAML mapping")
            copy_item = dict(item)
            if not copy_item.get("id"):
                slug = re.sub(r"[^a-z0-9]+", "_", str(copy_item.get("name", "policy")).lower()).strip("_") or "policy"
                copy_item["id"] = f"pow_{slug}_{secrets.token_hex(2)}"
            normalized.append(copy_item)
        pol_list = normalized

    doc_yaml = yaml.safe_dump({"version": 1, "pow_policies": pol_list}, sort_keys=False)
    import_yaml(db, doc_yaml, cache=cache, replace=False, sections={"pow_policies"})
    return [str(p["name"]) for p in pol_list]
