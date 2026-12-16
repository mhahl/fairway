"""Seed directory sync, blocklist catalog, and preset pack installers."""

import ipaddress
import logging
import os
import re
import time
from typing import Any

from sqlalchemy import delete, select, text
import yaml

from ..cache import CF_AUTO_NOTE
from ..models import Allowlist, Blocklist, PowPolicy, Scenario, URLRule
from .apply import _apply_validated_data, import_yaml
from .validators import (
    VALID_CONFIG_SYNC_MODES,
    _merge_docs_to_internal,
    _safe_load_all_bounded,
    _split_seed_paths,
    _validate_data,
    load_and_validate_yaml,
)

logger = logging.getLogger(__name__)


def default_catalog_path(seed_path: str = "") -> str:
    for seg in _split_seed_paths(seed_path):
        abs_seed = os.path.abspath(seg)
        base_dir = abs_seed if os.path.isdir(abs_seed) else os.path.dirname(abs_seed)
        cand = os.path.join(base_dir, "blocklist_catalog.yaml")
        if os.path.isfile(cand):
            return cand
    return os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..", "seed", "blocklist_catalog.yaml")
    )


def list_blocklist_catalog(catalog_path: str, db=None) -> list[dict[str, Any]]:
    """Load curated opt-in blocklist catalog entries with install status."""
    if not catalog_path or not os.path.isfile(catalog_path):
        return []
    try:
        with open(catalog_path, "r", encoding="utf-8") as fh:
            data = load_and_validate_yaml(fh.read())
    except Exception as exc:
        logger.warning("Failed to load blocklist catalog %s: %s", catalog_path, exc)
        return []

    existing_ids: set[str] = set()
    existing_urls: set[str] = set()
    if db is not None:
        with db.fairway_session() as session:
            rows = session.execute(select(Blocklist.id, Blocklist.url)).mappings().all()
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
        data = load_and_validate_yaml(fh.read())
    for bl in data.get("blocklists", []):
        if str(bl["id"]) == feed_id:
            entry = dict(bl)
            entry["enabled"] = True
            doc = yaml.safe_dump({"version": 1, "blocklists": [entry]}, sort_keys=False)
            import_yaml(db, doc, cache=cache, replace=False, sections={"blocklists"})
            return str(entry["id"]), str(entry["name"])
    raise FileNotFoundError(f"Catalog feed '{feed_id}' not found")


def discover_seed_files(seed_path: str) -> list[str]:
    """Return ordered list of YAML files from one or more colon-separated files/directories."""
    segments = _split_seed_paths(seed_path)
    if not segments:
        return []

    def _on_walk_error(err: OSError) -> None:
        raise err

    found: list[str] = []
    seen_real: set[str] = set()

    def _append_unique(fpath: str) -> None:
        real = os.path.realpath(fpath)
        if real not in seen_real:
            seen_real.add(real)
            found.append(fpath)

    for seg in segments:
        if not os.path.exists(seg):
            continue
        if os.path.isfile(seg):
            _append_unique(seg)
            continue
        if not os.path.isdir(seg):
            continue
        for root, dirnames, filenames in os.walk(seg, onerror=_on_walk_error):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            for fname in sorted(filenames):
                if fname.startswith("."):
                    continue
                if fname.lower().endswith((".yaml", ".yml")):
                    _append_unique(os.path.join(root, fname))

    return found


def sync_config_dirs(
    db,
    seed_paths: str,
    *,
    mode: str = "seed",
    cache=None,
) -> dict[str, Any]:
    """Synchronize YAML config from colon-separated files/directories into PostgreSQL."""
    sync_mode = (mode or "seed").strip().lower()
    if sync_mode not in VALID_CONFIG_SYNC_MODES:
        raise ValueError(
            f"Invalid config sync mode {sync_mode!r}; expected one of: {', '.join(sorted(VALID_CONFIG_SYNC_MODES))}"
        )

    counts = {
        "blocklists": 0,
        "url_rules": 0,
        "scenarios": 0,
        "allowlists": 0,
        "pow_policies": 0,
    }
    if not seed_paths:
        return {"applied": False, "mode": sync_mode, "files": 0, "counts": counts}

    if sync_mode == "seed" and not db.is_empty_config():
        return {"applied": False, "mode": sync_mode, "files": 0, "counts": counts}

    files = discover_seed_files(seed_paths)
    if not files:
        return {"applied": False, "mode": sync_mode, "files": 0, "counts": counts}

    validated_docs: list[tuple[str, dict]] = []
    for fpath in files:
        try:
            with open(fpath, "r", encoding="utf-8") as fh:
                data = load_and_validate_yaml(fh.read())
        except Exception as exc:
            raise ValueError(f"Invalid seed YAML '{fpath}': {exc}") from exc
        validated_docs.append((fpath, data))

    active = {"blocklists", "url_rules", "scenarios", "allowlists", "pow_policies", "pow"}
    now = int(time.time())

    with db.fairway_tx() as session:
        session.execute(text("SELECT pg_advisory_xact_lock(hashtext('fairway_schema_init'))"))
        if sync_mode == "seed" and not db.is_empty_config(session=session):
            return {"applied": False, "mode": sync_mode, "files": len(files), "counts": counts}

        if sync_mode == "reconcile":
            keep_blocklists = {
                str(bl["id"])
                for _, d in validated_docs
                for bl in d.get("blocklists", [])
            }
            keep_url_rules = {
                str(r["id"])
                for _, d in validated_docs
                for r in d.get("url_rules", [])
            }
            keep_scenarios = {
                str(s["id"])
                for _, d in validated_docs
                for s in d.get("scenarios", [])
            }
            keep_pow_policies = {
                str(p["id"])
                for _, d in validated_docs
                for p in d.get("pow_policies", [])
            }
            keep_allowlists = {
                str(ipaddress.ip_network(str(a["cidr"]).strip(), strict=False))
                for _, d in validated_docs
                for a in d.get("allowlists", [])
            }

            if keep_blocklists:
                session.execute(delete(Blocklist).where(Blocklist.id.notin_(keep_blocklists)))
            else:
                session.execute(delete(Blocklist))
            if keep_url_rules:
                session.execute(delete(URLRule).where(URLRule.id.notin_(keep_url_rules)))
            else:
                session.execute(delete(URLRule))
            if keep_scenarios:
                session.execute(delete(Scenario).where(Scenario.id.notin_(keep_scenarios)))
            else:
                session.execute(delete(Scenario))
            if keep_pow_policies:
                session.execute(delete(PowPolicy).where(PowPolicy.id.notin_(keep_pow_policies)))
            else:
                session.execute(delete(PowPolicy))
            if keep_allowlists:
                session.execute(
                    delete(Allowlist).where(
                        Allowlist.note != CF_AUTO_NOTE,
                        Allowlist.cidr.notin_(keep_allowlists),
                    )
                )
            else:
                session.execute(delete(Allowlist).where(Allowlist.note != CF_AUTO_NOTE))

        for _fpath, data in validated_docs:
            _apply_validated_data(db, session, data, active, now, counts)

    if cache is not None:
        cache.mark_dirty()

    logger.info(
        "Synced (%s) %d file(s) from %s (url_rules=%d, scenarios=%d, blocklists=%d, pow_policies=%d, allowlists=%d)",
        sync_mode,
        len(validated_docs),
        seed_paths,
        counts["url_rules"],
        counts["scenarios"],
        counts["blocklists"],
        counts["pow_policies"],
        counts["allowlists"],
    )
    return {
        "applied": True,
        "mode": sync_mode,
        "files": len(validated_docs),
        "counts": counts,
    }


def seed_if_empty(db, seed_path: str, cache=None) -> bool:
    """Seed configuration on first boot from colon-separated YAML files/directories."""
    res = sync_config_dirs(db, seed_path, mode="seed", cache=cache)
    return bool(res["applied"])


def default_presets_dir(seed_path: str = "") -> str:
    for seg in _split_seed_paths(seed_path):
        abs_seed = os.path.abspath(seg)
        base_dir = abs_seed if os.path.isdir(abs_seed) else os.path.dirname(abs_seed)
        cand = os.path.join(base_dir, "presets")
        if os.path.isdir(cand):
            return cand
    return os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..", "seed", "presets")
    )


def list_preset_packs(presets_dir: str, db=None) -> list[dict[str, Any]]:
    """Discover curated YAML preset packs in presets_dir with install status."""
    if not presets_dir or not os.path.isdir(presets_dir):
        return []

    existing_rules: set[str] = set()
    existing_scenarios: set[str] = set()
    if db is not None:
        with db.fairway_session() as session:
            existing_rules = set(session.scalars(select(URLRule.id)).all())
            existing_scenarios = set(session.scalars(select(Scenario.id)).all())

    packs: list[dict[str, Any]] = []
    for fname in sorted(os.listdir(presets_dir)):
        if not fname.endswith((".yaml", ".yml")):
            continue
        pack_id = os.path.splitext(fname)[0]
        full_path = os.path.join(presets_dir, fname)
        try:
            with open(full_path, "r", encoding="utf-8") as fh:
                data = load_and_validate_yaml(fh.read())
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
            data = load_and_validate_yaml(text)
            meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
            pack_name = str(meta.get("name") or pack_id)
            counts = import_yaml(db, text, cache=cache, replace=False)
            return pack_name, counts
    raise FileNotFoundError(f"Preset pack '{pack_id}' not found")
