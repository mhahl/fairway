"""Validation, inheritance, and ETag hashing for Central-managed Security Engine configs."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

VALID_BLOCK_MODES = ("html", "plain", "custom_status")

MAX_BYPASS_PATHS = 200
MAX_IGNORE_LOG_PATHS = 200
MAX_BYPASS_HOSTS = 100
MAX_PATTERN_LEN = 256

SCALAR_KEYS = (
    "dry_run",
    "enforce_blocklists",
    "block_mode",
    "block_status",
    "log_static_assets",
    "allow_log_sample_rate",
    "sync_interval_sec",
    "flush_interval_sec",
    "event_batch_max",
)

LIST_KEYS = (
    "bypass_paths",
    "ignore_log_paths",
    "bypass_hosts",
)

_HOST_PATTERN_RE = re.compile(r"^(\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")


def parse_lines_field(raw: str | None) -> list[str]:
    """Split a multiline textarea into trimmed, non-empty lines."""
    if not raw:
        return []
    out: list[str] = []
    for line in str(raw).replace("\r\n", "\n").split("\n"):
        item = line.strip()
        if item and not item.startswith("#"):
            out.append(item)
    return out


def _parse_optional_bool(val: Any, field: str) -> bool | None:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("", "inherit", "default", "null", "none"):
            return None
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
    raise ValueError(f"{field} must be a boolean or null")


def _parse_optional_int(val: Any, field: str, lo: int, hi: int) -> int | None:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        raise ValueError(f"{field} must be an integer between {lo} and {hi}")
    try:
        n = int(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be an integer between {lo} and {hi}") from exc
    if n < lo or n > hi:
        raise ValueError(f"{field} must be between {lo} and {hi}")
    return n


def _parse_optional_float(val: Any, field: str, lo: float, hi: float) -> float | None:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        raise ValueError(f"{field} must be a number between {lo} and {hi}")
    try:
        f = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a number between {lo} and {hi}") from exc
    if f < lo or f > hi:
        raise ValueError(f"{field} must be between {lo} and {hi}")
    return round(f, 4)


def _normalize_path_list(val: Any, field: str, max_items: int) -> list[str]:
    if val is None or val == "":
        return []
    if isinstance(val, str):
        raw_items = parse_lines_field(val)
    elif isinstance(val, list):
        raw_items = val
    else:
        raise ValueError(f"{field} must be a list of path patterns")

    seen: set[str] = set()
    out: list[str] = []
    for item in raw_items:
        if not isinstance(item, str):
            raise ValueError(f"{field} entries must be strings")
        p = item.strip()
        if not p:
            continue
        if not p.startswith("/"):
            p = "/" + p
        if len(p) > MAX_PATTERN_LEN:
            raise ValueError(f"{field} pattern exceeds {MAX_PATTERN_LEN} characters")
        if "\x00" in p or "\n" in p or "\r" in p:
            raise ValueError(f"{field} pattern contains invalid control characters")
        if p not in seen:
            seen.add(p)
            out.append(p)
    if len(out) > max_items:
        raise ValueError(f"{field} cannot exceed {max_items} patterns")
    return out


def _normalize_host_list(val: Any, field: str, max_items: int) -> list[str]:
    if val is None or val == "":
        return []
    if isinstance(val, str):
        raw_items = parse_lines_field(val)
    elif isinstance(val, list):
        raw_items = val
    else:
        raise ValueError(f"{field} must be a list of hostnames")

    seen: set[str] = set()
    out: list[str] = []
    for item in raw_items:
        if not isinstance(item, str):
            raise ValueError(f"{field} entries must be strings")
        h = item.strip().lower().rstrip(".")
        if not h:
            continue
        if len(h) > MAX_PATTERN_LEN or not _HOST_PATTERN_RE.match(h):
            raise ValueError(f"Invalid hostname pattern in {field}: {item!r}")
        if h not in seen:
            seen.add(h)
            out.append(h)
    if len(out) > max_items:
        raise ValueError(f"{field} cannot exceed {max_items} hosts")
    return out


def normalize_node_config(
    raw: dict[str, Any] | str | None,
    *,
    is_fleet: bool = False,
) -> dict[str, Any]:
    """Validate and normalize a sparse fleet or per-node engine config dict."""
    if raw is None or raw == "":
        return {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception as exc:
            raise ValueError("Engine config must be valid JSON") from exc
    if not isinstance(raw, dict):
        raise ValueError("Engine config must be a JSON object")

    out: dict[str, Any] = {}

    dry_run = _parse_optional_bool(raw.get("dry_run"), "dry_run")
    if dry_run is not None:
        out["dry_run"] = dry_run

    enf_bl = _parse_optional_bool(raw.get("enforce_blocklists"), "enforce_blocklists")
    if enf_bl is not None:
        out["enforce_blocklists"] = enf_bl

    raw_bm = raw.get("block_mode")
    if raw_bm is not None and str(raw_bm).strip() != "":
        bm = str(raw_bm).strip().lower()
        if bm not in ("inherit", "default", "null", "none"):
            if bm not in VALID_BLOCK_MODES:
                raise ValueError(
                    f"block_mode must be one of {', '.join(VALID_BLOCK_MODES)}"
                )
            out["block_mode"] = bm

    bs = _parse_optional_int(raw.get("block_status"), "block_status", 400, 599)
    if bs is not None:
        out["block_status"] = bs

    lsa = _parse_optional_bool(raw.get("log_static_assets"), "log_static_assets")
    if lsa is not None:
        out["log_static_assets"] = lsa

    sr = _parse_optional_float(
        raw.get("allow_log_sample_rate"), "allow_log_sample_rate", 0.0, 1.0
    )
    if sr is not None:
        out["allow_log_sample_rate"] = sr

    si = _parse_optional_int(
        raw.get("sync_interval_sec"), "sync_interval_sec", 5, 300
    )
    if si is not None:
        out["sync_interval_sec"] = si

    fi = _parse_optional_int(
        raw.get("flush_interval_sec"), "flush_interval_sec", 1, 60
    )
    if fi is not None:
        out["flush_interval_sec"] = fi

    ebm = _parse_optional_int(
        raw.get("event_batch_max"), "event_batch_max", 50, 1000
    )
    if ebm is not None:
        out["event_batch_max"] = ebm

    bypass_paths = _normalize_path_list(
        raw.get("bypass_paths"), "bypass_paths", MAX_BYPASS_PATHS
    )
    if bypass_paths:
        out["bypass_paths"] = bypass_paths

    ignore_log_paths = _normalize_path_list(
        raw.get("ignore_log_paths"), "ignore_log_paths", MAX_IGNORE_LOG_PATHS
    )
    if ignore_log_paths:
        out["ignore_log_paths"] = ignore_log_paths

    bypass_hosts = _normalize_host_list(
        raw.get("bypass_hosts"), "bypass_hosts", MAX_BYPASS_HOSTS
    )
    if bypass_hosts:
        out["bypass_hosts"] = bypass_hosts

    if not is_fleet:
        rfl = _parse_optional_bool(
            raw.get("replace_fleet_lists"), "replace_fleet_lists"
        )
        if rfl:
            out["replace_fleet_lists"] = True

    return out


def parse_node_config_json(
    raw: str | dict[str, Any] | None, *, is_fleet: bool = False
) -> dict[str, Any]:
    """Safely parse persisted JSON config without raising on corrupt legacy data."""
    try:
        return normalize_node_config(raw, is_fleet=is_fleet)
    except ValueError:
        return {}


def dump_node_config_json(cfg: dict[str, Any]) -> str:
    return json.dumps(cfg or {}, sort_keys=True, separators=(",", ":"))


def resolve_effective_node_config(
    fleet_cfg: dict[str, Any] | None,
    node_cfg: dict[str, Any] | None,
) -> dict[str, Any]:
    """Merge Fleet Defaults and Per-Engine Overrides into the canonical Caddy payload."""
    f = fleet_cfg if isinstance(fleet_cfg, dict) else {}
    n = node_cfg if isinstance(node_cfg, dict) else {}
    replace_lists = bool(n.get("replace_fleet_lists"))

    effective: dict[str, Any] = {}
    for key in SCALAR_KEYS:
        if key in n and n[key] is not None:
            effective[key] = n[key]
        elif key in f and f[key] is not None:
            effective[key] = f[key]

    for key in LIST_KEYS:
        n_list = list(n.get(key) or [])
        if replace_lists:
            merged = n_list
        else:
            f_list = list(f.get(key) or [])
            seen: set[str] = set()
            merged = []
            for item in f_list + n_list:
                if item not in seen:
                    seen.add(item)
                    merged.append(item)
        if merged:
            effective[key] = merged

    return effective


def compute_config_etag(effective_cfg: dict[str, Any]) -> str:
    """Deterministic 16-char hex ETag for a resolved effective engine config."""
    canonical = json.dumps(effective_cfg or {}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def get_fleet_engine_config(db) -> dict[str, Any]:
    raw = db.get_setting("fleet_engine_config", "{}")
    return parse_node_config_json(raw, is_fleet=True)


def set_fleet_engine_config(db, raw_cfg: dict[str, Any] | str | None) -> dict[str, Any]:
    clean = normalize_node_config(raw_cfg, is_fleet=True)
    db.set_setting("fleet_engine_config", dump_node_config_json(clean))
    return clean
