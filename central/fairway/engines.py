"""Canonical engine roles, open service identifiers, and capability normalization."""

from __future__ import annotations

import json
import re
from typing import Any

VALID_NODE_ROLES = ("hybrid", "enforcer", "sensor")
VALID_SURFACES = ("http", "host")
VALID_SYNC_MODES = ("snapshot", "stream", "none")

ENGINE_TYPE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
SERVICE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,23}$")
VALID_ENFORCE_CAPS = frozenset({"ban", "challenge", "url_rules", "pow"})

# Known HTTP-surface engine types (used as default surface when capabilities omit explicit surface)
_HTTP_ENGINE_TYPES = frozenset({"caddy", "nginx", "traefik", "envoy", "haproxy", "cloudflare", "waf"})

_SERVICE_LABELS: dict[str, str] = {
    "http": "HTTP",
    "ssh": "SSH",
    "mail": "Mail",
    "postfix": "Postfix",
    "dovecot": "Dovecot",
    "vpn": "VPN",
    "wireguard": "WireGuard",
    "pam": "PAM",
    "db": "Database",
    "postgres": "PostgreSQL",
    "nginx": "Nginx",
    "caddy": "Caddy",
}


def is_valid_engine_type(raw: Any) -> bool:
    s = str(raw or "").strip().lower()
    return bool(ENGINE_TYPE_RE.match(s))


def normalize_engine_type(raw: Any, *, default: str = "caddy") -> str:
    s = str(raw or "").strip().lower()
    if not s:
        return default
    if ENGINE_TYPE_RE.match(s):
        return s
    return default


def is_valid_service_name(raw: Any) -> bool:
    s = str(raw or "").strip().lower()
    return bool(SERVICE_NAME_RE.match(s))


def normalize_service_name(raw: Any, *, default: str = "") -> str:
    s = str(raw or "").strip().lower()
    if s in ("web", "caddy"):
        return "http"
    if s == "sshd":
        return "ssh"
    if SERVICE_NAME_RE.match(s):
        return s
    return default


def format_service_label(service: str) -> str:
    s = str(service or "").strip().lower()
    if not s:
        return "Other"
    return _SERVICE_LABELS.get(s, s.upper() if len(s) <= 3 else s.replace("_", " ").replace("-", " ").title())


def normalize_node_role(raw: Any, *, engine_type: str = "caddy") -> str:
    s = str(raw or "").strip().lower()
    if s in VALID_NODE_ROLES:
        return s
    et = str(engine_type or "caddy").strip().lower()
    if et == "enforcer":
        return "enforcer"
    if et == "sensor":
        return "sensor"
    return "hybrid"


def parse_capabilities_raw(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            return {}
    return {}


def sanitize_capabilities_input(
    raw: Any,
    *,
    engine_type: str = "caddy",
    role: str = "hybrid",
) -> dict[str, Any]:
    """Validate and bound an incoming capabilities dict from enrollment or admin API."""
    src = parse_capabilities_raw(raw)
    out: dict[str, Any] = {}

    # Preserve legacy collectors list (e.g. ["sshd"]) and normalize open collects list
    raw_collectors = src.get("collectors")
    if isinstance(raw_collectors, list):
        clean_cols = [
            str(c).strip().lower()[:32]
            for c in raw_collectors[:16]
            if str(c or "").strip() and ENGINE_TYPE_RE.match(str(c).strip().lower())
        ]
        if clean_cols:
            out["collectors"] = sorted(set(clean_cols))

    raw_collects = src.get("collects")
    if isinstance(raw_collects, list):
        clean_collects = [
            norm
            for c in raw_collects[:16]
            if (norm := normalize_service_name(c))
        ]
        if clean_collects:
            out["collects"] = sorted(set(clean_collects))

    raw_enforces = src.get("enforces")
    if isinstance(raw_enforces, list):
        clean_enf = [
            str(e).strip().lower()
            for e in raw_enforces[:8]
            if str(e or "").strip().lower() in VALID_ENFORCE_CAPS
        ]
        out["enforces"] = sorted(set(clean_enf))

    raw_surface = str(src.get("surface") or "").strip().lower()
    if raw_surface in VALID_SURFACES:
        out["surface"] = raw_surface

    raw_sync_mode = str(src.get("sync_mode") or "").strip().lower()
    if raw_sync_mode in VALID_SYNC_MODES:
        out["sync_mode"] = raw_sync_mode

    enforcer = str(src.get("enforcer") or "").strip().lower()[:32]
    if enforcer and ENGINE_TYPE_RE.match(enforcer):
        out["enforcer"] = enforcer

    if "enforce_blocklists" in src and isinstance(src["enforce_blocklists"], bool):
        out["enforce_blocklists"] = src["enforce_blocklists"]

    if src.get("zone"):
        zone = str(src["zone"]).strip()[:32]
        if zone:
            out["zone"] = zone

    if "dry_run" in src and isinstance(src["dry_run"], bool):
        out["dry_run"] = src["dry_run"]

    if src.get("os"):
        out["os"] = str(src["os"]).strip()[:64]
    if src.get("python_version"):
        out["python_version"] = str(src["python_version"]).strip()[:32]

    # Role safety clamps
    eff_role = normalize_node_role(role, engine_type=engine_type)
    if eff_role == "sensor":
        out["enforces"] = []
        out["sync_mode"] = "none"
    elif eff_role == "enforcer":
        out["collects"] = []
        out.pop("collectors", None)

    return out


def resolve_node_capabilities(
    raw_caps: Any,
    *,
    engine_type: str = "caddy",
    role: str = "hybrid",
) -> dict[str, Any]:
    """Resolve full effective capabilities with backwards-compatible defaults for legacy nodes."""
    et = normalize_engine_type(engine_type, default="caddy")
    eff_role = normalize_node_role(role, engine_type=et)
    caps = parse_capabilities_raw(raw_caps)

    # 1. Surface ('http' or 'host')
    surface = str(caps.get("surface") or "").strip().lower()
    if surface not in VALID_SURFACES:
        surface = "http" if et in _HTTP_ENGINE_TYPES else "host"

    # 2. Enforces
    if eff_role == "sensor":
        enforces: list[str] = []
    elif isinstance(caps.get("enforces"), list):
        enforces = [
            str(e).strip().lower()
            for e in caps["enforces"]
            if str(e or "").strip().lower() in VALID_ENFORCE_CAPS
        ]
    elif et == "caddy":
        enforces = ["ban", "challenge", "pow", "url_rules"]
    elif surface == "http":
        enforces = ["ban", "challenge"]
    else:
        enforces = ["ban"]

    # 3. Collects
    if eff_role == "enforcer":
        collects: list[str] = []
    elif isinstance(caps.get("collects"), list) and caps["collects"]:
        collects = [
            norm for c in caps["collects"] if (norm := normalize_service_name(c))
        ]
    elif isinstance(caps.get("collectors"), list) and caps["collectors"]:
        collects = [
            norm for c in caps["collectors"] if (norm := normalize_service_name(c))
        ]
    elif et == "caddy":
        collects = ["http"]
    elif et == "host":
        collects = ["ssh"]
    else:
        collects = []

    # 4. Sync mode
    sync_mode = str(caps.get("sync_mode") or "").strip().lower()
    if eff_role == "sensor":
        sync_mode = "none"
    elif sync_mode not in VALID_SYNC_MODES:
        sync_mode = "snapshot"

    enforcer = str(caps.get("enforcer") or "").strip().lower()
    if not enforcer and eff_role != "sensor":
        if et == "caddy":
            enforcer = "caddy"
        elif et == "host":
            enforcer = "firewalld"
        elif et != "enforcer":
            enforcer = et

    enforce_blocklists = bool(caps.get("enforce_blocklists", True)) if eff_role != "sensor" else False

    return {
        "role": eff_role,
        "engine_type": et,
        "surface": surface,
        "collects": sorted(set(collects)),
        "collectors": list(caps.get("collectors") or []),
        "enforces": sorted(set(enforces)),
        "sync_mode": sync_mode,
        "enforcer": enforcer,
        "enforce_blocklists": enforce_blocklists,
        "os": str(caps.get("os") or ""),
        "has_http_cap": surface == "http" and "url_rules" in enforces,
        "has_host_cap": surface == "host" or (eff_role == "enforcer" and "url_rules" not in enforces),
        "can_collect": eff_role in ("hybrid", "sensor"),
        "can_enforce": eff_role in ("hybrid", "enforcer") and bool(enforces),
        "uses_full_snapshot": eff_role != "sensor" and "url_rules" in enforces,
    }


def capability_chips(resolved: dict[str, Any]) -> list[str]:
    """Build clean UI capability chips from a resolved capabilities dict."""
    chips: list[str] = []
    for svc in resolved.get("collects") or []:
        if svc not in chips:
            chips.append(svc)
    if "pow" in (resolved.get("enforces") or []) or "challenge" in (resolved.get("enforces") or []):
        if "pow" not in chips:
            chips.append("pow")
    enforcer = resolved.get("enforcer") or ""
    if enforcer and enforcer not in ("caddy", "noop") and enforcer not in chips:
        chips.append(enforcer)
    if resolved.get("sync_mode") == "stream" and "stream" not in chips:
        chips.append("stream")
    if not chips:
        chips.append(resolved.get("surface") or "host")
    return chips
