"""Host firewall enforcers and fast IPv4/IPv6 CIDR interval subtraction."""

from __future__ import annotations

import ipaddress
import logging
from abc import ABC, abstractmethod
from collections.abc import Callable
from importlib.metadata import entry_points
from typing import Any

from ..config import EnforcerConfig

log = logging.getLogger("fairway_agent.enforcer")


def _parse_interval(raw: str) -> tuple[int, int, int] | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        if "/" in text:
            net = ipaddress.ip_network(text, strict=False)
            return (net.version, int(net.network_address), int(net.broadcast_address))
        addr = ipaddress.ip_address(text)
        v = int(addr)
        return (addr.version, v, v)
    except ValueError:
        return None


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if len(intervals) <= 1:
        return intervals
    intervals.sort()
    merged: list[tuple[int, int]] = [intervals[0]]
    for start, end in intervals[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end + 1:
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return merged


def _subtract_intervals(
    blocked: list[tuple[int, int]],
    allowed: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Subtract sorted, merged allowed intervals from sorted, merged blocked intervals in O(N + M)."""
    if not blocked or not allowed:
        return blocked
    result: list[tuple[int, int]] = []
    j = 0
    n_allow = len(allowed)
    for b_start, b_end in blocked:
        cur = b_start
        while j < n_allow and allowed[j][1] < cur:
            j += 1
        k = j
        while k < n_allow and allowed[k][0] <= b_end:
            a_start, a_end = allowed[k]
            if a_start > cur:
                result.append((cur, min(b_end, a_start - 1)))
            if a_end >= b_end:
                cur = b_end + 1
                break
            cur = max(cur, a_end + 1)
            k += 1
        if cur <= b_end:
            result.append((cur, b_end))
    return result


def _intervals_to_entries(intervals: list[tuple[int, int]], version: int) -> list[str]:
    entries: list[str] = []
    addr_cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    max_pfx = 32 if version == 4 else 128
    for start, end in intervals:
        if start == end:
            entries.append(str(addr_cls(start)))
            continue
        for net in ipaddress.summarize_address_range(addr_cls(start), addr_cls(end)):
            if net.prefixlen == max_pfx:
                entries.append(str(net.network_address))
            else:
                entries.append(str(net))
    return entries


def compile_enforcer_entries(
    payload: dict[str, Any],
    *,
    local_allowlist: list[str],
    maxelem: int = 500000,
) -> tuple[list[str], list[str]]:
    """Compile Central's scope=decisions payload into (v4_entries, v6_entries) for firewalld.

    Subtracts both Central's explicit allowlist AND the strictly local `local_allowlist`
    (which always includes loopback 127.0.0.0/8 and ::1/128).
    """
    decisions = payload.get("decisions") or {}
    raw_ips = decisions.get("ips") or []
    raw_cidrs = decisions.get("cidrs") or []
    central_allow = payload.get("allowlist") or []

    v4_blocked: list[tuple[int, int]] = []
    v6_blocked: list[tuple[int, int]] = []
    for raw in (*raw_ips, *raw_cidrs):
        parsed = _parse_interval(str(raw))
        if parsed is None:
            continue
        ver, start, end = parsed
        if ver == 4:
            v4_blocked.append((start, end))
        else:
            v6_blocked.append((start, end))

    v4_allow: list[tuple[int, int]] = []
    v6_allow: list[tuple[int, int]] = []
    for raw in (*central_allow, *local_allowlist):
        parsed = _parse_interval(str(raw))
        if parsed is None:
            continue
        ver, start, end = parsed
        if ver == 4:
            v4_allow.append((start, end))
        else:
            v6_allow.append((start, end))

    v4_merged = _merge_intervals(v4_blocked)
    v6_merged = _merge_intervals(v6_blocked)
    v4_allow_merged = _merge_intervals(v4_allow)
    v6_allow_merged = _merge_intervals(v6_allow)

    v4_final = _subtract_intervals(v4_merged, v4_allow_merged)
    v6_final = _subtract_intervals(v6_merged, v6_allow_merged)

    v4_entries = _intervals_to_entries(v4_final, 4)
    v6_entries = _intervals_to_entries(v6_final, 6)

    if len(v4_entries) > maxelem:
        log.warning(
            "IPv4 block entries (%d) exceed maxelem=%d; truncating to %d",
            len(v4_entries),
            maxelem,
            maxelem,
        )
        v4_entries = v4_entries[:maxelem]
    if len(v6_entries) > maxelem:
        log.warning(
            "IPv6 block entries (%d) exceed maxelem=%d; truncating to %d",
            len(v6_entries),
            maxelem,
            maxelem,
        )
        v6_entries = v6_entries[:maxelem]

    return v4_entries, v6_entries


class BaseEnforcer(ABC):
    """Abstract host firewall enforcer interface."""

    name: str = "base"

    @abstractmethod
    def setup(self) -> None:
        """Ensure firewall sets/zones exist and start any reload listener."""

    @abstractmethod
    def apply(self, v4_entries: list[str], v6_entries: list[str]) -> None:
        """Atomically replace enforced IPv4/IPv6 blocked entries."""

    @abstractmethod
    def clear_runtime(self) -> None:
        """Empty runtime enforcement sets (used when dry_run is enabled)."""

    @abstractmethod
    def flush(self) -> None:
        """Remove all Fairway-managed firewall sets and bindings permanently."""

    def close(self) -> None:
        """Release resources / stop signal listener threads."""


EnforcerFactory = Callable[[EnforcerConfig], BaseEnforcer]
ENFORCER_REGISTRY: dict[str, EnforcerFactory] = {}
_ENFORCER_ENTRY_POINTS_LOADED = False


def register_enforcer(name: str, factory: EnforcerFactory) -> None:
    """Register an enforcer backend factory by name."""
    ENFORCER_REGISTRY[str(name).strip().lower()] = factory


def _ensure_builtin_enforcers() -> None:
    global _ENFORCER_ENTRY_POINTS_LOADED
    if "noop" not in ENFORCER_REGISTRY:
        def _build_noop(cfg: EnforcerConfig) -> BaseEnforcer:
            from .noop import NoopEnforcer

            return NoopEnforcer(cfg)

        register_enforcer("noop", _build_noop)

    if "firewalld" not in ENFORCER_REGISTRY:
        def _build_firewalld(cfg: EnforcerConfig) -> BaseEnforcer:
            from .firewalld import FirewalldEnforcer

            return FirewalldEnforcer(cfg)

        register_enforcer("firewalld", _build_firewalld)

    if "nftables" not in ENFORCER_REGISTRY:
        def _build_nftables(cfg: EnforcerConfig) -> BaseEnforcer:
            from .nftables import NftablesEnforcer

            return NftablesEnforcer(cfg)

        register_enforcer("nftables", _build_nftables)

    if not _ENFORCER_ENTRY_POINTS_LOADED:
        _ENFORCER_ENTRY_POINTS_LOADED = True
        try:
            for ep in entry_points(group="fairway_agent.enforcers"):
                try:
                    factory = ep.load()
                    if callable(factory):
                        register_enforcer(ep.name, factory)
                except Exception as exc:
                    log.warning("Failed to load enforcer plugin %r: %s", ep.name, exc)
        except Exception:
            pass


def list_enforcer_backends() -> list[str]:
    _ensure_builtin_enforcers()
    return sorted(ENFORCER_REGISTRY.keys())


def create_enforcer(cfg: EnforcerConfig) -> BaseEnforcer:
    """Instantiate configured enforcer backend from registry (supports entry_points plugins)."""
    _ensure_builtin_enforcers()
    key = (cfg.backend or "firewalld").strip().lower()
    factory = ENFORCER_REGISTRY.get(key)
    if factory is None:
        raise ValueError(
            f"Unsupported enforcer backend: {cfg.backend!r} (available: {sorted(ENFORCER_REGISTRY.keys())})"
        )
    return factory(cfg)
