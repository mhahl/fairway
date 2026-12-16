"""Telemetry collectors and pluggable collector registry for fairway-agent."""

from __future__ import annotations

import logging
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable
from importlib.metadata import entry_points
from typing import Any

log = logging.getLogger("fairway_agent.collectors")

EventCallback = Callable[[dict[str, Any]], None]


class BaseCollector(ABC):
    """Abstract base class for host log/journal telemetry collectors."""

    name: str = "base"
    service: str = "ssh"

    @abstractmethod
    def run(self, emit: EventCallback, stop_event: threading.Event) -> None:
        """Run collector loop until stop_event is set, invoking emit(event_dict)."""


CollectorFactory = Callable[[Any], list[BaseCollector]]
COLLECTOR_REGISTRY: dict[str, CollectorFactory] = {}
_ENTRY_POINTS_LOADED = False


def register_collector(name: str, factory: CollectorFactory) -> None:
    """Register a collector factory by name."""
    COLLECTOR_REGISTRY[str(name).strip().lower()] = factory


def _ensure_builtin_collectors() -> None:
    global _ENTRY_POINTS_LOADED
    if "sshd" not in COLLECTOR_REGISTRY:
        def _build_sshd(cfg: Any) -> list[BaseCollector]:
            if getattr(cfg, "sshd", None) is not None and cfg.sshd.enabled:
                from .sshd import SSHDCollector

                return [SSHDCollector(cfg.sshd)]
            return []

        register_collector("sshd", _build_sshd)

    if "regex_log" not in COLLECTOR_REGISTRY:
        def _build_regex(cfg: Any) -> list[BaseCollector]:
            from .regex_log import RegexLogCollector

            out: list[BaseCollector] = []
            for rcfg in getattr(cfg, "regex_collectors", ()) or ():
                if rcfg.enabled and rcfg.rules:
                    out.append(RegexLogCollector(rcfg))
            return out

        register_collector("regex_log", _build_regex)

    if not _ENTRY_POINTS_LOADED:
        _ENTRY_POINTS_LOADED = True
        try:
            for ep in entry_points(group="fairway_agent.collectors"):
                try:
                    factory = ep.load()
                    if callable(factory):
                        register_collector(ep.name, factory)
                except Exception as exc:
                    log.warning("Failed to load collector plugin %r: %s", ep.name, exc)
        except Exception:
            pass


def list_collector_plugins() -> list[str]:
    _ensure_builtin_collectors()
    return sorted(COLLECTOR_REGISTRY.keys())


def create_collectors(cfg: Any) -> list[BaseCollector]:
    """Instantiate all enabled collectors for an AgentConfig (skipped for pure enforcers)."""
    if getattr(getattr(cfg, "node", None), "role", "hybrid") == "enforcer":
        return []
    _ensure_builtin_collectors()
    out: list[BaseCollector] = []
    for name, factory in COLLECTOR_REGISTRY.items():
        try:
            items = factory(cfg)
            if items:
                out.extend(items)
        except Exception as exc:
            log.error("Failed to initialize collector %r: %s", name, exc)
            raise
    return out
