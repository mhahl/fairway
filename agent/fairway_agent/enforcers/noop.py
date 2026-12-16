"""No-op dry-run enforcer for testing and audit-only deployments."""

from __future__ import annotations

import logging

from ..config import EnforcerConfig
from . import BaseEnforcer

log = logging.getLogger("fairway_agent.enforcer.noop")


class NoopEnforcer(BaseEnforcer):
    """Records applied entries in memory without modifying system firewall rules."""

    name = "noop"

    def __init__(self, cfg: EnforcerConfig):
        self.cfg = cfg
        self.last_v4: list[str] = []
        self.last_v6: list[str] = []
        self.setup_called = False
        self.cleared = False
        self.flushed = False

    def setup(self) -> None:
        self.setup_called = True
        log.info("NoopEnforcer initialized (no firewall rules will be modified)")

    def apply(self, v4_entries: list[str], v6_entries: list[str]) -> None:
        self.last_v4 = list(v4_entries)
        self.last_v6 = list(v6_entries)
        self.cleared = False
        log.info("NoopEnforcer: would apply %d IPv4 and %d IPv6 entries", len(v4_entries), len(v6_entries))

    def clear_runtime(self) -> None:
        self.last_v4 = []
        self.last_v6 = []
        self.cleared = True
        log.info("NoopEnforcer: cleared runtime entries")

    def flush(self) -> None:
        self.last_v4 = []
        self.last_v6 = []
        self.flushed = True
        log.info("NoopEnforcer: flushed")
