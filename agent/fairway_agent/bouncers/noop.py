"""No-op dry-run bouncer for testing and audit-only deployments."""

from __future__ import annotations

import logging

from ..config import BouncerConfig
from . import BaseBouncer

log = logging.getLogger("fairway_agent.bouncer.noop")


class NoopBouncer(BaseBouncer):
    """Records applied entries in memory without modifying system firewall rules."""

    name = "noop"

    def __init__(self, cfg: BouncerConfig):
        self.cfg = cfg
        self.last_v4: list[str] = []
        self.last_v6: list[str] = []
        self.setup_called = False
        self.cleared = False
        self.flushed = False

    def setup(self) -> None:
        self.setup_called = True
        log.info("NoopBouncer initialized (no firewall rules will be modified)")

    def apply(self, v4_entries: list[str], v6_entries: list[str]) -> None:
        self.last_v4 = list(v4_entries)
        self.last_v6 = list(v6_entries)
        self.cleared = False
        log.info("NoopBouncer: would apply %d IPv4 and %d IPv6 entries", len(v4_entries), len(v6_entries))

    def clear_runtime(self) -> None:
        self.last_v4 = []
        self.last_v6 = []
        self.cleared = True
        log.info("NoopBouncer: cleared runtime entries")

    def flush(self) -> None:
        self.last_v4 = []
        self.last_v6 = []
        self.flushed = True
        log.info("NoopBouncer: flushed")
