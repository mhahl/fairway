"""Atomic nftables host firewall enforcer using stdin `nft -f -` transactions (zero third-party deps)."""

from __future__ import annotations

import logging
import subprocess
from typing import Callable

from ..config import EnforcerConfig
from . import BaseEnforcer

log = logging.getLogger("fairway_agent.enforcer.nftables")

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


class NftablesEnforcer(BaseEnforcer):
    """Manages an isolated `table inet <table_name>` with interval sets for IPv4 & IPv6 drops."""

    name = "nftables"

    def __init__(self, cfg: EnforcerConfig, *, runner: CommandRunner | None = None):
        self.cfg = cfg
        self._run: CommandRunner = runner or subprocess.run
        self._table = cfg.nft_table or "fairway"
        self._chain = cfg.nft_chain or "input"
        self._priority = int(cfg.nft_priority)
        self._set_v4 = cfg.ipset_v4 or "fairway_v4"
        self._set_v6 = cfg.ipset_v6 or "fairway_v6"
        self._nft_bin = cfg.nft_path or "nft"

    def _exec_nft(self, script: str, *, check: bool = True) -> subprocess.CompletedProcess[str]:
        res = self._run(
            [self._nft_bin, "-f", "-"],
            input=script,
            text=True,
            capture_output=True,
            check=False,
        )
        if check and res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip()
            raise RuntimeError(f"nft command failed (rc={res.returncode}): {err}")
        return res

    def _base_table_script(self) -> str:
        """Idempotent table, interval sets, and input drop chain creation script."""
        return "\n".join(
            [
                f"add table inet {self._table}",
                f"add set inet {self._table} {self._set_v4} {{ type ipv4_addr; flags interval; auto-merge; }}",
                f"add set inet {self._table} {self._set_v6} {{ type ipv6_addr; flags interval; auto-merge; }}",
                f"add chain inet {self._table} {self._chain} {{ type filter hook input priority {self._priority}; policy accept; }}",
                f"flush chain inet {self._table} {self._chain}",
                f"add rule inet {self._table} {self._chain} ip saddr @{self._set_v4} drop",
                f"add rule inet {self._table} {self._chain} ip6 saddr @{self._set_v6} drop",
                "",
            ]
        )

    def setup(self) -> None:
        self._exec_nft(self._base_table_script())
        log.info(
            "nftables enforcer initialized (table=inet %s, chain=%s, sets=%s/%s)",
            self._table,
            self._chain,
            self._set_v4,
            self._set_v6,
        )

    def apply(self, v4_entries: list[str], v6_entries: list[str]) -> None:
        lines = [
            self._base_table_script().rstrip("\n"),
            f"flush set inet {self._table} {self._set_v4}",
            f"flush set inet {self._table} {self._set_v6}",
        ]
        if v4_entries:
            # Chunk element lists to keep individual nft lines readable & bounded
            for i in range(0, len(v4_entries), 2000):
                chunk = ", ".join(v4_entries[i : i + 2000])
                lines.append(f"add element inet {self._table} {self._set_v4} {{ {chunk} }}")
        if v6_entries:
            for i in range(0, len(v6_entries), 2000):
                chunk = ", ".join(v6_entries[i : i + 2000])
                lines.append(f"add element inet {self._table} {self._set_v6} {{ {chunk} }}")
        lines.append("")
        self._exec_nft("\n".join(lines))
        log.info(
            "Applied %d IPv4 and %d IPv6 entries to nftables table inet %s",
            len(v4_entries),
            len(v6_entries),
            self._table,
        )

    def clear_runtime(self) -> None:
        script = "\n".join(
            [
                f"add table inet {self._table}",
                f"add set inet {self._table} {self._set_v4} {{ type ipv4_addr; flags interval; auto-merge; }}",
                f"add set inet {self._table} {self._set_v6} {{ type ipv6_addr; flags interval; auto-merge; }}",
                f"flush set inet {self._table} {self._set_v4}",
                f"flush set inet {self._table} {self._set_v6}",
                "",
            ]
        )
        self._exec_nft(script)
        log.info("Cleared runtime nftables sets in table inet %s", self._table)

    def flush(self) -> None:
        # Delete table if present (non-fatal if already removed)
        res = self._exec_nft(f"delete table inet {self._table}\n", check=False)
        if res.returncode == 0:
            log.info("Removed nftables table inet %s", self._table)
        else:
            log.debug("nftables delete table inet %s returned rc=%d (%s)", self._table, res.returncode, (res.stderr or "").strip())
