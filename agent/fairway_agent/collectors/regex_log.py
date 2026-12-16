"""Declarative regex log collector for arbitrary Linux services (Postfix, Dovecot, PAM, Nginx, VPN, etc.)."""

from __future__ import annotations

import ipaddress
import logging
import re
import threading
import time
from typing import Any

from ..config import RegexCollectorConfig
from . import BaseCollector
from .tailer import FileTailer, JournaldTailer

log = logging.getLogger("fairway_agent.regex_log")


def _normalize_ip(raw: str) -> str | None:
    s = (raw or "").strip().strip("[]")
    if not s:
        return None
    try:
        addr = ipaddress.ip_address(s)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return None


def parse_regex_log_line(
    line: str,
    *,
    engine: str,
    service: str,
    compiled_rules: list[tuple[str, str, re.Pattern[str]]],
    ts: int | None = None,
) -> dict[str, Any] | None:
    """Match a log line against compiled (event_type, action, pattern) rules.

    Each regex must define a named `(?P<ip>...)` capture group. Optional `(?P<username>...)`
    and `(?P<port>...)` map to top-level event fields; any other named capture groups are stored
    in `attributes`.
    """
    text = (line or "").strip()
    if not text:
        return None
    for event_type, action, pattern in compiled_rules:
        m = pattern.search(text)
        if m is None:
            continue
        gd = m.groupdict()
        ip = _normalize_ip(str(gd.get("ip") or ""))
        if not ip:
            continue
        username = str(gd.get("username") or "").strip()[:128]
        port = 0
        raw_port = gd.get("port")
        if raw_port is not None:
            try:
                p = int(raw_port)
                if 0 < p <= 65535:
                    port = p
            except (TypeError, ValueError):
                port = 0
        attrs: dict[str, str] = {}
        for k, v in gd.items():
            if k in ("ip", "username", "port") or v is None:
                continue
            val = str(v).strip()
            if val:
                attrs[k[:48]] = val[:256]
        return {
            "ts": int(time.time()) if ts is None else int(ts),
            "engine": engine,
            "event_type": event_type,
            "ip": ip,
            "service": service,
            "username": username,
            "port": port,
            "action": action or "observed",
            "message": text[:512],
            "attributes": attrs,
        }
    return None


class RegexLogCollector(BaseCollector):
    """Generic journald/file log collector driven by TOML regex rules."""

    def __init__(self, cfg: RegexCollectorConfig):
        self.cfg = cfg
        self.name = cfg.name
        self.service = cfg.engine
        self._compiled: list[tuple[str, str, re.Pattern[str]]] = [
            (r.event_type, r.action, re.compile(r.pattern)) for r in cfg.rules
        ]

    def run(self, emit, stop_event: threading.Event) -> None:
        if not self.cfg.enabled or not self._compiled:
            return

        def _on_line(line: str, ts: int | None) -> None:
            ev = parse_regex_log_line(
                line,
                engine=self.cfg.engine,
                service=self.cfg.service,
                compiled_rules=self._compiled,
                ts=ts,
            )
            if ev is not None:
                emit(ev)

        if self.cfg.source == "file":
            log.info(
                "Starting regex_log collector %r (engine=%s) in file mode: %s",
                self.cfg.name,
                self.cfg.engine,
                self.cfg.log_path,
            )
            tailer = FileTailer(self.cfg.log_path)
            tailer.run(_on_line, stop_event)
        else:
            log.info(
                "Starting regex_log collector %r (engine=%s) in journald mode (units=%s, ids=%s)",
                self.cfg.name,
                self.cfg.engine,
                self.cfg.units,
                self.cfg.identifiers,
            )
            tailer = JournaldTailer(
                units=self.cfg.units,
                identifiers=self.cfg.identifiers,
                journalctl_path=self.cfg.journalctl_path,
            )
            tailer.run(_on_line, stop_event)
