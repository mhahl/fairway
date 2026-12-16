"""OpenSSH (sshd & OpenSSH 9.8+ sshd-session) log parser and collector."""

from __future__ import annotations

import ipaddress
import logging
import re
import threading
import time
from typing import Any

from ..config import SSHDCollectorConfig
from . import BaseCollector, EventCallback
from .tailer import FileTailer, JournaldTailer

log = logging.getLogger("fairway_agent.sshd")

# Optional syslog header prefix:
#   "Dec 15 12:00:01 host sshd[1234]: <msg>"
#   "2026-12-15T12:00:01.123456+00:00 host sshd-session[5678]: <msg>"
_SYSLOG_PREFIX_RE = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+"
    r"(?P<proc>[a-zA-Z0-9_.-]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# Skip PAM duplicate failure lines to avoid double-counting with OpenSSH's own messages.
_PAM_SKIP_RE = re.compile(r"(?:^|\s)(?:pam_unix\([^)]*\)|PAM\s+\d+\s+more\s+authentication)", re.IGNORECASE)

# Control chars stripped from stored message excerpts.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")

# OpenSSH 8.x / 9.x / 9.8+ message patterns
_FAILED_AUTH_RE = re.compile(
    r"^Failed\s+(?P<method>password|publickey|keyboard-interactive/pam|none)\s+for\s+"
    r"(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)

_INVALID_USER_RE = re.compile(
    r"^Invalid user\s+(?P<user>\S*)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)

_MAX_AUTH_RE = re.compile(
    r"^error:\s+maximum authentication attempts exceeded for\s+"
    r"(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)

_PREAUTH_DISCONNECT_RE = re.compile(
    r"^(?:Disconnected from|Connection closed by)\s+(?P<kind>authenticating|invalid)\s+user\s+"
    r"(?P<user>\S+)\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?.*\[preauth\]"
)

_PREAUTH_SCAN_PATTERNS = (
    re.compile(r"^Did not receive identification string from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"),
    re.compile(r"^Bad protocol version identification\b.*\bfrom\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"),
    re.compile(r"^Banner exchange:\s+Connection from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?:"),
    re.compile(r"^Unable to negotiate with\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?:"),
)

_ACCEPTED_AUTH_RE = re.compile(
    r"^Accepted\s+(?P<method>publickey|password|keyboard-interactive/pam|gssapi-with-mic)\s+for\s+"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)


def _normalize_ip(raw: str) -> str | None:
    token = (raw or "").strip().strip("[]").rstrip(",;:")
    if "%" in token:
        token = token.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(token)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def _clean_text(raw: str, max_len: int) -> str:
    cleaned = _CTRL_RE.sub(" ", (raw or "")).strip()
    return cleaned[:max_len]


def parse_sshd_line(
    line: str,
    *,
    ts: int | None = None,
    service: str = "sshd",
    ignore_users: set[str] | None = None,
    record_accepted: bool = False,
) -> dict[str, Any] | None:
    """Parse a single OpenSSH journald message or syslog line into a Fairway SecurityEvent dict.

    Returns None for unrelated lines, PAM duplicate lines, ignored users, or invalid IPs.
    """
    if not line or not line.strip():
        return None

    msg = line.strip()
    detected_service = (service or "sshd").strip()

    m_sys = _SYSLOG_PREFIX_RE.match(msg)
    if m_sys:
        proc = m_sys.group("proc").lower()
        # In file mode (/var/log/secure), ignore non-sshd processes (sudo, su, cron, etc.).
        if proc not in ("sshd", "sshd-session"):
            return None
        detected_service = proc
        msg = m_sys.group("msg").strip()

    if _PAM_SKIP_RE.search(msg):
        return None

    # Normalize service name to "sshd" for sshd-session so scenarios match consistently,
    # while keeping original process name in attributes if it differs.
    norm_service = "sshd" if detected_service in ("sshd", "sshd-session") else detected_service[:64]
    event_ts = int(ts if ts is not None else time.time())
    ignored = ignore_users or set()

    event_type: str | None = None
    raw_ip = ""
    username = ""
    attrs: dict[str, Any] = {}
    if detected_service == "sshd-session":
        attrs["process"] = "sshd-session"

    if m := _FAILED_AUTH_RE.match(msg):
        event_type = "ssh.auth_failed"
        raw_ip = m.group("ip")
        username = m.group("user")
        attrs["auth_method"] = m.group("method")
        if m.group("invalid"):
            attrs["invalid_user"] = True
        if m.group("port"):
            attrs["port"] = int(m.group("port"))
    elif m := _INVALID_USER_RE.match(msg):
        event_type = "ssh.invalid_user"
        raw_ip = m.group("ip")
        username = m.group("user") or "<empty>"
        if m.group("port"):
            attrs["port"] = int(m.group("port"))
    elif m := _MAX_AUTH_RE.match(msg):
        event_type = "ssh.max_auth_exceeded"
        raw_ip = m.group("ip")
        username = m.group("user")
        if m.group("invalid"):
            attrs["invalid_user"] = True
        if m.group("port"):
            attrs["port"] = int(m.group("port"))
    elif m := _PREAUTH_DISCONNECT_RE.match(msg):
        event_type = "ssh.connection_closed_preauth"
        raw_ip = m.group("ip")
        username = m.group("user")
        attrs["preauth_kind"] = m.group("kind")
        if m.group("port"):
            attrs["port"] = int(m.group("port"))
    elif record_accepted and (m := _ACCEPTED_AUTH_RE.match(msg)):
        event_type = "ssh.auth_accepted"
        raw_ip = m.group("ip")
        username = m.group("user")
        attrs["auth_method"] = m.group("method")
        if m.group("port"):
            attrs["port"] = int(m.group("port"))
    else:
        for pat in _PREAUTH_SCAN_PATTERNS:
            if m := pat.match(msg):
                event_type = "ssh.banner_error"
                raw_ip = m.group("ip")
                if m.group("port"):
                    attrs["port"] = int(m.group("port"))
                break

    if not event_type:
        return None

    ip = _normalize_ip(raw_ip)
    if not ip:
        return None

    clean_user = _clean_text(username, 128)
    if clean_user and clean_user.lower() in ignored:
        return None

    return {
        "ts": event_ts,
        "engine": "ssh",
        "event_type": event_type,
        "ip": ip,
        "username": clean_user,
        "service": norm_service,
        "action": "observed",
        "message": _clean_text(msg, 256),
        "attributes": attrs,
    }


class SSHDCollector(BaseCollector):
    """Collects OpenSSH authentication & scanning events from journald or a log file."""

    name = "sshd"

    def __init__(self, cfg: SSHDCollectorConfig):
        self.cfg = cfg
        self._ignore_users = {u.lower() for u in cfg.ignore_users}

    def run(self, emit: EventCallback, stop_event: threading.Event) -> None:
        if self.cfg.source == "file":
            log.info("Starting SSHD collector in file mode: %s", self.cfg.log_path)
            tailer = FileTailer(self.cfg.log_path, start_at_eof=True)
        else:
            log.info(
                "Starting SSHD collector in journald mode (units=%s identifiers=%s)",
                self.cfg.units,
                self.cfg.identifiers,
            )
            tailer = JournaldTailer(
                units=self.cfg.units,
                identifiers=self.cfg.identifiers,
                journalctl_path=self.cfg.journalctl_path,
            )

        for rec in tailer.stream(stop_event):
            if stop_event.is_set():
                break
            ev = parse_sshd_line(
                rec.message,
                ts=rec.ts,
                service=rec.service,
                ignore_users=self._ignore_users,
                record_accepted=self.cfg.record_accepted,
            )
            if ev is not None:
                emit(ev)
