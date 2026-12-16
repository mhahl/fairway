"""Configuration loader and validator for fairway-agent (/etc/fairway/config.toml)."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DEFAULT_CONFIG_PATH = "/etc/fairway/config.toml"
SAFE_IDENT_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9:_-]{0,31}$")
SERVICE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,23}$")
EVENT_TYPE_RE = re.compile(r"^[a-z0-9._-]{1,64}$")
MAX_NODE_TAGS = 16
MANDATORY_LOOPBACK_ALLOWLIST = ("127.0.0.0/8", "::1/128")
PRIVATE_HOST_SUFFIXES = (".svc", ".svc.cluster.local", ".local", ".internal")
VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
VALID_ROLES = {"hybrid", "enforcer", "sensor"}
VALID_BACKENDS = {"firewalld", "nftables", "noop"}
VALID_SSHD_SOURCES = {"journald", "file"}


class ConfigError(ValueError):
    """Raised when configuration is invalid or unsafe."""


def _is_private_or_loopback_host(hostname: str) -> bool:
    """Return True if hostname is loopback, RFC1918/ULA/link-local IP, or internal suffix."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host == "localhost" or any(host.endswith(sfx) for sfx in PRIVATE_HOST_SUFFIXES):
        return True
    try:
        addr = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return bool(addr.is_loopback or addr.is_private or addr.is_link_local)


def _normalize_cidr(raw: str) -> str:
    """Parse an IP or CIDR string into canonical network notation."""
    text = (raw or "").strip()
    if not text:
        raise ConfigError("Empty entry in local_allowlist")
    try:
        if "/" in text:
            net = ipaddress.ip_network(text, strict=False)
        else:
            addr = ipaddress.ip_address(text)
            net = ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
    except ValueError as exc:
        raise ConfigError(f"Invalid CIDR/IP in local_allowlist: {raw!r}") from exc
    return str(net)


def _clamp_int(val: Any, *, name: str, lo: int, hi: int, default: int) -> int:
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, int):
        raise ConfigError(f"{name} must be an integer")
    if val < lo or val > hi:
        raise ConfigError(f"{name} must be between {lo} and {hi} (got {val})")
    return val


@dataclass(slots=True)
class CentralConfig:
    url: str
    enroll_token: str = ""
    enroll_token_file: str = ""
    api_key: str = ""
    api_key_file: str = ""
    ca_file: str = ""
    insecure_skip_verify: bool = False
    allow_insecure_http: bool = False
    sync_interval_sec: int = 15
    flush_interval_sec: int = 5
    event_batch_max: int = 250
    timeout_sec: int = 15

    def resolve_enroll_token(self) -> str:
        """Resolve enrollment token: inline config -> token file -> env var."""
        if self.enroll_token.strip():
            return self.enroll_token.strip()
        if self.enroll_token_file.strip():
            p = Path(self.enroll_token_file.strip())
            if p.is_file():
                tok = p.read_text(encoding="utf-8").strip()
                if tok:
                    return tok
        return os.environ.get("FAIRWAY_ENROLL_TOKEN", "").strip()

    def resolve_api_key(self) -> str:
        """Resolve pre-provisioned static enforcer/node API key: inline -> file -> env var."""
        if self.api_key.strip():
            return self.api_key.strip()
        if self.api_key_file.strip():
            p = Path(self.api_key_file.strip())
            if p.is_file():
                key = p.read_text(encoding="utf-8").strip()
                if key:
                    return key
        return os.environ.get("FAIRWAY_API_KEY", "").strip()


@dataclass(slots=True)
class NodeConfig:
    name: str = ""
    role: str = "hybrid"
    state_dir: str = "/var/lib/fairway"
    dry_run: bool = False
    log_level: str = "INFO"
    tags: list[str] = field(default_factory=list)


@dataclass(slots=True)
class RegexRuleConfig:
    event_type: str
    pattern: str
    action: str = "observed"


@dataclass(slots=True)
class RegexCollectorConfig:
    name: str
    engine: str
    service: str
    enabled: bool = True
    source: str = "journald"
    units: list[str] = field(default_factory=list)
    identifiers: list[str] = field(default_factory=list)
    log_path: str = ""
    journalctl_path: str = "journalctl"
    rules: list[RegexRuleConfig] = field(default_factory=list)


@dataclass(slots=True)
class SSHDCollectorConfig:
    enabled: bool = True
    source: str = "journald"
    units: list[str] = field(default_factory=lambda: ["sshd.service", "ssh.service"])
    identifiers: list[str] = field(default_factory=lambda: ["sshd", "sshd-session"])
    log_path: str = "/var/log/secure"
    journalctl_path: str = "journalctl"
    ignore_users: list[str] = field(default_factory=list)
    record_accepted: bool = False


@dataclass(slots=True)
class EnforcerConfig:
    enabled: bool = True
    backend: str = "firewalld"
    enforce_blocklists: bool = True
    ipset_v4: str = "fairway_v4"
    ipset_v6: str = "fairway_v6"
    zone: str = "drop"
    maxelem: int = 500000
    nft_table: str = "fairway"
    nft_chain: str = "input"
    nft_priority: int = -10
    nft_path: str = "nft"
    local_allowlist: list[str] = field(default_factory=lambda: list(MANDATORY_LOOPBACK_ALLOWLIST))


@dataclass(slots=True)
class AgentConfig:
    central: CentralConfig
    node: NodeConfig
    sshd: SSHDCollectorConfig
    enforcer: EnforcerConfig
    regex_collectors: list[RegexCollectorConfig] = field(default_factory=list)
    config_path: str = DEFAULT_CONFIG_PATH


def parse_config_dict(raw: dict[str, Any], *, config_path: str = DEFAULT_CONFIG_PATH) -> AgentConfig:
    """Validate and construct an AgentConfig from a parsed TOML dict."""
    if not isinstance(raw, dict):
        raise ConfigError("Root TOML document must be a table")

    c_raw = raw.get("central") or {}
    if not isinstance(c_raw, dict):
        raise ConfigError("[central] must be a table")

    url = str(c_raw.get("url") or "").strip().rstrip("/")
    if not url:
        raise ConfigError("[central].url is required")
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigError(f"[central].url must be a valid http(s) URL (got {url!r})")

    allow_insecure_http = bool(c_raw.get("allow_insecure_http", False))
    if scheme == "http" and not allow_insecure_http and not _is_private_or_loopback_host(parsed.hostname):
        raise ConfigError(
            f"[central].url uses plain HTTP for non-private host {parsed.hostname!r}; "
            "use HTTPS or explicitly set allow_insecure_http = true"
        )

    ca_file = str(c_raw.get("ca_file") or "").strip()
    if ca_file and not Path(ca_file).is_file():
        raise ConfigError(f"[central].ca_file does not exist: {ca_file}")

    central = CentralConfig(
        url=url,
        enroll_token=str(c_raw.get("enroll_token") or "").strip(),
        enroll_token_file=str(c_raw.get("enroll_token_file") or "").strip(),
        api_key=str(c_raw.get("api_key") or "").strip(),
        api_key_file=str(c_raw.get("api_key_file") or "").strip(),
        ca_file=ca_file,
        insecure_skip_verify=bool(c_raw.get("insecure_skip_verify", False)),
        allow_insecure_http=allow_insecure_http,
        sync_interval_sec=_clamp_int(
            c_raw.get("sync_interval_sec"), name="[central].sync_interval_sec", lo=5, hi=300, default=15
        ),
        flush_interval_sec=_clamp_int(
            c_raw.get("flush_interval_sec"), name="[central].flush_interval_sec", lo=1, hi=60, default=5
        ),
        event_batch_max=_clamp_int(
            c_raw.get("event_batch_max"), name="[central].event_batch_max", lo=50, hi=1000, default=250
        ),
        timeout_sec=_clamp_int(
            c_raw.get("timeout_sec"), name="[central].timeout_sec", lo=3, hi=120, default=15
        ),
    )

    n_raw = raw.get("node") or {}
    if not isinstance(n_raw, dict):
        raise ConfigError("[node] must be a table")
    node_name = str(n_raw.get("name") or "").strip() or socket.gethostname()
    if not node_name:
        raise ConfigError("[node].name could not be determined")
    state_dir = str(n_raw.get("state_dir") or "/var/lib/fairway").strip() or "/var/lib/fairway"
    log_level = str(n_raw.get("log_level") or "INFO").strip().upper()
    if log_level not in VALID_LOG_LEVELS:
        raise ConfigError(f"[node].log_level must be one of {sorted(VALID_LOG_LEVELS)}")

    raw_tags = n_raw.get("tags")
    if raw_tags is None:
        raw_tags = []
    if not isinstance(raw_tags, list):
        raise ConfigError("[node].tags must be a list of lowercase tag strings")
    norm_tags: list[str] = []
    seen_tags: set[str] = set()
    for t in raw_tags:
        tl = str(t or "").strip().lower()
        if not tl:
            continue
        if tl in ("http", "host", "all", "*"):
            raise ConfigError(
                f"Tag {t!r} in [node].tags is reserved for automatic engine capability labels"
            )
        if not TAG_RE.match(tl):
            raise ConfigError(
                f"Invalid tag in [node].tags: {t!r} (use 1-32 lowercase letters, digits, ':', '_', '-')"
            )
        if tl not in seen_tags:
            seen_tags.add(tl)
            norm_tags.append(tl)
    if len(norm_tags) > MAX_NODE_TAGS:
        raise ConfigError(f"[node].tags exceeds max of {MAX_NODE_TAGS} tags")

    role = str(n_raw.get("role") or "hybrid").strip().lower()
    if role not in VALID_ROLES:
        raise ConfigError(f"[node].role must be one of {sorted(VALID_ROLES)}")

    node = NodeConfig(
        name=node_name,
        role=role,
        state_dir=state_dir,
        dry_run=bool(n_raw.get("dry_run", False)),
        log_level=log_level,
        tags=sorted(norm_tags),
    )

    col_raw = raw.get("collectors") or {}
    if not isinstance(col_raw, dict):
        raise ConfigError("[collectors] must be a table")
    sshd_raw = col_raw.get("sshd") or {}
    if not isinstance(sshd_raw, dict):
        raise ConfigError("[collectors.sshd] must be a table")
    sshd_source = str(sshd_raw.get("source") or "journald").strip().lower()
    if sshd_source not in VALID_SSHD_SOURCES:
        raise ConfigError(f"[collectors.sshd].source must be one of {sorted(VALID_SSHD_SOURCES)}")

    units = [str(u).strip() for u in (sshd_raw.get("units") or ["sshd.service", "ssh.service"]) if str(u).strip()]
    identifiers = [
        str(i).strip() for i in (sshd_raw.get("identifiers") or ["sshd", "sshd-session"]) if str(i).strip()
    ]
    ignore_users = [str(u).strip().lower() for u in (sshd_raw.get("ignore_users") or []) if str(u).strip()]
    sshd_enabled_default = role != "enforcer"
    sshd = SSHDCollectorConfig(
        enabled=bool(sshd_raw.get("enabled", sshd_enabled_default)) if role != "enforcer" else False,
        source=sshd_source,
        units=units,
        identifiers=identifiers,
        log_path=str(sshd_raw.get("log_path") or "/var/log/secure").strip(),
        journalctl_path=str(sshd_raw.get("journalctl_path") or "journalctl").strip(),
        ignore_users=ignore_users,
        record_accepted=bool(sshd_raw.get("record_accepted", False)),
    )

    regex_collectors: list[RegexCollectorConfig] = []
    for col_name, col_tbl in col_raw.items():
        if col_name == "sshd" or not isinstance(col_tbl, dict):
            continue
        col_type = str(col_tbl.get("type") or "regex_log").strip().lower()
        if col_type != "regex_log":
            raise ConfigError(f"[collectors.{col_name}].type unsupported: {col_type!r}")
        if not SAFE_IDENT_RE.match(col_name):
            raise ConfigError(f"Invalid collector section name: {col_name!r}")
        c_engine = str(col_tbl.get("engine") or col_name).strip().lower()
        if not SERVICE_NAME_RE.match(c_engine):
            raise ConfigError(f"[collectors.{col_name}].engine must match {SERVICE_NAME_RE.pattern}")
        c_service = str(col_tbl.get("service") or col_name).strip()[:64]
        c_source = str(col_tbl.get("source") or "journald").strip().lower()
        if c_source not in VALID_SSHD_SOURCES:
            raise ConfigError(f"[collectors.{col_name}].source must be one of {sorted(VALID_SSHD_SOURCES)}")
        raw_rules = col_tbl.get("rules") or []
        if not isinstance(raw_rules, list):
            raise ConfigError(f"[collectors.{col_name}].rules must be a list of tables")
        parsed_rules: list[RegexRuleConfig] = []
        for idx, rr in enumerate(raw_rules):
            if not isinstance(rr, dict):
                raise ConfigError(f"[collectors.{col_name}].rules[{idx}] must be a table")
            ev_type = str(rr.get("event_type") or "").strip().lower()
            pat = str(rr.get("pattern") or "")
            act = str(rr.get("action") or "observed").strip().lower() or "observed"
            if not EVENT_TYPE_RE.match(ev_type):
                raise ConfigError(f"[collectors.{col_name}].rules[{idx}].event_type invalid: {ev_type!r}")
            if not pat:
                raise ConfigError(f"[collectors.{col_name}].rules[{idx}].pattern is required")
            try:
                comp = re.compile(pat)
            except re.error as exc:
                raise ConfigError(f"[collectors.{col_name}].rules[{idx}].pattern regex error: {exc}") from exc
            if "ip" not in comp.groupindex:
                raise ConfigError(
                    f"[collectors.{col_name}].rules[{idx}].pattern must include a named (?P<ip>...) group"
                )
            parsed_rules.append(RegexRuleConfig(event_type=ev_type, pattern=pat, action=act))
        regex_collectors.append(
            RegexCollectorConfig(
                name=col_name,
                engine=c_engine,
                service=c_service,
                enabled=bool(col_tbl.get("enabled", True)) and role != "enforcer",
                source=c_source,
                units=[str(u).strip() for u in (col_tbl.get("units") or []) if str(u).strip()],
                identifiers=[str(i).strip() for i in (col_tbl.get("identifiers") or []) if str(i).strip()],
                log_path=str(col_tbl.get("log_path") or "").strip(),
                journalctl_path=str(col_tbl.get("journalctl_path") or "journalctl").strip(),
                rules=parsed_rules,
            )
        )

    e_raw = raw.get("enforcer") or {}
    if not isinstance(e_raw, dict):
        raise ConfigError("[enforcer] must be a table")
    enforcer_enabled = bool(e_raw.get("enabled", role != "sensor")) and role != "sensor"
    backend = str(e_raw.get("backend") or "firewalld").strip().lower()
    if backend not in VALID_BACKENDS:
        raise ConfigError(f"[enforcer].backend must be one of {sorted(VALID_BACKENDS)}")
    ipset_v4 = str(e_raw.get("ipset_v4") or "fairway_v4").strip()
    ipset_v6 = str(e_raw.get("ipset_v6") or "fairway_v6").strip()
    zone = str(e_raw.get("zone") or "drop").strip()
    nft_raw = e_raw.get("nftables") if isinstance(e_raw.get("nftables"), dict) else {}
    nft_table = str(nft_raw.get("table") or e_raw.get("nft_table") or "fairway").strip()
    nft_chain = str(nft_raw.get("chain") or e_raw.get("nft_chain") or "input").strip()
    nft_priority = _clamp_int(
        nft_raw.get("priority") if "priority" in nft_raw else e_raw.get("nft_priority"),
        name="[enforcer.nftables].priority",
        lo=-300,
        hi=300,
        default=-10,
    )
    nft_path = str(nft_raw.get("nft_path") or e_raw.get("nft_path") or "nft").strip() or "nft"
    for field_name, field_val in (
        ("ipset_v4", ipset_v4),
        ("ipset_v6", ipset_v6),
        ("zone", zone),
        ("nft_table", nft_table),
        ("nft_chain", nft_chain),
    ):
        if not SAFE_IDENT_RE.match(field_val):
            raise ConfigError(f"[enforcer].{field_name} contains invalid characters: {field_val!r}")
    if ipset_v4 == ipset_v6:
        raise ConfigError("[enforcer].ipset_v4 and ipset_v6 must be distinct")

    maxelem = _clamp_int(
        e_raw.get("maxelem"), name="[enforcer].maxelem", lo=1000, hi=2_000_000, default=500000
    )

    raw_allow = e_raw.get("local_allowlist")
    if raw_allow is None:
        raw_allow = []
    if not isinstance(raw_allow, list):
        raise ConfigError("[enforcer].local_allowlist must be a list of IP/CIDR strings")
    allow_seen: set[str] = set()
    normalized_allow: list[str] = []
    for item in [*MANDATORY_LOOPBACK_ALLOWLIST, *[str(x) for x in raw_allow]]:
        cidr = _normalize_cidr(item)
        if cidr not in allow_seen:
            allow_seen.add(cidr)
            normalized_allow.append(cidr)

    enforcer = EnforcerConfig(
        enabled=enforcer_enabled,
        backend=backend,
        enforce_blocklists=bool(e_raw.get("enforce_blocklists", True)),
        ipset_v4=ipset_v4,
        ipset_v6=ipset_v6,
        zone=zone,
        maxelem=maxelem,
        nft_table=nft_table,
        nft_chain=nft_chain,
        nft_priority=nft_priority,
        nft_path=nft_path,
        local_allowlist=normalized_allow,
    )

    return AgentConfig(
        central=central,
        node=node,
        sshd=sshd,
        enforcer=enforcer,
        regex_collectors=regex_collectors,
        config_path=config_path,
    )


def load_config(path: str | Path = DEFAULT_CONFIG_PATH) -> AgentConfig:
    """Load and validate an AgentConfig from a TOML file on disk."""
    cfg_path = Path(path)
    if not cfg_path.is_file():
        raise ConfigError(f"Configuration file not found: {cfg_path}")
    try:
        with cfg_path.open("rb") as fh:
            raw = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML syntax in {cfg_path}: {exc}") from exc
    return parse_config_dict(raw, config_path=str(cfg_path))
