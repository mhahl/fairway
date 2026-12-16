"""Tests for fairway-agent modularity: registries, nftables enforcer, regex_log collector, and roles."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from fairway_agent.enforcers import create_enforcer, list_enforcer_backends
from fairway_agent.enforcers.nftables import NftablesEnforcer
from fairway_agent.collectors import create_collectors, list_collector_plugins
from fairway_agent.collectors.regex_log import RegexLogCollector, parse_regex_log_line
from fairway_agent.config import ConfigError, parse_config_dict
from fairway_agent.daemon import FairwayAgentDaemon
from fairway_agent.state import StateStore


def test_registries_expose_builtin_enforcers_and_collectors():
    backends = list_enforcer_backends()
    assert {"firewalld", "nftables", "noop"}.issubset(set(backends))
    collectors = list_collector_plugins()
    assert {"sshd", "regex_log"}.issubset(set(collectors))


def test_nftables_enforcer_atomic_scripts():
    seen_scripts: list[str] = []

    def _fake_runner(cmd, *, input="", text=True, capture_output=True, check=False):
        assert cmd == ["nft", "-f", "-"]
        seen_scripts.append(input)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    cfg = parse_config_dict(
        {
            "central": {"url": "https://fairway.example.com"},
            "enforcer": {
                "backend": "nftables",
                "ipset_v4": "fw_v4",
                "ipset_v6": "fw_v6",
                "nftables": {"table": "fairway_test", "chain": "input", "priority": -15},
            },
        }
    )
    b = NftablesEnforcer(cfg.enforcer, runner=_fake_runner)
    b.setup()
    assert "add table inet fairway_test" in seen_scripts[-1]
    assert "priority -15" in seen_scripts[-1]

    b.apply(["203.0.113.5", "198.51.100.0/24"], ["2001:db8::/32"])
    assert "flush set inet fairway_test fw_v4" in seen_scripts[-1]
    assert "add element inet fairway_test fw_v4 { 203.0.113.5, 198.51.100.0/24 }" in seen_scripts[-1]
    assert "add element inet fairway_test fw_v6 { 2001:db8::/32 }" in seen_scripts[-1]

    b.clear_runtime()
    assert "flush set inet fairway_test fw_v4" in seen_scripts[-1]
    assert "add element" not in seen_scripts[-1]

    b.flush()
    assert seen_scripts[-1].strip() == "delete table inet fairway_test"


def test_regex_log_collector_parses_postfix_and_extracts_attributes():
    cfg = parse_config_dict(
        {
            "central": {"url": "https://fairway.example.com"},
            "node": {"name": "mail-01", "role": "sensor"},
            "collectors": {
                "sshd": {"enabled": False},
                "postfix": {
                    "type": "regex_log",
                    "enabled": True,
                    "engine": "mail",
                    "service": "postfix",
                    "source": "file",
                    "log_path": "/var/log/maillog",
                    "rules": [
                        {
                            "event_type": "mail.auth_failed",
                            "pattern": r"SASL (?P<auth_method>\w+) authentication failed.*\[(?P<ip>[0-9a-fA-F:.]+)\].*sasl_username=(?P<username>\S+)",
                        }
                    ],
                },
            },
        }
    )
    assert cfg.node.role == "sensor"
    assert cfg.enforcer.enabled is False
    cols = create_collectors(cfg)
    assert len(cols) == 1
    assert isinstance(cols[0], RegexLogCollector)
    assert cols[0].service == "mail"

    ev = parse_regex_log_line(
        "Dec 16 08:00:01 mail-01 postfix/smtpd[42]: warning: unknown[203.0.113.88]: SASL LOGIN authentication failed: UGFzc3dvcmQ6 [203.0.113.88] sasl_username=alice@example.com",
        engine="mail",
        service="postfix",
        compiled_rules=cols[0]._compiled,
        ts=1700000000,
    )
    assert ev is not None
    assert ev["engine"] == "mail"
    assert ev["event_type"] == "mail.auth_failed"
    assert ev["ip"] == "203.0.113.88"
    assert ev["username"] == "alice@example.com"
    assert ev["attributes"]["auth_method"] == "LOGIN"


def test_regex_log_requires_ip_capture_group():
    with pytest.raises(ConfigError, match="named"):
        parse_config_dict(
            {
                "central": {"url": "https://fairway.example.com"},
                "collectors": {
                    "bad": {
                        "type": "regex_log",
                        "engine": "mail",
                        "rules": [{"event_type": "mail.err", "pattern": r"failed (\d+)"}],
                    }
                },
            }
        )


def test_enforcer_only_and_sensor_only_daemon_roles(tmp_path: Path):
    # Pure enforcer: zero collectors, nftables backend
    cfg_e = parse_config_dict(
        {
            "central": {"url": "https://fairway.example.com"},
            "node": {"name": "nft-enforcer-01", "role": "enforcer", "state_dir": str(tmp_path / "e")},
            "enforcer": {"backend": "nftables"},
        }
    )
    assert cfg_e.sshd.enabled is False
    assert create_collectors(cfg_e) == []
    e = create_enforcer(cfg_e.enforcer)
    assert isinstance(e, NftablesEnforcer)

    # Pure sensor: enforcer disabled, collectors enabled
    cfg_s = parse_config_dict(
        {
            "central": {"url": "https://fairway.example.com"},
            "node": {"name": "ssh-sensor-01", "role": "sensor", "state_dir": str(tmp_path / "s")},
        }
    )
    d = FairwayAgentDaemon(cfg_s, store=StateStore(str(tmp_path / "s")))
    assert d.enforcer_enabled is False
    assert d.enforcer is None
    caps = d.build_capabilities()
    assert caps["enforces"] == []
    assert caps["sync_mode"] == "none"
    assert "ssh" in caps["collects"]


def test_static_api_key_firewall_enforcer_init_and_daemon(tmp_path: Path, capsys):
    from fairway_agent.cli import main as cli_main
    from fairway_agent.config import load_config

    cfg_path = tmp_path / "enforcer.toml"
    rc = cli_main(
        [
            "init",
            "--url",
            "https://fairway.example.com",
            "--api-key",
            "sk_node_static_nft_key",
            "--name",
            "gw-nft-01",
            "--role",
            "enforcer",
            "--backend",
            "nftables",
            "--state-dir",
            str(tmp_path / "state"),
            "--config",
            str(cfg_path),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "10-nftables.conf" in out
    raw_toml = cfg_path.read_text(encoding="utf-8")
    assert 'api_key = "sk_node_static_nft_key"' in raw_toml
    assert "[enforcer.nftables]" in raw_toml

    # Verify opt-in systemd drop-in exists and grants only CAP_NET_ADMIN + AF_NETLINK
    dropin = Path(__file__).resolve().parents[1] / "packaging" / "systemd" / "10-nftables.conf"
    assert dropin.is_file()
    dropin_text = dropin.read_text(encoding="utf-8")
    assert "CAP_NET_ADMIN" in dropin_text
    assert "AF_NETLINK" in dropin_text

    cfg = load_config(str(cfg_path))
    assert cfg.central.resolve_api_key() == "sk_node_static_nft_key"
    assert cfg.node.role == "enforcer"
    assert cfg.enforcer.backend == "nftables"

    d = FairwayAgentDaemon(cfg, store=StateStore(str(tmp_path / "state")))
    assert d.ensure_enrolled() is True
    assert d._creds is not None
    assert d._creds.api_key == "sk_node_static_nft_key"
