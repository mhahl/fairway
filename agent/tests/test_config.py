"""Tests for fairway_agent.config TOML parsing, TLS safety guard, and validation."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from fairway_agent.config import ConfigError, load_config, parse_config_dict


def test_parse_valid_https_config_merges_mandatory_loopback():
    cfg = parse_config_dict(
        {
            "central": {"url": "https://fairway.example.com/"},
            "node": {"name": "bastion-01"},
            "enforcer": {
                "backend": "firewalld",
                "local_allowlist": ["10.20.0.0/16", "2001:db8::1"],
            },
        }
    )
    assert cfg.central.url == "https://fairway.example.com"
    assert cfg.node.name == "bastion-01"
    assert cfg.enforcer.enforce_blocklists is True
    assert "127.0.0.0/8" in cfg.enforcer.local_allowlist
    assert "::1/128" in cfg.enforcer.local_allowlist
    assert "10.20.0.0/16" in cfg.enforcer.local_allowlist
    assert "2001:db8::1/128" in cfg.enforcer.local_allowlist


def test_rejects_plain_http_for_public_host_unless_allowed():
    with pytest.raises(ConfigError, match="plain HTTP"):
        parse_config_dict({"central": {"url": "http://fairway.example.com"}})

    # Explicitly opting in works
    cfg = parse_config_dict(
        {"central": {"url": "http://fairway.example.com", "allow_insecure_http": True}}
    )
    assert cfg.central.url == "http://fairway.example.com"


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:5000",
        "http://localhost:5000",
        "http://10.0.0.5:5000",
        "http://192.168.1.10:5000",
        "http://172.16.0.9:5000",
        "http://fairway-central.fairway.svc.cluster.local:5000",
        "http://fairway.internal:5000",
    ],
)
def test_allows_plain_http_for_private_and_loopback_hosts(url: str):
    cfg = parse_config_dict({"central": {"url": url}})
    assert cfg.central.url == url


def test_rejects_unsafe_ipset_and_zone_names():
    with pytest.raises(ConfigError, match="ipset_v4"):
        parse_config_dict(
            {
                "central": {"url": "https://fairway.example.com"},
                "enforcer": {"ipset_v4": "bad;rm -rf /"},
            }
        )
    with pytest.raises(ConfigError, match="distinct"):
        parse_config_dict(
            {
                "central": {"url": "https://fairway.example.com"},
                "enforcer": {"ipset_v4": "same_set", "ipset_v6": "same_set"},
            }
        )


def test_enroll_token_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    tok_file = tmp_path / "enroll.token"
    tok_file.write_text("from_file_token\n", encoding="utf-8")
    monkeypatch.setenv("FAIRWAY_ENROLL_TOKEN", "from_env_token")

    cfg_inline = parse_config_dict(
        {
            "central": {
                "url": "https://fairway.example.com",
                "enroll_token": "from_inline_token",
                "enroll_token_file": str(tok_file),
            }
        }
    )
    assert cfg_inline.central.resolve_enroll_token() == "from_inline_token"

    cfg_file = parse_config_dict(
        {
            "central": {
                "url": "https://fairway.example.com",
                "enroll_token_file": str(tok_file),
            }
        }
    )
    assert cfg_file.central.resolve_enroll_token() == "from_file_token"

    cfg_env = parse_config_dict({"central": {"url": "https://fairway.example.com"}})
    assert cfg_env.central.resolve_enroll_token() == "from_env_token"


def test_load_example_config_is_valid():
    example = Path(__file__).resolve().parents[1] / "config.example.toml"
    cfg = load_config(example)
    assert cfg.enforcer.backend == "firewalld"
    assert cfg.enforcer.zone == "drop"
    assert cfg.enforcer.ipset_v4 == "fairway_v4"
    assert cfg.enforcer.ipset_v6 == "fairway_v6"
    assert cfg.sshd.source == "journald"
    assert "sshd-session" in cfg.sshd.identifiers
    assert cfg.node.tags == []


def test_node_tags_validation_and_normalization():
    cfg = parse_config_dict(
        {
            "central": {"url": "https://fairway.example.com"},
            "node": {"name": "bastion-01", "tags": ["Prod", "bastion", "eu-west", "prod"]},
        }
    )
    assert cfg.node.tags == ["bastion", "eu-west", "prod"]

    with pytest.raises(ConfigError, match="reserved"):
        parse_config_dict(
            {
                "central": {"url": "https://fairway.example.com"},
                "node": {"name": "bastion-01", "tags": ["http"]},
            }
        )

    with pytest.raises(ConfigError, match="Invalid tag"):
        parse_config_dict(
            {
                "central": {"url": "https://fairway.example.com"},
                "node": {"name": "bastion-01", "tags": ["bad tag!"]},
            }
        )

