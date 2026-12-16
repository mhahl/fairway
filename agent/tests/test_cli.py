"""Tests for fairway-agent CLI subcommands (init, check-config, test-log, flush-enforcer)."""

from __future__ import annotations

import json
import stat
from pathlib import Path

from fairway_agent.cli import main


def test_cli_init_check_config_and_flush_noop(tmp_path: Path, capsys):
    cfg_path = tmp_path / "config.toml"
    state_dir = tmp_path / "state"

    rc = main(
        [
            "init",
            "--url",
            "https://fairway.example.com",
            "--token",
            "enr_test_123",
            "--name",
            "rhel10-ssh-01",
            "--config",
            str(cfg_path),
            "--state-dir",
            str(state_dir),
            "--backend",
            "noop",
            "--allow",
            "10.50.0.0/16",
            "--tag",
            "prod",
            "--tag",
            "bastion",
            "--no-blocklists",
        ]
    )
    assert rc == 0
    assert cfg_path.is_file()
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o640

    capsys.readouterr()
    rc_chk = main(["check-config", "--config", str(cfg_path)])
    assert rc_chk == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["node_name"] == "rhel10-ssh-01"
    assert out["node_tags"] == ["bastion", "prod"]
    assert out["enforce_blocklists"] is False
    assert "10.50.0.0/16" in out["local_allowlist"]
    assert "127.0.0.0/8" in out["local_allowlist"]
    assert out["has_enroll_token"] is True

    rc_flush = main(["flush-enforcer", "--config", str(cfg_path)])
    assert rc_flush == 0


def test_cli_test_log_parses_sample_file(tmp_path: Path, capsys):
    sample = tmp_path / "secure.sample"
    sample.write_text(
        "\n".join(
            [
                "Dec 15 12:00:01 h1 sshd[100]: Failed password for invalid user admin from 203.0.113.5 port 40000 ssh2",
                "Dec 15 12:00:01 h1 sshd[100]: pam_unix(sshd:auth): authentication failure; rhost=203.0.113.5",
                "Dec 15 12:00:02 h1 sshd-session[101]: Invalid user test from 2001:db8::5 port 40001",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    rc = main(["test-log", "--json", str(sample)])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert len(parsed) == 2
    assert parsed[0]["event_type"] == "ssh.auth_failed"
    assert parsed[0]["ip"] == "203.0.113.5"
    assert parsed[1]["event_type"] == "ssh.invalid_user"
    assert parsed[1]["ip"] == "2001:db8::5"
