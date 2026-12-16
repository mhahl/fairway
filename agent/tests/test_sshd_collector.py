"""Tests for OpenSSH (sshd & OpenSSH 9.8+ sshd-session) parsing and file/journald tailers."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from fairway_agent.collectors.sshd import parse_sshd_line
from fairway_agent.collectors.tailer import FileTailer, JournaldTailer


def test_parse_openssh_failed_password_v4_and_v6():
    line_v4 = "Dec 15 12:00:01 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 54321 ssh2"
    ev = parse_sshd_line(line_v4, ts=1700000000)
    assert ev is not None
    assert ev["engine"] == "ssh"
    assert ev["event_type"] == "ssh.auth_failed"
    assert ev["ip"] == "203.0.113.5"
    assert ev["username"] == "admin"
    assert ev["service"] == "sshd"
    assert ev["action"] == "observed"
    assert ev["attributes"]["auth_method"] == "password"
    assert ev["attributes"]["invalid_user"] is True
    assert ev["attributes"]["port"] == 54321

    # OpenSSH 9.8+ sshd-session with IPv6
    line_v6 = "2026-12-15T12:00:02+00:00 host01 sshd-session[999]: Failed publickey for root from 2001:db8::42 port 60000 ssh2"
    ev6 = parse_sshd_line(line_v6, ts=1700000001)
    assert ev6 is not None
    assert ev6["event_type"] == "ssh.auth_failed"
    assert ev6["ip"] == "2001:db8::42"
    assert ev6["username"] == "root"
    assert ev6["service"] == "sshd"
    assert ev6["attributes"]["process"] == "sshd-session"


def test_parse_invalid_user_max_auth_preauth_and_ipv4_mapped():
    ev_inv = parse_sshd_line("Invalid user deploy from ::ffff:198.51.100.7 port 41234", service="sshd-session")
    assert ev_inv is not None
    assert ev_inv["event_type"] == "ssh.invalid_user"
    assert ev_inv["ip"] == "198.51.100.7"
    assert ev_inv["username"] == "deploy"

    ev_max = parse_sshd_line(
        "error: maximum authentication attempts exceeded for root from 203.0.113.9 port 33333 ssh2 [preauth]"
    )
    assert ev_max is not None
    assert ev_max["event_type"] == "ssh.max_auth_exceeded"
    assert ev_max["ip"] == "203.0.113.9"
    assert ev_max["username"] == "root"

    ev_disc = parse_sshd_line(
        "Disconnected from authenticating user ubuntu 203.0.113.11 port 55111 [preauth]"
    )
    assert ev_disc is not None
    assert ev_disc["event_type"] == "ssh.connection_closed_preauth"
    assert ev_disc["ip"] == "203.0.113.11"
    assert ev_disc["username"] == "ubuntu"

    ev_scan = parse_sshd_line("Did not receive identification string from 203.0.113.99 port 12345")
    assert ev_scan is not None
    assert ev_scan["event_type"] == "ssh.banner_error"
    assert ev_scan["ip"] == "203.0.113.99"


def test_skips_pam_duplicates_non_sshd_and_ignored_users():
    # PAM duplicate must be ignored so auth failures aren't double-counted
    pam_line = "Dec 15 12:00:01 web01 sshd[1234]: pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=203.0.113.5 user=root"
    assert parse_sshd_line(pam_line) is None

    # Non-sshd syslog line in /var/log/secure must be ignored
    sudo_line = "Dec 15 12:00:01 web01 sudo[1234]: Failed password for root from 203.0.113.5 port 1 ssh2"
    assert parse_sshd_line(sudo_line) is None

    # Ignored username
    assert (
        parse_sshd_line(
            "Failed password for healthcheck from 203.0.113.5 port 2222 ssh2",
            ignore_users={"healthcheck"},
        )
        is None
    )

    # Accepted logins skipped unless record_accepted=True
    acc_line = "Accepted publickey for alice from 198.51.100.20 port 50000 ssh2"
    assert parse_sshd_line(acc_line, record_accepted=False) is None
    ev_acc = parse_sshd_line(acc_line, record_accepted=True)
    assert ev_acc is not None
    assert ev_acc["event_type"] == "ssh.auth_accepted"
    assert ev_acc["username"] == "alice"


def test_journald_command_and_json_parsing():
    tailer = JournaldTailer(units=["sshd.service"], identifiers=["sshd", "sshd-session"])
    cmd = tailer.build_command()
    assert "--follow" in cmd
    assert "--lines=0" in cmd
    assert "--output=json" in cmd
    assert "_SYSTEMD_UNIT=sshd.service" in cmd
    assert "SYSLOG_IDENTIFIER=sshd-session" in cmd
    assert "+" in cmd

    rec = JournaldTailer.parse_journal_json(
        json.dumps(
            {
                "__REALTIME_TIMESTAMP": "1700000005123456",
                "SYSLOG_IDENTIFIER": "sshd-session",
                "MESSAGE": "Invalid user ghost from 203.0.113.44 port 50000",
            }
        )
    )
    assert rec is not None
    assert rec.ts == 1700000005
    assert rec.service == "sshd-session"
    assert "203.0.113.44" in rec.message


def test_file_tailer_seeks_eof_and_handles_rotation(tmp_path: Path):
    log_file = tmp_path / "secure"
    log_file.write_text("OLD LINE SHOULD NOT BE REPLAYED\n", encoding="utf-8")

    stop = threading.Event()
    collected: list[str] = []
    tailer = FileTailer(str(log_file), poll_interval=0.05, start_at_eof=True)

    def _run():
        for rec in tailer.stream(stop):
            collected.append(rec.message)
            if len(collected) >= 2:
                stop.set()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    time.sleep(0.15)

    # Append a live line
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write("Failed password for root from 203.0.113.10 port 1111 ssh2\n")
    time.sleep(0.15)

    # Rotate log file (rename + create new inode)
    rotated = tmp_path / "secure.1"
    log_file.rename(rotated)
    log_file.write_text("Failed password for admin from 203.0.113.20 port 2222 ssh2\n", encoding="utf-8")

    t.join(timeout=3.0)
    stop.set()

    assert len(collected) == 2
    assert "OLD LINE" not in collected[0]
    assert "203.0.113.10" in collected[0]
    assert "203.0.113.20" in collected[1]
