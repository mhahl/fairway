"""Log tailers: systemd journald (`journalctl --follow`) and inode-aware file tailer."""

from __future__ import annotations

import json
import logging
import os
import select
import subprocess
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass

log = logging.getLogger("fairway_agent.tailer")


@dataclass(slots=True)
class LogRecord:
    ts: int
    service: str
    message: str


class JournaldTailer:
    """Streams live journald records via `journalctl --follow --lines=0 --output=json`.

    Requires membership in `systemd-journal` (no root privileges needed).
    Automatically restarts with exponential backoff if journalctl exits unexpectedly.
    """

    def __init__(
        self,
        *,
        units: list[str],
        identifiers: list[str],
        journalctl_path: str = "journalctl",
    ):
        self.units = [u for u in units if u]
        self.identifiers = [i for i in identifiers if i]
        self.journalctl_path = journalctl_path or "journalctl"

    def build_command(self) -> list[str]:
        cmd = [
            self.journalctl_path,
            "--follow",
            "--lines=0",
            "--no-pager",
            "--output=json",
        ]
        # Build journalctl OR-disjunction across configured units and syslog identifiers.
        clauses: list[str] = []
        for unit in self.units:
            clauses.append(f"_SYSTEMD_UNIT={unit}")
        for ident in self.identifiers:
            clauses.append(f"SYSLOG_IDENTIFIER={ident}")
        for idx, clause in enumerate(clauses):
            if idx > 0:
                cmd.append("+")
            cmd.append(clause)
        return cmd

    def stream(self, stop_event: threading.Event) -> Iterator[LogRecord]:
        backoff = 1.0
        while not stop_event.is_set():
            cmd = self.build_command()
            proc: subprocess.Popen[str] | None = None
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                )
            except OSError as exc:
                log.warning("Failed to start journalctl (%s): %s; retrying in %.0fs", cmd[0], exc, backoff)
                stop_event.wait(backoff)
                backoff = min(backoff * 2.0, 30.0)
                continue

            backoff = 1.0
            try:
                assert proc.stdout is not None
                fd = proc.stdout.fileno()
                while not stop_event.is_set():
                    ready, _, _ = select.select([fd], [], [], 0.5)
                    if not ready:
                        if proc.poll() is not None:
                            break
                        continue
                    line = proc.stdout.readline()
                    if not line:
                        if proc.poll() is not None:
                            break
                        continue
                    rec = self.parse_journal_json(line)
                    if rec is not None:
                        yield rec
            finally:
                if proc is not None:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=2)
                    if not stop_event.is_set():
                        stderr_text = ""
                        try:
                            if proc.stderr is not None:
                                stderr_text = proc.stderr.read().strip()[:300]
                        except OSError:
                            pass
                        log.warning(
                            "journalctl exited unexpectedly (rc=%s%s); restarting in %.0fs",
                            proc.returncode,
                            f": {stderr_text}" if stderr_text else "",
                            backoff,
                        )
                        stop_event.wait(backoff)
                        backoff = min(backoff * 2.0, 30.0)

    @staticmethod
    def parse_journal_json(line: str) -> LogRecord | None:
        text = line.strip()
        if not text:
            return None
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            return None
        if not isinstance(doc, dict):
            return None
        raw_msg = doc.get("MESSAGE")
        if isinstance(raw_msg, list):
            # journald encodes non-UTF8 bytes as an array of ints
            try:
                msg = bytes(raw_msg).decode("utf-8", errors="replace")
            except (TypeError, ValueError):
                return None
        elif isinstance(raw_msg, str):
            msg = raw_msg
        else:
            return None
        if not msg.strip():
            return None

        ts = int(time.time())
        raw_ts = doc.get("__REALTIME_TIMESTAMP")
        if raw_ts is not None:
            try:
                ts = int(int(raw_ts) // 1_000_000)
            except (TypeError, ValueError):
                pass
        service = str(doc.get("SYSLOG_IDENTIFIER") or doc.get("_COMM") or "sshd").strip() or "sshd"
        return LogRecord(ts=ts, service=service, message=msg)


class FileTailer:
    """Inode-aware log file tailer that seeks to EOF on start and handles rotation/truncation."""

    def __init__(self, path: str, *, poll_interval: float = 0.25, start_at_eof: bool = True):
        self.path = path
        self.poll_interval = max(0.05, poll_interval)
        self.start_at_eof = start_at_eof

    def stream(self, stop_event: threading.Event) -> Iterator[LogRecord]:
        fh = None
        current_ino: int | None = None
        first_open = True

        try:
            while not stop_event.is_set():
                if fh is None:
                    try:
                        fh = open(self.path, "r", encoding="utf-8", errors="replace")
                        st = os.fstat(fh.fileno())
                        current_ino = st.st_ino
                        if first_open and self.start_at_eof:
                            fh.seek(0, os.SEEK_END)
                        first_open = False
                    except FileNotFoundError:
                        first_open = False
                        stop_event.wait(1.0)
                        continue
                    except OSError as exc:
                        log.warning("Unable to open log file %s: %s", self.path, exc)
                        stop_event.wait(2.0)
                        continue

                line = fh.readline()
                if line:
                    yield LogRecord(ts=int(time.time()), service="sshd", message=line.rstrip("\r\n"))
                    continue

                # No new data — check for rotation or truncation.
                try:
                    st_path = os.stat(self.path)
                    pos = fh.tell()
                    if st_path.st_ino != current_ino:
                        log.info("Log file rotated (%s); reopening", self.path)
                        fh.close()
                        fh = None
                        current_ino = None
                        continue
                    if st_path.st_size < pos:
                        log.info("Log file truncated (%s); rewinding", self.path)
                        fh.seek(0)
                        continue
                except FileNotFoundError:
                    fh.close()
                    fh = None
                    current_ino = None
                    stop_event.wait(self.poll_interval)
                    continue
                except OSError:
                    pass

                stop_event.wait(self.poll_interval)
        finally:
            if fh is not None:
                try:
                    fh.close()
                except OSError:
                    pass
