"""Atomic 0600 credential & fail-open decision snapshot persistence."""

from __future__ import annotations

import gzip
import json
import os
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class NodeCredentials:
    node_id: str
    node_name: str
    api_key: str
    central_url: str


@dataclass(slots=True)
class CachedDecisionsState:
    etag: str
    payload: dict[str, Any]
    saved_at: int


def _atomic_write_bytes(target: Path, data: bytes, *, mode: int = 0o600) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


class StateStore:
    """Manages credentials.json and compressed state.json.gz under state_dir."""

    def __init__(self, state_dir: str | Path):
        self.state_dir = Path(state_dir)
        self.credentials_path = self.state_dir / "credentials.json"
        self.snapshot_path = self.state_dir / "state.json.gz"

    def ensure_dir(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)

    def load_credentials(self) -> NodeCredentials | None:
        if not self.credentials_path.is_file():
            return None
        try:
            raw = json.loads(self.credentials_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        api_key = str(raw.get("api_key") or "").strip()
        node_id = str(raw.get("node_id") or "").strip()
        if not api_key or not node_id:
            return None
        return NodeCredentials(
            node_id=node_id,
            node_name=str(raw.get("node_name") or "").strip(),
            api_key=api_key,
            central_url=str(raw.get("central_url") or "").strip(),
        )

    def save_credentials(self, creds: NodeCredentials) -> None:
        raw = json.dumps(asdict(creds), indent=2, sort_keys=True).encode("utf-8") + b"\n"
        _atomic_write_bytes(self.credentials_path, raw, mode=0o600)

    def clear_credentials(self) -> None:
        try:
            self.credentials_path.unlink()
        except FileNotFoundError:
            pass

    def load_snapshot(self) -> CachedDecisionsState | None:
        if not self.snapshot_path.is_file():
            return None
        try:
            with gzip.open(self.snapshot_path, "rb") as fh:
                raw = json.loads(fh.read().decode("utf-8"))
        except (OSError, EOFError, json.JSONDecodeError, UnicodeDecodeError):
            return None
        if not isinstance(raw, dict) or not isinstance(raw.get("payload"), dict):
            return None
        return CachedDecisionsState(
            etag=str(raw.get("etag") or ""),
            payload=raw["payload"],
            saved_at=int(raw.get("saved_at") or 0),
        )

    def save_snapshot(self, etag: str, payload: dict[str, Any]) -> None:
        doc = {
            "etag": str(etag or ""),
            "saved_at": int(time.time()),
            "payload": payload,
        }
        compressed = gzip.compress(json.dumps(doc, separators=(",", ":")).encode("utf-8"), compresslevel=5)
        _atomic_write_bytes(self.snapshot_path, compressed, mode=0o600)
