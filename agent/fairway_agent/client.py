"""Stdlib-only HTTPS Wire API client for Fairway Central."""

from __future__ import annotations

import gzip
import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from . import __version__
from .config import CentralConfig


class WireAPIError(RuntimeError):
    """Generic HTTP/network failure talking to Fairway Central."""

    def __init__(self, message: str, *, status: int = 0):
        super().__init__(message)
        self.status = status


class AuthError(WireAPIError):
    """HTTP 401 Unauthorized — credentials invalid or re-enrollment needed."""


class RevokedError(WireAPIError):
    """HTTP 403 Forbidden — node has been revoked in Fairway Central."""


@dataclass(slots=True)
class SyncResult:
    not_modified: bool
    etag: str
    config_etag: str
    payload: dict[str, Any] | None = None


@dataclass(slots=True)
class NodeConfigResult:
    not_modified: bool
    config_etag: str
    config: dict[str, Any] | None = None


class CentralClient:
    """Zero-dependency urllib client implementing the Fairway Wire API."""

    def __init__(self, cfg: CentralConfig):
        self.cfg = cfg
        self.base_url = cfg.url.rstrip("/")
        self.timeout = cfg.timeout_sec
        self.ssl_ctx = self._build_ssl_context(cfg)

    @staticmethod
    def _build_ssl_context(cfg: CentralConfig) -> ssl.SSLContext:
        if cfg.insecure_skip_verify:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        if cfg.ca_file:
            return ssl.create_default_context(cafile=cfg.ca_file)
        return ssl.create_default_context()

    def _request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        compress_body: bool = False,
    ) -> tuple[int, dict[str, str], bytes]:
        url = f"{self.base_url}{path}"
        req_headers: dict[str, str] = {
            "User-Agent": f"fairway-agent/{__version__}",
            "Accept": "application/json",
            "Accept-Encoding": "gzip",
        }
        if headers:
            req_headers.update(headers)

        data: bytes | None = None
        if json_body is not None:
            raw = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
            if compress_body:
                data = gzip.compress(raw, compresslevel=5)
                req_headers["Content-Encoding"] = "gzip"
            else:
                data = raw

        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ssl_ctx) as resp:
                status = resp.status
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                body = resp.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            body = exc.read() if exc.fp is not None else b""
            if status == 304:
                return 304, resp_headers, b""
            msg = self._extract_error_message(body) or f"HTTP {status} from {path}"
            if status == 401:
                raise AuthError(msg, status=401) from exc
            if status == 403:
                raise RevokedError(msg, status=403) from exc
            raise WireAPIError(msg, status=status) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise WireAPIError(f"Connection error talking to {url}: {exc}") from exc

        if resp_headers.get("content-encoding", "").lower() == "gzip" and body:
            try:
                body = gzip.decompress(body)
            except OSError as exc:
                raise WireAPIError(f"Failed to decompress gzip response from {path}: {exc}") from exc

        return status, resp_headers, body

    @staticmethod
    def _extract_error_message(body: bytes) -> str:
        if not body:
            return ""
        try:
            doc = json.loads(body.decode("utf-8", errors="replace"))
            if isinstance(doc, dict) and doc.get("error"):
                return str(doc["error"])
        except Exception:
            pass
        return body.decode("utf-8", errors="replace").strip()[:200]

    def enroll(
        self,
        *,
        node_name: str,
        enroll_token: str,
        capabilities: dict[str, Any],
        tags: list[str] | None = None,
        role: str = "hybrid",
        engine_type: str = "host",
    ) -> dict[str, Any]:
        """POST /api/v1/nodes/enroll with role and structured capabilities."""
        payload: dict[str, Any] = {
            "enroll_token": enroll_token,
            "node_name": node_name,
            "engine_type": engine_type,
            "role": role,
            "engine_version": __version__,
            "capabilities": capabilities,
        }
        if tags:
            payload["tags"] = list(tags)
        _, _, body = self._request(
            "POST",
            "/api/v1/nodes/enroll",
            json_body=payload,
        )
        try:
            doc = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WireAPIError(f"Malformed enroll response JSON: {exc}") from exc
        if not isinstance(doc, dict) or not doc.get("api_key"):
            raise WireAPIError("Enroll response missing api_key")
        return doc

    def sync_decisions(
        self,
        *,
        api_key: str,
        etag: str = "",
        config_etag: str = "",
        include_blocklists: bool = True,
        events_delta: int = 0,
        blocked_delta: int = 0,
        dropped_events: int = 0,
    ) -> SyncResult:
        """GET /api/v1/sync?scope=decisions&include_blocklists=1|0."""
        inc = "1" if include_blocklists else "0"
        headers: dict[str, str] = {
            "Authorization": f"Bearer {api_key}",
            "X-Fairway-Requests-Delta": str(max(0, int(events_delta))),
            "X-Fairway-Blocked-Delta": str(max(0, int(blocked_delta))),
            "X-Fairway-Dropped-Events": str(max(0, int(dropped_events))),
        }
        if etag:
            headers["If-None-Match"] = etag
            headers["X-Fairway-ETag"] = etag
        if config_etag:
            headers["X-Fairway-Config-ETag"] = config_etag

        status, resp_headers, body = self._request(
            "GET",
            f"/api/v1/sync?scope=decisions&include_blocklists={inc}",
            headers=headers,
        )
        new_etag = resp_headers.get("etag", etag)
        srv_cfg_etag = resp_headers.get("x-fairway-config-etag", "")
        if status == 304:
            return SyncResult(
                not_modified=True,
                etag=new_etag,
                config_etag=srv_cfg_etag,
                payload=None,
            )
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WireAPIError(f"Malformed sync payload JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise WireAPIError("Sync payload must be a JSON object")
        return SyncResult(
            not_modified=False,
            etag=new_etag or str(payload.get("etag") or ""),
            config_etag=srv_cfg_etag,
            payload=payload,
        )

    def fetch_node_config(self, *, api_key: str, config_etag: str = "") -> NodeConfigResult:
        """GET /api/v1/nodes/me/config."""
        headers: dict[str, str] = {"Authorization": f"Bearer {api_key}"}
        if config_etag:
            headers["If-None-Match"] = config_etag
        status, resp_headers, body = self._request(
            "GET",
            "/api/v1/nodes/me/config",
            headers=headers,
        )
        new_etag = resp_headers.get("etag", config_etag)
        if status == 304:
            return NodeConfigResult(not_modified=True, config_etag=new_etag, config=None)
        try:
            doc = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WireAPIError(f"Malformed node config JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise WireAPIError("Node config payload must be a JSON object")
        return NodeConfigResult(
            not_modified=False,
            config_etag=new_etag or str(doc.get("config_etag") or ""),
            config=doc.get("config") if isinstance(doc.get("config"), dict) else {},
        )

    def post_events(self, *, api_key: str, events: list[dict[str, Any]]) -> dict[str, Any]:
        """POST /api/v1/events with gzip-compressed JSON batch."""
        if not events:
            return {"ok": True, "ingested": 0}
        _, _, body = self._request(
            "POST",
            "/api/v1/events",
            headers={"Authorization": f"Bearer {api_key}"},
            json_body={"events": events},
            compress_body=True,
        )
        if not body:
            return {"ok": True, "ingested": len(events)}
        try:
            doc = json.loads(body.decode("utf-8"))
            return doc if isinstance(doc, dict) else {"ok": True, "ingested": len(events)}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {"ok": True, "ingested": len(events)}
