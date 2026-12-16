"""Main Fairway host agent daemon loop (collectors, syncer, event flusher, enforcer)."""

from __future__ import annotations

import logging
import queue
import signal
import threading
import time
from typing import Any

from . import __version__
from .enforcers import BaseEnforcer, compile_enforcer_entries, create_enforcer
from .client import AuthError, CentralClient, RevokedError, WireAPIError
from .collectors import BaseCollector, create_collectors
from .config import AgentConfig
from .state import NodeCredentials, StateStore

log = logging.getLogger("fairway_agent.daemon")


class FairwayAgentDaemon:
    """Orchestrates host collectors, Fairway Central sync, and firewalld enforcement."""

    def __init__(
        self,
        cfg: AgentConfig,
        *,
        client: CentralClient | None = None,
        store: StateStore | None = None,
        enforcer: BaseEnforcer | None = None,
        collectors: list[BaseCollector] | None = None,
    ):
        self.cfg = cfg
        self.client = client or CentralClient(cfg.central)
        self.store = store or StateStore(cfg.node.state_dir)
        self.role = cfg.node.role
        self.enforcer_enabled = bool(cfg.enforcer.enabled and self.role != "sensor")
        self.enforcer = enforcer or (create_enforcer(cfg.enforcer) if self.enforcer_enabled else None)
        if collectors is not None:
            self.collectors = list(collectors)
        else:
            self.collectors = create_collectors(cfg)

        self.stop_event = threading.Event()
        self._event_queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=10_000)

        self._stats_lock = threading.Lock()
        self._events_delta = 0
        self._blocked_delta = 0
        self._dropped_events = 0

        self._creds: NodeCredentials | None = None
        self._etag: str = ""
        self._config_etag: str = ""
        self._remote_cfg: dict[str, Any] = {}
        self._last_payload: dict[str, Any] | None = None
        self._last_effective_dry_run: bool = cfg.node.dry_run
        self._last_effective_enforce_blocklists: bool = cfg.enforcer.enforce_blocklists

    # ---- Effective config helpers (Central overrides config.toml; local_allowlist stays local) ----

    @property
    def effective_dry_run(self) -> bool:
        if "dry_run" in self._remote_cfg and isinstance(self._remote_cfg["dry_run"], bool):
            return self._remote_cfg["dry_run"]
        return self.cfg.node.dry_run

    @property
    def effective_enforce_blocklists(self) -> bool:
        if "enforce_blocklists" in self._remote_cfg and isinstance(
            self._remote_cfg["enforce_blocklists"], bool
        ):
            return self._remote_cfg["enforce_blocklists"]
        return self.cfg.enforcer.enforce_blocklists

    @property
    def effective_sync_interval(self) -> int:
        val = self._remote_cfg.get("sync_interval_sec")
        if isinstance(val, int) and not isinstance(val, bool) and 5 <= val <= 300:
            return val
        return self.cfg.central.sync_interval_sec

    @property
    def effective_flush_interval(self) -> int:
        val = self._remote_cfg.get("flush_interval_sec")
        if isinstance(val, int) and not isinstance(val, bool) and 1 <= val <= 60:
            return val
        return self.cfg.central.flush_interval_sec

    @property
    def effective_event_batch_max(self) -> int:
        val = self._remote_cfg.get("event_batch_max")
        if isinstance(val, int) and not isinstance(val, bool) and 50 <= val <= 1000:
            return val
        return self.cfg.central.event_batch_max

    def build_capabilities(self) -> dict[str, Any]:
        collects = sorted({getattr(c, "service", "ssh") for c in self.collectors})
        enforces = ["ban"] if self.enforcer_enabled else []
        caps: dict[str, Any] = {
            "collectors": [c.name for c in self.collectors],
            "collects": collects,
            "enforces": enforces,
            "surface": "host",
            "sync_mode": "snapshot" if self.enforcer_enabled else "none",
            "enforcer": self.enforcer.name if self.enforcer is not None else "",
            "enforce_blocklists": self.cfg.enforcer.enforce_blocklists if self.enforcer_enabled else False,
            "dry_run": self.cfg.node.dry_run,
        }
        if self.enforcer_enabled and self.cfg.enforcer.backend == "firewalld":
            caps["zone"] = self.cfg.enforcer.zone
        return caps

    # ---- Event queueing & batch flushing ----

    def enqueue_event(self, event: dict[str, Any]) -> None:
        try:
            self._event_queue.put_nowait(event)
        except queue.Full:
            with self._stats_lock:
                self._dropped_events += 1

    def flush_events_once(self) -> int:
        """Drain up to effective_event_batch_max events and POST them to Central."""
        creds = self._creds
        if creds is None:
            return 0
        batch_max = self.effective_event_batch_max
        batch: list[dict[str, Any]] = []
        while len(batch) < batch_max:
            try:
                batch.append(self._event_queue.get_nowait())
            except queue.Empty:
                break
        if not batch:
            return 0

        try:
            self.client.post_events(api_key=creds.api_key, events=batch)
            with self._stats_lock:
                self._events_delta += len(batch)
            log.debug("Flushed %d security events to Central", len(batch))
            return len(batch)
        except (AuthError, RevokedError) as exc:
            log.warning("Event flush rejected by Central (%s); dropping %d events", exc, len(batch))
            with self._stats_lock:
                self._dropped_events += len(batch)
            return 0
        except WireAPIError as exc:
            log.warning("Transient error flushing %d events to Central: %s", len(batch), exc)
            dropped = 0
            for ev in batch:
                try:
                    self._event_queue.put_nowait(ev)
                except queue.Full:
                    dropped += 1
            if dropped:
                with self._stats_lock:
                    self._dropped_events += dropped
            return 0

    def _flusher_loop(self) -> None:
        while not self.stop_event.is_set():
            interval = float(self.effective_flush_interval)
            deadline = time.monotonic() + interval
            while not self.stop_event.is_set():
                if self._event_queue.qsize() >= self.effective_event_batch_max:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.stop_event.wait(min(remaining, 0.5))
            if self._creds is not None and not self._event_queue.empty():
                self.flush_events_once()

    # ---- Enrollment, decision sync, and Central Node Config ----

    def _load_startup_state(self) -> None:
        self.store.ensure_dir()
        static_key = self.cfg.central.resolve_api_key()
        if static_key:
            self._creds = NodeCredentials(
                node_id="",
                node_name=self.cfg.node.name,
                api_key=static_key,
                central_url=self.cfg.central.url,
            )
        else:
            self._creds = self.store.load_credentials()
            if self._creds is not None and self._creds.central_url and self._creds.central_url != self.cfg.central.url:
                log.warning(
                    "Stored credentials are for %s but config points to %s; keeping credentials until re-enrolled",
                    self._creds.central_url,
                    self.cfg.central.url,
                )

        if self.enforcer_enabled:
            cached = self.store.load_snapshot()
            if cached is not None:
                self._etag = cached.etag
                self._last_payload = cached.payload
                log.info("Loaded cached decision snapshot (etag=%s) from %s", cached.etag, self.store.snapshot_path)
                self._apply_current_policy()
            elif self.effective_dry_run and self.enforcer is not None:
                self.enforcer.clear_runtime()

    def ensure_enrolled(self) -> bool:
        """Ensure credentials exist, using static api_key or enrolling with Central. Returns True if ready."""
        if self._creds is not None:
            return True
        static_key = self.cfg.central.resolve_api_key()
        if static_key:
            self._creds = NodeCredentials(
                node_id="",
                node_name=self.cfg.node.name,
                api_key=static_key,
                central_url=self.cfg.central.url,
            )
            return True
        token = self.cfg.central.resolve_enroll_token()
        if not token:
            log.error(
                "Node is not enrolled and no api_key / enroll_token is configured"
            )
            return False
        engine_type = (
            self.cfg.enforcer.backend
            if self.role == "enforcer"
            else ("sensor" if self.role == "sensor" else "host")
        )
        resp = self.client.enroll(
            node_name=self.cfg.node.name,
            enroll_token=token,
            capabilities=self.build_capabilities(),
            tags=self.cfg.node.tags,
            role=self.role,
            engine_type=engine_type,
        )
        creds = NodeCredentials(
            node_id=str(resp.get("node_id") or ""),
            node_name=str(resp.get("name") or self.cfg.node.name),
            api_key=str(resp["api_key"]),
            central_url=self.cfg.central.url,
        )
        self.store.save_credentials(creds)
        self._creds = creds
        log.info("Enrolled host security engine %r (node_id=%s) with Fairway Central", creds.node_name, creds.node_id)
        return True

    def _apply_current_policy(self) -> None:
        if not self.enforcer_enabled or self.enforcer is None:
            return
        if self.effective_dry_run:
            self.enforcer.clear_runtime()
            return
        if self._last_payload is None:
            return
        v4, v6 = compile_enforcer_entries(
            self._last_payload,
            local_allowlist=self.cfg.enforcer.local_allowlist,
            maxelem=self.cfg.enforcer.maxelem,
        )
        self.enforcer.apply(v4, v6)

    def _refresh_remote_config(self, expected_etag: str) -> bool:
        """Fetch /api/v1/nodes/me/config when server advertises a new X-Fairway-Config-ETag.

        Returns True if effective_enforce_blocklists changed (caller should re-sync immediately).
        """
        creds = self._creds
        if creds is None:
            return False
        if expected_etag and expected_etag == self._config_etag:
            return False
        res = self.client.fetch_node_config(api_key=creds.api_key, config_etag=self._config_etag)
        if res.not_modified:
            if res.config_etag:
                self._config_etag = res.config_etag
            return False

        self._config_etag = res.config_etag or expected_etag
        self._remote_cfg = res.config or {}

        new_dry_run = self.effective_dry_run
        new_enforce_bl = self.effective_enforce_blocklists
        needs_resync = False

        if new_dry_run != self._last_effective_dry_run:
            log.info("Effective dry_run changed: %s -> %s", self._last_effective_dry_run, new_dry_run)
            self._last_effective_dry_run = new_dry_run
            if self.enforcer_enabled and self.enforcer is not None:
                if new_dry_run:
                    self.enforcer.clear_runtime()
                else:
                    self._apply_current_policy()

        if new_enforce_bl != self._last_effective_enforce_blocklists:
            log.info(
                "Effective enforce_blocklists changed: %s -> %s",
                self._last_effective_enforce_blocklists,
                new_enforce_bl,
            )
            self._last_effective_enforce_blocklists = new_enforce_bl
            self._etag = ""
            needs_resync = True

        return needs_resync

    def sync_once(self) -> None:
        """Perform a single decision sync + optional Central Node Config check."""
        if not self.ensure_enrolled():
            return
        assert self._creds is not None

        # Pure sensors skip /api/v1/sync and only poll /api/v1/nodes/me/config for heartbeat + overrides
        if not self.enforcer_enabled:
            self._refresh_remote_config("")
            return

        with self._stats_lock:
            ev_delta = self._events_delta
            blk_delta = self._blocked_delta
            dropped = self._dropped_events
            self._events_delta = 0
            self._blocked_delta = 0
            self._dropped_events = 0

        try:
            res = self.client.sync_decisions(
                api_key=self._creds.api_key,
                etag=self._etag,
                config_etag=self._config_etag,
                include_blocklists=self.effective_enforce_blocklists,
                events_delta=ev_delta,
                blocked_delta=blk_delta,
                dropped_events=dropped,
            )
        except Exception:
            # Restore unsent delta counters so stats are never lost on transient error.
            with self._stats_lock:
                self._events_delta += ev_delta
                self._blocked_delta += blk_delta
                self._dropped_events += dropped
            raise

        if not res.not_modified and res.payload is not None:
            self._etag = res.etag
            self._last_payload = res.payload
            self.store.save_snapshot(self._etag, res.payload)
            self._apply_current_policy()
            log.info(
                "Synced decisions snapshot (etag=%s, profile=%s, ips=%d, cidrs=%d, dry_run=%s)",
                self._etag,
                res.payload.get("profile", "host"),
                len((res.payload.get("decisions") or {}).get("ips") or []),
                len((res.payload.get("decisions") or {}).get("cidrs") or []),
                self.effective_dry_run,
            )

        # Pull Central Node Config if server advertises a changed config ETag (or on very first sync)
        if res.config_etag != self._config_etag:
            needs_resync = self._refresh_remote_config(res.config_etag)
            if needs_resync:
                # Immediately fetch the newly selected blocklist profile
                res2 = self.client.sync_decisions(
                    api_key=self._creds.api_key,
                    etag="",
                    config_etag=self._config_etag,
                    include_blocklists=self.effective_enforce_blocklists,
                )
                if not res2.not_modified and res2.payload is not None:
                    self._etag = res2.etag
                    self._last_payload = res2.payload
                    self.store.save_snapshot(self._etag, res2.payload)
                    self._apply_current_policy()

    def run(self, *, once: bool = False, install_signals: bool = True) -> int:
        """Start enforcer, collectors, flusher, and sync loop."""
        log.info(
            "Starting fairway-agent %s (node=%s, role=%s, backend=%s, collectors=%s, dry_run=%s, enforce_blocklists=%s)",
            __version__,
            self.cfg.node.name,
            self.role,
            self.enforcer.name if self.enforcer is not None else "disabled",
            [c.name for c in self.collectors],
            self.cfg.node.dry_run,
            self.cfg.enforcer.enforce_blocklists if self.enforcer_enabled else False,
        )

        if install_signals:
            def _handle_signal(signum: int, _frame: Any) -> None:
                log.info("Received signal %d; shutting down gracefully", signum)
                self.stop_event.set()

            signal.signal(signal.SIGTERM, _handle_signal)
            signal.signal(signal.SIGINT, _handle_signal)

        if self.enforcer_enabled and self.enforcer is not None:
            self.enforcer.setup()
        self._load_startup_state()

        if once:
            try:
                self.sync_once()
                if self.role != "enforcer":
                    self.flush_events_once()
                return 0
            finally:
                if self.enforcer is not None:
                    self.enforcer.close()

        threads: list[threading.Thread] = []
        if self.role != "enforcer" and self.collectors:
            flusher = threading.Thread(target=self._flusher_loop, name="fairway-flusher", daemon=True)
            flusher.start()
            threads.append(flusher)

            for collector in self.collectors:
                t = threading.Thread(
                    target=collector.run,
                    args=(self.enqueue_event, self.stop_event),
                    name=f"fairway-collector-{collector.name}",
                    daemon=True,
                )
                t.start()
                threads.append(t)

        auth_backoff = 5.0
        try:
            while not self.stop_event.is_set():
                wait_sec = float(self.effective_sync_interval)
                try:
                    self.sync_once()
                    auth_backoff = 5.0
                except RevokedError as exc:
                    log.error("Node revoked in Fairway Central (%s); sleeping 60s", exc)
                    wait_sec = 60.0
                except AuthError as exc:
                    if self.cfg.central.resolve_api_key():
                        log.error("Static API key rejected by Fairway Central (%s); update api_key in config.toml", exc)
                    elif self.cfg.central.resolve_enroll_token():
                        log.warning("Authentication failed (%s); clearing credentials to re-enroll", exc)
                        self.store.clear_credentials()
                        self._creds = None
                    else:
                        log.warning("Authentication failed (%s); no enroll_token configured to re-enroll", exc)
                    wait_sec = auth_backoff
                    auth_backoff = min(auth_backoff * 2.0, 300.0)
                except WireAPIError as exc:
                    log.warning("Sync failed (%s); keeping cached firewall state (fail-open)", exc)
                except Exception as exc:
                    log.exception("Unexpected error during sync loop: %s", exc)

                self.stop_event.wait(wait_sec)
        finally:
            self.stop_event.set()
            # Best-effort final flush before exit
            try:
                if self._creds is not None and not self._event_queue.empty():
                    self.flush_events_once()
            except Exception:
                pass
            for t in threads:
                t.join(timeout=3.0)
            if self.enforcer is not None:
                self.enforcer.close()
            log.info("fairway-agent stopped cleanly")
        return 0
