"""Direct firewalld D-Bus enforcer using RHEL 10 / Fedora system python3-firewall."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

from ..config import EnforcerConfig
from . import BaseEnforcer

log = logging.getLogger("fairway_agent.enforcer.firewalld")


class FirewalldEnforcerError(RuntimeError):
    """Raised when firewalld D-Bus operations fail."""


def _default_firewall_imports() -> tuple[Any, Any]:
    try:
        from firewall.client import FirewallClient, FirewallClientIPSetSettings
    except ImportError as exc:
        raise FirewalldEnforcerError(
            "python3-firewall is not installed; install the system `python3-firewall` package "
            "or set `[enforcer] backend = \"noop\"` for dry-run testing"
        ) from exc
    return FirewallClient, FirewallClientIPSetSettings


def _default_glib_import() -> Any | None:
    try:
        from gi.repository import GLib
    except ImportError:
        return None
    return GLib


class FirewalldEnforcer(BaseEnforcer):
    """Enforces blocked IPv4/IPv6 sets via firewalld D-Bus (`drop` zone + `hash:net` ipsets).

    - Uses `FirewallClient` directly over D-Bus (authorized for the unprivileged `fairway`
      user via `/usr/share/polkit-1/rules.d/50-fairway-agent.rules`).
    - Subscribes to `reloaded` and `connection-established` signals on a background
      `GLib.MainLoop` thread so any `firewall-cmd --reload` or firewalld restart
      immediately re-hydrates `fairway_v4` and `fairway_v6`.
    """

    name = "firewalld"

    def __init__(
        self,
        cfg: EnforcerConfig,
        *,
        client_factory: Callable[[], Any] | None = None,
        ipset_settings_factory: Callable[[], Any] | None = None,
        glib_module: Any | None = None,
        enable_signal_loop: bool = True,
    ):
        self.cfg = cfg
        self._client_factory = client_factory
        self._ipset_settings_factory = ipset_settings_factory
        self._glib_module = glib_module
        self._enable_signal_loop = enable_signal_loop

        self._lock = threading.RLock()
        self._fw: Any = None
        self._last_v4: list[str] = []
        self._last_v6: list[str] = []
        self._cleared: bool = False
        self._mainloop: Any = None
        self._loop_thread: threading.Thread | None = None

    def _get_client(self) -> Any:
        if self._fw is not None:
            return self._fw
        if self._client_factory is not None:
            self._fw = self._client_factory()
        else:
            fw_cls, _ = _default_firewall_imports()
            self._fw = fw_cls()
        return self._fw

    def _new_ipset_settings(self) -> Any:
        if self._ipset_settings_factory is not None:
            return self._ipset_settings_factory()
        _, settings_cls = _default_firewall_imports()
        return settings_cls()

    def _ensure_permanent_ipset(self, fw_cfg: Any, name: str, family: str) -> bool:
        """Ensure permanent hash:net ipset exists; return True if newly created or updated."""
        existing = set(fw_cfg.getIPSetNames())
        if name in existing:
            return False
        settings = self._new_ipset_settings()
        settings.setType("hash:net")
        settings.setShort(f"Fairway {family} blocklist")
        settings.setDescription("Managed automatically by fairway-agent")
        settings.addOption("family", family)
        settings.addOption("maxelem", str(self.cfg.maxelem))
        fw_cfg.addIPSet(name, settings)
        log.info("Created permanent firewalld ipset %s (hash:net, family=%s, maxelem=%d)", name, family, self.cfg.maxelem)
        return True

    def _ensure_zone_sources(self, fw_cfg: Any, fw: Any) -> bool:
        """Ensure ipset:fairway_v4 and ipset:fairway_v6 are attached to the configured zone."""
        changed = False
        zone_obj = fw_cfg.getZoneByName(self.cfg.zone)
        zone_settings = zone_obj.getSettings()
        perm_sources = set(zone_settings.getSources())
        for ipset_name in (self.cfg.ipset_v4, self.cfg.ipset_v6):
            src = f"ipset:{ipset_name}"
            if src not in perm_sources:
                zone_settings.addSource(src)
                changed = True
                log.info("Attached permanent firewalld source %s to zone %s", src, self.cfg.zone)
        if changed:
            zone_obj.update(zone_settings)
        return changed

    def setup(self) -> None:
        with self._lock:
            fw = self._get_client()
            fw_cfg = fw.config()

            created_v4 = self._ensure_permanent_ipset(fw_cfg, self.cfg.ipset_v4, "inet")
            created_v6 = self._ensure_permanent_ipset(fw_cfg, self.cfg.ipset_v6, "inet6")
            zone_changed = self._ensure_zone_sources(fw_cfg, fw)

            runtime_ipsets = set(fw.getIPSets())
            needs_reload = (
                created_v4
                or created_v6
                or zone_changed
                or self.cfg.ipset_v4 not in runtime_ipsets
                or self.cfg.ipset_v6 not in runtime_ipsets
            )
            if needs_reload:
                log.info("Reloading firewalld once to activate Fairway ipsets and zone sources")
                fw.reload()
            else:
                # Ensure runtime zone sources exist even if permanent config already matched.
                for ipset_name in (self.cfg.ipset_v4, self.cfg.ipset_v6):
                    src = f"ipset:{ipset_name}"
                    if not fw.querySource(self.cfg.zone, src):
                        fw.addSource(self.cfg.zone, src)

            self._start_signal_listener(fw)

    def _start_signal_listener(self, fw: Any) -> None:
        if not self._enable_signal_loop:
            return
        if self._loop_thread is not None and self._loop_thread.is_alive():
            return

        # Subscribe to firewalld D-Bus reload & reconnect signals
        try:
            fw.connect("reloaded", self._on_firewalld_reloaded)
            fw.connect("connection-established", self._on_firewalld_reloaded)
        except Exception as exc:
            log.warning("Could not subscribe to firewalld D-Bus signals: %s", exc)
            return

        glib = self._glib_module if self._glib_module is not None else _default_glib_import()
        if glib is None:
            log.warning("PyGObject GLib unavailable; firewalld reload signal listener disabled")
            return

        self._mainloop = glib.MainLoop()

        def _run_loop() -> None:
            try:
                self._mainloop.run()
            except Exception as exc:
                log.debug("GLib MainLoop exited: %s", exc)

        self._loop_thread = threading.Thread(target=_run_loop, name="fairway-firewalld-dbus", daemon=True)
        self._loop_thread.start()
        log.debug("Started firewalld D-Bus reload signal listener")

    def _on_firewalld_reloaded(self, *_args: Any) -> None:
        """Re-hydrate runtime ipsets immediately after `firewall-cmd --reload` or daemon restart."""
        log.info("Detected firewalld reload/reconnect; re-applying Fairway block sets")
        with self._lock:
            if self._cleared:
                try:
                    fw = self._get_client()
                    fw.setEntries(self.cfg.ipset_v4, [])
                    fw.setEntries(self.cfg.ipset_v6, [])
                except Exception as exc:
                    log.warning("Failed to clear firewalld sets after reload: %s", exc)
                return
            v4 = list(self._last_v4)
            v6 = list(self._last_v6)
        try:
            self.apply(v4, v6)
        except Exception as exc:
            log.error("Failed to re-apply firewalld entries after reload: %s", exc)

    def apply(self, v4_entries: list[str], v6_entries: list[str]) -> None:
        with self._lock:
            fw = self._get_client()
            fw.setEntries(self.cfg.ipset_v4, list(v4_entries))
            fw.setEntries(self.cfg.ipset_v6, list(v6_entries))
            self._last_v4 = list(v4_entries)
            self._last_v6 = list(v6_entries)
            self._cleared = False
            log.debug(
                "Applied firewalld ipsets: %s=%d entries, %s=%d entries",
                self.cfg.ipset_v4,
                len(v4_entries),
                self.cfg.ipset_v6,
                len(v6_entries),
            )

    def clear_runtime(self) -> None:
        """Empty runtime ipsets immediately (used when dry_run is enabled)."""
        with self._lock:
            fw = self._get_client()
            fw.setEntries(self.cfg.ipset_v4, [])
            fw.setEntries(self.cfg.ipset_v6, [])
            self._cleared = True
            log.info(
                "Cleared runtime firewalld ipsets %s and %s (dry-run active)",
                self.cfg.ipset_v4,
                self.cfg.ipset_v6,
            )

    def flush(self) -> None:
        """Cleanly remove Fairway zone sources and permanent ipsets (used on uninstall / flush-enforcer)."""
        with self._lock:
            fw = self._get_client()
            fw_cfg = fw.config()

            # 1. Remove permanent zone sources
            try:
                zone_obj = fw_cfg.getZoneByName(self.cfg.zone)
                zone_settings = zone_obj.getSettings()
                changed = False
                for ipset_name in (self.cfg.ipset_v4, self.cfg.ipset_v6):
                    src = f"ipset:{ipset_name}"
                    if src in zone_settings.getSources():
                        zone_settings.removeSource(src)
                        changed = True
                if changed:
                    zone_obj.update(zone_settings)
            except Exception as exc:
                log.warning("Could not remove permanent zone sources from %s: %s", self.cfg.zone, exc)

            # 2. Remove permanent ipsets
            existing_perm = set(fw_cfg.getIPSetNames())
            for ipset_name in (self.cfg.ipset_v4, self.cfg.ipset_v6):
                if ipset_name in existing_perm:
                    try:
                        fw_cfg.getIPSetByName(ipset_name).remove()
                    except Exception as exc:
                        log.warning("Could not remove permanent ipset %s: %s", ipset_name, exc)

            # 3. Reload so runtime matches clean permanent state
            fw.reload()
            self._last_v4 = []
            self._last_v6 = []
            self._cleared = True
            log.info("Flushed Fairway firewalld ipsets (%s, %s) from zone %s", self.cfg.ipset_v4, self.cfg.ipset_v6, self.cfg.zone)

    def close(self) -> None:
        if self._mainloop is not None:
            try:
                self._mainloop.quit()
            except Exception:
                pass
            self._mainloop = None
        if self._loop_thread is not None and self._loop_thread.is_alive():
            self._loop_thread.join(timeout=2.0)
            self._loop_thread = None
