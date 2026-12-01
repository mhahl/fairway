"""Single background daemon scheduler for feeds, expiry, pruning, GeoIP, and heartbeats."""

import threading
import time

from .feeds import refresh_blocklist, sync_cloudflare_ips

TICK_INTERVAL_SEC = 15
HEARTBEAT_FLUSH_SEC = 30
LOG_PRUNE_INTERVAL_SEC = 3600
CLOUDFLARE_SYNC_INTERVAL_SEC = 86400
NODE_OFFLINE_SEC = 120


class Scheduler:
    """Single daemon thread driving periodic maintenance tasks."""

    def __init__(
        self,
        *,
        db,
        cache,
        heartbeats,
        engine=None,
        geoip=None,
        notifier=None,
    ) -> None:
        self._db = db
        self._cache = cache
        self._heartbeats = heartbeats
        self._engine = engine
        self._geoip = geoip
        self._notifier = notifier
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_heartbeat_flush = 0.0
        self._last_log_prune = 0.0
        self._last_geoip_check = 0.0

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._run, name="sarissa-scheduler", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def _run(self) -> None:
        # Run initial GeoIP check shortly after startup without blocking Flask boot
        if self._geoip is not None and self._geoip.needs_refresh():
            self._geoip.refresh()

        while not self._stop_event.is_set():
            try:
                self.tick()
            except Exception:
                pass
            self._stop_event.wait(TICK_INTERVAL_SEC)

    def tick(self, now_wall: int | None = None, now_mono: float | None = None) -> None:
        now = int(time.time()) if now_wall is None else now_wall
        mono = time.monotonic() if now_mono is None else now_mono

        # 1. Flush RAM node heartbeats every 30s
        if (mono - self._last_heartbeat_flush) >= HEARTBEAT_FLUSH_SEC:
            self._heartbeats.flush_to_db(self._db)
            self._last_heartbeat_flush = mono

        # 2. Expire decisions
        expired_count = 0
        with self._db.sarissa_tx() as conn:
            cur = conn.execute(
                "DELETE FROM decisions WHERE expires_at > 0 AND expires_at <= ?",
                (now,),
            )
            expired_count = cur.rowcount
        if expired_count > 0:
            self._cache.mark_dirty()

        # 3. Check offline active nodes (> 120s since last_seen)
        if self._notifier is not None:
            offline_cutoff = now - NODE_OFFLINE_SEC
            rows = self._db.get_sarissa_conn().execute(
                """
                SELECT id, name, last_seen FROM nodes
                WHERE status = 'active' AND last_seen > 0
                  AND last_seen < ? AND offline_notified = 0
                """,
                (offline_cutoff,),
            ).fetchall()
            for r in rows:
                self._notifier.notify_node_offline(r["name"], int(r["last_seen"]))
                with self._db.sarissa_tx() as conn:
                    conn.execute(
                        "UPDATE nodes SET offline_notified = 1 WHERE id = ?",
                        (r["id"],),
                    )

        # 4. Refresh due enabled blocklists
        due_feeds = self._db.get_sarissa_conn().execute(
            """
            SELECT id, refresh_minutes, last_fetched FROM blocklists
            WHERE enabled = 1
            """
        ).fetchall()
        for feed in due_feeds:
            interval = max(1, int(feed["refresh_minutes"])) * 60
            if int(feed["last_fetched"]) == 0 or (now - int(feed["last_fetched"])) >= interval:
                refresh_blocklist(self._db, self._cache, feed["id"], notifier=self._notifier)

        # 5. Daily Cloudflare trusted proxy auto-sync
        if self._db.get_setting("cloudflare_auto_sync", "false").lower() == "true":
            last_cf = int(self._db.get_setting("cloudflare_last_synced", "0") or "0")
            if (now - last_cf) >= CLOUDFLARE_SYNC_INTERVAL_SEC:
                sync_cloudflare_ips(self._db, self._cache)

        # 6. Hourly logs.db retention prune & RAM window cleanup
        if (mono - self._last_log_prune) >= LOG_PRUNE_INTERVAL_SEC:
            self.prune_old_logs(now=now)
            if self._engine is not None:
                self._engine.prune_windows(now=now)
            self._last_log_prune = mono

        # 7. Weekly IPtoASN refresh check
        if self._geoip is not None and (mono - self._last_geoip_check) >= LOG_PRUNE_INTERVAL_SEC:
            self._last_geoip_check = mono
            if self._geoip.needs_refresh(now=now):
                self._geoip.refresh()

    def prune_old_logs(self, now: int | None = None) -> int:
        now = int(time.time()) if now is None else now
        days = int(self._db.get_setting("log_retention_days", "7") or "7")
        days = max(1, min(30, days))
        cutoff = now - (days * 86400)
        with self._db.logs_tx() as conn:
            cur = conn.execute("DELETE FROM access_logs WHERE ts < ?", (cutoff,))
            return cur.rowcount
