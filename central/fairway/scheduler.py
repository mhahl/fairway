"""Single background daemon scheduler for maintenance + pooled async network I/O."""

from concurrent.futures import ThreadPoolExecutor
import logging
import threading
import time

from .feeds import refresh_blocklist, sync_cloudflare_ips

logger = logging.getLogger(__name__)

TICK_INTERVAL_SEC = 15
HEARTBEAT_FLUSH_SEC = 30
LOG_PRUNE_INTERVAL_SEC = 3600
CLOUDFLARE_SYNC_INTERVAL_SEC = 86400
NODE_OFFLINE_SEC = 120
PRUNE_CHUNK_SIZE = 5000
OFFENSE_RETENTION_SEC = 7 * 86400


def _safe_int_setting(db, key: str, default: int) -> int:
    raw = db.get_setting(key, str(default))
    try:
        return int(str(raw or default).strip())
    except ValueError:
        return default


class Scheduler:
    """Single maintenance daemon thread with an offloaded network pool for feeds/GeoIP."""

    def __init__(
        self,
        *,
        db,
        cache,
        heartbeats,
        engine=None,
        geoip=None,
        notifier=None,
        enroll_limiter=None,
    ) -> None:
        self._db = db
        self._cache = cache
        self._heartbeats = heartbeats
        self._engine = engine
        self._geoip = geoip
        self._notifier = notifier
        self._enroll_limiter = enroll_limiter
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._net_pool = ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="fairway-net"
        )
        self._net_lock = threading.Lock()
        self._in_flight_feeds: set[str] = set()
        self._cf_in_flight = False
        self._geoip_in_flight = False
        self._last_heartbeat_flush = 0.0
        self._last_log_prune = 0.0
        self._last_geoip_check = 0.0

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._run, name="fairway-scheduler", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._net_pool.shutdown(wait=False, cancel_futures=True)

    def _submit_feed_refresh(self, feed_id: str) -> bool:
        with self._net_lock:
            if feed_id in self._in_flight_feeds:
                return False
            self._in_flight_feeds.add(feed_id)

        def _worker() -> None:
            try:
                refresh_blocklist(
                    self._db,
                    self._cache,
                    feed_id,
                    notifier=self._notifier,
                    geoip=self._geoip,
                )
            except Exception:
                logger.exception("Background blocklist refresh failed for %s", feed_id)
            finally:
                with self._net_lock:
                    self._in_flight_feeds.discard(feed_id)

        try:
            self._net_pool.submit(_worker)
            return True
        except RuntimeError:
            with self._net_lock:
                self._in_flight_feeds.discard(feed_id)
            return False

    def _submit_cloudflare_sync(self) -> bool:
        with self._net_lock:
            if self._cf_in_flight:
                return False
            self._cf_in_flight = True

        def _worker() -> None:
            try:
                sync_cloudflare_ips(self._db, self._cache)
            except Exception:
                logger.exception("Background Cloudflare IP sync failed")
            finally:
                with self._net_lock:
                    self._cf_in_flight = False

        try:
            self._net_pool.submit(_worker)
            return True
        except RuntimeError:
            with self._net_lock:
                self._cf_in_flight = False
            return False

    def _submit_geoip_refresh(self) -> bool:
        if self._geoip is None:
            return False
        with self._net_lock:
            if self._geoip_in_flight:
                return False
            self._geoip_in_flight = True

        def _worker() -> None:
            try:
                self._geoip.refresh()
            except Exception:
                logger.exception("Background GeoIP refresh failed")
            finally:
                with self._net_lock:
                    self._geoip_in_flight = False

        try:
            self._net_pool.submit(_worker)
            return True
        except RuntimeError:
            with self._net_lock:
                self._geoip_in_flight = False
            return False

    def _run(self) -> None:
        # Kick off initial GeoIP refresh asynchronously so maintenance ticks start immediately
        if self._geoip is not None and self._geoip.needs_refresh():
            self._submit_geoip_refresh()

        while not self._stop_event.is_set():
            try:
                self.tick()
            except Exception:
                logger.exception("Scheduler tick failed")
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
        with self._db.fairway_tx() as conn:
            cur = conn.execute(
                "DELETE FROM decisions WHERE expires_at > 0 AND expires_at <= ?",
                (now,),
            )
            expired_count = cur.rowcount
        if expired_count > 0:
            self._cache.mark_decisions_dirty()

        # 3. Check offline active nodes (> 120s since last_seen, including RAM heartbeat overlay)
        if self._notifier is not None:
            offline_cutoff = now - NODE_OFFLINE_SEC
            overlay = self._heartbeats.get_overlay()
            rows = self._db.get_fairway_conn().execute(
                """
                SELECT id, name, last_seen FROM nodes
                WHERE status = 'active' AND last_seen > 0
                  AND last_seen < ? AND offline_notified = 0
                """,
                (offline_cutoff,),
            ).fetchall()
            for r in rows:
                effective_last_seen = int(r["last_seen"])
                ov = overlay.get(r["id"])
                if ov is not None:
                    effective_last_seen = max(effective_last_seen, int(ov["last_seen"]))
                if effective_last_seen >= offline_cutoff:
                    continue
                self._notifier.notify_node_offline(r["name"], effective_last_seen)
                with self._db.fairway_tx() as conn:
                    conn.execute(
                        "UPDATE nodes SET offline_notified = 1 WHERE id = ?",
                        (r["id"],),
                    )

        # 4. Schedule due enabled blocklists asynchronously (non-blocking)
        due_feeds = self._db.get_fairway_conn().execute(
            """
            SELECT id, refresh_minutes, last_fetched FROM blocklists
            WHERE enabled = 1
            """
        ).fetchall()
        for feed in due_feeds:
            interval = max(1, int(feed["refresh_minutes"])) * 60
            if int(feed["last_fetched"]) == 0 or (now - int(feed["last_fetched"])) >= interval:
                self._submit_feed_refresh(feed["id"])

        # 5. Daily Cloudflare trusted proxy auto-sync (non-blocking)
        if self._db.get_setting("cloudflare_auto_sync", "false").lower() == "true":
            last_cf = _safe_int_setting(self._db, "cloudflare_last_synced", 0)
            if (now - last_cf) >= CLOUDFLARE_SYNC_INTERVAL_SEC:
                self._submit_cloudflare_sync()

        # 6. Hourly retention prunes & RAM window/map cleanup
        if (mono - self._last_log_prune) >= LOG_PRUNE_INTERVAL_SEC:
            self.prune_old_logs(now=now)
            self.prune_old_alerts_and_history(now=now)
            if self._engine is not None:
                self._engine.prune_windows(now=now)
            if self._notifier is not None:
                self._notifier.prune_cooldowns()
            if self._enroll_limiter is not None:
                self._enroll_limiter.prune()
            self._last_log_prune = mono

        # 7. Weekly IPtoASN refresh check (non-blocking)
        if self._geoip is not None and (mono - self._last_geoip_check) >= LOG_PRUNE_INTERVAL_SEC:
            self._last_geoip_check = mono
            if self._geoip.needs_refresh(now=now):
                self._submit_geoip_refresh()

    def prune_old_logs(self, now: int | None = None) -> int:
        now = int(time.time()) if now is None else now
        days = _safe_int_setting(self._db, "log_retention_days", 7)
        days = max(1, min(30, days))
        cutoff = now - (days * 86400)
        total_deleted = 0
        while True:
            with self._db.logs_tx() as conn:
                cur = conn.execute(
                    """
                    DELETE FROM access_logs
                    WHERE id IN (
                        SELECT id FROM access_logs WHERE ts < ? LIMIT ?
                    )
                    """,
                    (cutoff, PRUNE_CHUNK_SIZE),
                )
                deleted = cur.rowcount
            total_deleted += deleted
            if deleted < PRUNE_CHUNK_SIZE:
                break
        if total_deleted > 0:
            with self._db.logs_tx() as conn:
                conn.execute("PRAGMA incremental_vacuum(200);")
        return total_deleted

    def prune_old_alerts_and_history(self, now: int | None = None) -> tuple[int, int]:
        now = int(time.time()) if now is None else now
        alert_days = _safe_int_setting(self._db, "alert_retention_days", 30)
        alert_days = max(1, min(365, alert_days))
        alert_cutoff = now - (alert_days * 86400)
        offense_cutoff = now - OFFENSE_RETENTION_SEC

        alerts_deleted = 0
        while True:
            with self._db.fairway_tx() as conn:
                cur = conn.execute(
                    """
                    DELETE FROM alerts
                    WHERE id IN (
                        SELECT id FROM alerts WHERE created_at < ? LIMIT ?
                    )
                    """,
                    (alert_cutoff, PRUNE_CHUNK_SIZE),
                )
                deleted = cur.rowcount
            alerts_deleted += deleted
            if deleted < PRUNE_CHUNK_SIZE:
                break

        with self._db.fairway_tx() as conn:
            cur = conn.execute(
                "DELETE FROM offense_history WHERE last_ban_at < ?",
                (offense_cutoff,),
            )
            offenses_deleted = cur.rowcount

        return alerts_deleted, offenses_deleted
