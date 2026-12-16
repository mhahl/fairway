"""Stateless Kubernetes CronJob CLI & idempotent Redis-locked maintenance tasks.

Usage:
    python3 -m fairway.jobs <maintenance|feeds|prune|cloudflare|geoip|sync-config>
"""

import argparse
import json
import logging
import signal
import sys
import time
from typing import Any

from sqlalchemy import delete, select, update

from .api import HeartbeatTracker
from .cache import SyncCache
from .changelog import prune_decision_changelog, record_decision_delete
from .config import Config
from .db import DatabaseManager
from .feeds import refresh_blocklist, sync_cloudflare_ips
from .geoip import GeoIPIndex
from .models import (
    AccessLog,
    Alert,
    Blocklist,
    Decision,
    Node,
    OffenseHistory,
    Scenario,
    SecurityEvent,
    URLRule,
)
from .notifier import Notifier
from .redis_store import RedisStore
from .yaml_io import VALID_CONFIG_SYNC_MODES, sync_config_dirs

logger = logging.getLogger(__name__)

NODE_OFFLINE_SEC = 120
PRUNE_CHUNK_SIZE = 5000
OFFENSE_RETENTION_SEC = 7 * 86400

LOCK_TTLS = {
    "maintenance": 50,
    "feeds": 220,
    "prune": 580,
    "cloudflare": 110,
    "geoip": 580,
    "sync-config": 110,
}


def _safe_int_setting(db: DatabaseManager, key: str, default: int) -> int:
    raw = db.get_setting(key, str(default))
    try:
        return int(str(raw or default).strip())
    except ValueError:
        return default


def run_maintenance(
    db: DatabaseManager,
    cache: SyncCache,
    redis_store: RedisStore,
    *,
    heartbeats: HeartbeatTracker | None = None,
    notifier: Notifier | None = None,
    now: int | None = None,
    use_lock: bool = True,
) -> dict[str, Any]:
    """Flush Redis heartbeats to Postgres, expire decisions, and alert on offline active nodes."""
    hb = heartbeats or HeartbeatTracker(redis_store)
    notif = notifier or Notifier(db, redis_store, start_worker=False, sync=True)

    def _work() -> dict[str, Any]:
        ts = int(time.time()) if now is None else int(now)

        # 1. Flush Redis node heartbeats -> PostgreSQL (isolated so a flush error never halts expiry/alerts)
        flushed = 0
        had_errors = False
        try:
            flushed = hb.flush_to_db(db)
        except Exception:
            had_errors = True
            logger.exception("maintenance: failed to flush node heartbeats")

        # 2. Delete expired decisions & auto-disable expired temporary URL rules
        expired_count = 0
        expired_rules_count = 0
        try:
            with db.fairway_tx() as session:
                expired_rows = session.scalars(
                    select(Decision).where(Decision.expires_at > 0, Decision.expires_at <= ts)
                ).all()
                for exp_dec in expired_rows:
                    record_decision_delete(session, exp_dec, now=ts)
                if expired_rows:
                    session.execute(
                        delete(Decision).where(
                            Decision.id.in_([d.id for d in expired_rows])
                        )
                    )
                expired_count = len(expired_rows)
                rule_res = session.execute(
                    update(URLRule)
                    .where(
                        URLRule.enabled == 1,
                        URLRule.expires_at > 0,
                        URLRule.expires_at <= ts,
                    )
                    .values(enabled=0)
                )
                sc_res = session.execute(
                    update(Scenario)
                    .where(
                        Scenario.enabled == 1,
                        Scenario.expires_at > 0,
                        Scenario.expires_at <= ts,
                    )
                    .values(enabled=0)
                )
                expired_rules_count = int(rule_res.rowcount or 0) + int(sc_res.rowcount or 0)
            if expired_count > 0:
                cache.mark_decisions_dirty()
            if expired_rules_count > 0:
                cache.mark_rules_dirty()
        except Exception:
            had_errors = True
            logger.exception("maintenance: failed to expire decisions/rules")

        # 3. Detect offline active nodes (> 120s since last_seen, including Redis overlay)
        offline_count = 0
        try:
            offline_cutoff = ts - NODE_OFFLINE_SEC
            overlay = hb.get_overlay()
            with db.fairway_session() as session:
                rows = session.execute(
                    select(Node.id, Node.name, Node.last_seen).where(
                        Node.status == "active",
                        Node.last_seen > 0,
                        Node.last_seen < offline_cutoff,
                        Node.offline_notified == 0,
                    )
                ).mappings().all()

            for r in rows:
                effective_last_seen = int(r["last_seen"])
                ov = overlay.get(r["id"])
                if ov is not None:
                    effective_last_seen = max(effective_last_seen, int(ov["last_seen"]))
                if effective_last_seen >= offline_cutoff:
                    continue
                notif.notify_node_offline(r["name"], effective_last_seen)
                with db.fairway_tx() as session:
                    session.execute(
                        update(Node).where(Node.id == r["id"]).values(offline_notified=1)
                    )
                offline_count += 1
        except Exception:
            had_errors = True
            logger.exception("maintenance: failed to detect/notify offline nodes")

        return {
            "ok": not had_errors,
            "skipped": False,
            "flushed_heartbeats": flushed,
            "expired_decisions": expired_count,
            "expired_rules": expired_rules_count,
            "offline_notified": offline_count,
        }

    if not use_lock:
        return _work()

    with redis_store.distributed_lock(
        "job:maintenance", ttl_sec=LOCK_TTLS["maintenance"]
    ) as acquired:
        if not acquired:
            logger.info("maintenance job lock held by another runner; skipping")
            return {"skipped": True, "reason": "lock_held"}
        return _work()


def run_feeds(
    db: DatabaseManager,
    cache: SyncCache,
    redis_store: RedisStore,
    *,
    geoip: GeoIPIndex | None = None,
    notifier: Notifier | None = None,
    now: int | None = None,
    force: bool = False,
    use_lock: bool = True,
) -> dict[str, Any]:
    """Refresh due enabled HTTP & GeoIP/ASN blocklists, auto-bootstrapping GeoIP if empty."""
    geo = geoip or GeoIPIndex(db=db, redis_store=redis_store)
    notif = notifier or Notifier(db, redis_store, start_worker=False, sync=True)

    def _work() -> dict[str, Any]:
        ts = int(time.time()) if now is None else int(now)

        # Auto-bootstrap GeoIP into PostgreSQL system_blobs on first run if empty
        geoip_bootstrapped = False
        if not geo.load_cached():
            logger.info("GeoIP system_blobs empty; bootstrapping IPtoASN database")
            try:
                geoip_bootstrapped = bool(geo.refresh())
            except Exception as exc:
                logger.warning("GeoIP auto-bootstrap failed: %s", exc)

        with db.fairway_session() as session:
            enabled_feeds = session.execute(
                select(
                    Blocklist.id,
                    Blocklist.kind,
                    Blocklist.refresh_minutes,
                    Blocklist.last_fetched,
                )
                .where(Blocklist.enabled == 1)
                .order_by(Blocklist.id)
            ).mappings().all()

        due_ids: list[str] = []
        for feed in enabled_feeds:
            interval = max(1, int(feed["refresh_minutes"])) * 60
            last_fetched = int(feed["last_fetched"] or 0)
            if force or last_fetched == 0 or (ts - last_fetched) >= interval:
                due_ids.append(str(feed["id"]))

        synced = 0
        failed = 0
        errors: dict[str, str] = {}
        for feed_id in due_ids:
            ok, msg = refresh_blocklist(
                db,
                cache,
                feed_id,
                notifier=notif,
                geoip=geo,
                force=force,
            )
            if ok:
                synced += 1
            else:
                failed += 1
                errors[feed_id] = msg

        return {
            "ok": failed == 0,
            "skipped": False,
            "geoip_bootstrapped": geoip_bootstrapped,
            "due": len(due_ids),
            "synced": synced,
            "failed": failed,
            "errors": errors,
        }

    if not use_lock:
        return _work()

    with redis_store.distributed_lock(
        "job:feeds", ttl_sec=LOCK_TTLS["feeds"]
    ) as acquired:
        if not acquired:
            logger.info("feeds job lock held by another runner; skipping")
            return {"skipped": True, "reason": "lock_held"}
        return _work()


def run_prune(
    db: DatabaseManager,
    redis_store: RedisStore,
    *,
    now: int | None = None,
    use_lock: bool = True,
) -> dict[str, Any]:
    """Chunked retention cleanup for access_logs, alerts, and offense_history."""

    def _work() -> dict[str, Any]:
        ts = int(time.time()) if now is None else int(now)

        log_days = max(1, min(30, _safe_int_setting(db, "log_retention_days", 7)))
        log_cutoff = ts - (log_days * 86400)
        logs_deleted = 0
        while True:
            with db.logs_tx() as session:
                subq = (
                    select(AccessLog.id)
                    .where(AccessLog.ts < log_cutoff)
                    .limit(PRUNE_CHUNK_SIZE)
                )
                res = session.execute(delete(AccessLog).where(AccessLog.id.in_(subq)))
                deleted = int(res.rowcount or 0)
            logs_deleted += deleted
            if deleted < PRUNE_CHUNK_SIZE:
                break

        security_events_deleted = 0
        while True:
            with db.logs_tx() as session:
                subq = (
                    select(SecurityEvent.id)
                    .where(SecurityEvent.ts < log_cutoff)
                    .limit(PRUNE_CHUNK_SIZE)
                )
                res = session.execute(delete(SecurityEvent).where(SecurityEvent.id.in_(subq)))
                deleted = int(res.rowcount or 0)
            security_events_deleted += deleted
            if deleted < PRUNE_CHUNK_SIZE:
                break

        alert_days = max(1, min(365, _safe_int_setting(db, "alert_retention_days", 30)))
        alert_cutoff = ts - (alert_days * 86400)
        alerts_deleted = 0
        while True:
            with db.fairway_tx() as session:
                subq = (
                    select(Alert.id)
                    .where(Alert.created_at < alert_cutoff)
                    .limit(PRUNE_CHUNK_SIZE)
                )
                res = session.execute(delete(Alert).where(Alert.id.in_(subq)))
                deleted = int(res.rowcount or 0)
            alerts_deleted += deleted
            if deleted < PRUNE_CHUNK_SIZE:
                break

        offense_cutoff = ts - OFFENSE_RETENTION_SEC
        with db.fairway_tx() as session:
            res = session.execute(
                delete(OffenseHistory).where(OffenseHistory.last_ban_at < offense_cutoff)
            )
            offenses_deleted = int(res.rowcount or 0)
            changelog_deleted = prune_decision_changelog(session, now=ts)

        return {
            "skipped": False,
            "logs_deleted": logs_deleted,
            "security_events_deleted": security_events_deleted,
            "alerts_deleted": alerts_deleted,
            "offenses_deleted": offenses_deleted,
            "changelog_deleted": changelog_deleted,
        }

    if not use_lock:
        return _work()

    with redis_store.distributed_lock(
        "job:prune", ttl_sec=LOCK_TTLS["prune"]
    ) as acquired:
        if not acquired:
            logger.info("prune job lock held by another runner; skipping")
            return {"skipped": True, "reason": "lock_held"}
        return _work()


def run_cloudflare(
    db: DatabaseManager,
    cache: SyncCache,
    redis_store: RedisStore,
    *,
    force: bool = False,
    use_lock: bool = True,
) -> dict[str, Any]:
    """Sync Cloudflare IPv4/IPv6 trusted proxies when cloudflare_auto_sync=true (or force=True)."""

    def _work() -> dict[str, Any]:
        enabled = db.get_setting("cloudflare_auto_sync", "false").lower() == "true"
        if not enabled and not force:
            return {"skipped": True, "reason": "disabled"}
        ok, msg = sync_cloudflare_ips(db, cache)
        return {"skipped": False, "ok": ok, "message": msg}

    if not use_lock:
        return _work()

    with redis_store.distributed_lock(
        "job:cloudflare", ttl_sec=LOCK_TTLS["cloudflare"]
    ) as acquired:
        if not acquired:
            logger.info("cloudflare job lock held by another runner; skipping")
            return {"skipped": True, "reason": "lock_held"}
        return _work()


def run_geoip(
    db: DatabaseManager,
    cache: SyncCache,
    redis_store: RedisStore,
    *,
    geoip: GeoIPIndex | None = None,
    notifier: Notifier | None = None,
    force: bool = False,
    use_lock: bool = True,
) -> dict[str, Any]:
    """Download IPtoASN -> Postgres system_blobs -> Redis geoip:sha256 & recompile geo feeds if updated."""
    geo = geoip or GeoIPIndex(db=db, redis_store=redis_store)
    notif = notifier or Notifier(db, redis_store, start_worker=False, sync=True)

    def _work() -> dict[str, Any]:
        geo.load_cached()
        prev_sha = geo.loaded_sha256
        ok = geo.refresh()
        if not ok:
            return {
                "skipped": False,
                "ok": False,
                "updated": False,
                "sha256": prev_sha,
                "geo_feeds_recompiled": 0,
            }

        new_sha = geo.loaded_sha256
        updated = bool(new_sha and new_sha != prev_sha)
        recompiled = 0
        if updated or force:
            with db.fairway_session() as session:
                geo_feed_ids = list(
                    session.scalars(
                        select(Blocklist.id)
                        .where(
                            Blocklist.enabled == 1,
                            Blocklist.kind.in_(("geo_country", "geo_asn")),
                        )
                        .order_by(Blocklist.id)
                    ).all()
                )
            for fid in geo_feed_ids:
                feed_ok, _ = refresh_blocklist(
                    db,
                    cache,
                    fid,
                    notifier=notif,
                    geoip=geo,
                    force=force,
                )
                if feed_ok:
                    recompiled += 1
            cache.mark_rules_dirty()

        return {
            "skipped": False,
            "ok": True,
            "updated": updated,
            "sha256": new_sha,
            "geo_feeds_recompiled": recompiled,
        }

    if not use_lock:
        return _work()

    with redis_store.distributed_lock(
        "job:geoip", ttl_sec=LOCK_TTLS["geoip"]
    ) as acquired:
        if not acquired:
            logger.info("geoip job lock held by another runner; skipping")
            return {"skipped": True, "reason": "lock_held"}
        return _work()


def run_sync_config(
    db: DatabaseManager,
    cache: SyncCache,
    redis_store: RedisStore,
    *,
    seed_dir: str,
    mode: str = "seed",
    use_lock: bool = True,
) -> dict[str, Any]:
    """Apply ConfigMap/Secret YAML rule directories according to mode (seed|merge|reconcile)."""

    def _work() -> dict[str, Any]:
        result = sync_config_dirs(db, seed_dir, mode=mode, cache=cache)
        return {"skipped": False, **result}

    if not use_lock:
        return _work()

    with redis_store.distributed_lock(
        "job:sync_config", ttl_sec=LOCK_TTLS["sync-config"]
    ) as acquired:
        if not acquired:
            logger.info("sync-config job lock held by another runner; skipping")
            return {"skipped": True, "reason": "lock_held"}
        return _work()


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m fairway.jobs",
        description="Fairway Central stateless Kubernetes CronJob runner",
    )
    parser.add_argument(
        "task",
        choices=("maintenance", "feeds", "prune", "cloudflare", "geoip", "sync-config"),
        help="Maintenance task to execute",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force execution (e.g. refresh all feeds, force Cloudflare sync, recompile geo feeds)",
    )
    parser.add_argument(
        "--mode",
        choices=sorted(VALID_CONFIG_SYNC_MODES),
        default=None,
        help="Override FAIRWAY_CONFIG_SYNC_MODE for sync-config",
    )
    parser.add_argument(
        "--seed-dir",
        default=None,
        help="Override FAIRWAY_SEED_DIR (colon-separated paths) for sync-config",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [fairway.jobs] %(message)s",
    )
    args = _build_arg_parser().parse_args(argv)
    cfg = Config.from_env()

    def _handle_sigterm(signum, _frame):
        raise SystemExit(128 + signum)

    prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
    db = DatabaseManager(
        cfg.database_url,
        logs_database_url=cfg.logs_database_url,
        initial_enroll_token=cfg.enroll_token,
    )
    redis_store = RedisStore(cfg.redis_url, prefix=cfg.redis_prefix)
    try:
        geoip = GeoIPIndex(db=db, redis_store=redis_store)
        if args.task in ("feeds", "geoip", "sync-config"):
            geoip.load_cached()
        cache = SyncCache(db, redis_store, geoip=geoip)
        notifier = Notifier(db, redis_store, start_worker=False, sync=True)

        if args.task == "maintenance":
            res = run_maintenance(db, cache, redis_store, notifier=notifier)
        elif args.task == "feeds":
            res = run_feeds(db, cache, redis_store, geoip=geoip, notifier=notifier, force=args.force)
        elif args.task == "prune":
            res = run_prune(db, redis_store)
        elif args.task == "cloudflare":
            res = run_cloudflare(db, cache, redis_store, force=args.force)
        elif args.task == "geoip":
            res = run_geoip(db, cache, redis_store, geoip=geoip, notifier=notifier, force=args.force)
        elif args.task == "sync-config":
            res = run_sync_config(
                db,
                cache,
                redis_store,
                seed_dir=args.seed_dir if args.seed_dir is not None else cfg.seed_dir,
                mode=args.mode or cfg.config_sync_mode,
            )
        else:
            raise ValueError(f"Unknown task: {args.task}")

        logger.info("Task '%s' finished: %s", args.task, json.dumps(res, sort_keys=True))
        if res.get("ok") is False:
            return 1
        return 0
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        try:
            redis_store.close()
        finally:
            db.close_all()


if __name__ == "__main__":
    sys.exit(main())
