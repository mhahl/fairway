"""Flask application factory for stateless HA fairway-central."""

import atexit
import hmac
import logging
import secrets
import time

from flask import Flask, g, jsonify, request, session
from sqlalchemy import func, or_, select

from .api import EnrollRateLimiter, HeartbeatTracker, api_bp
from .mgmt_api import mgmt_api_bp
from .cache import SyncCache
from .config import Config
from .db import DatabaseManager
from .engine import BehavioralEngine
from .geoip import GeoIPIndex
from .models import Alert, Decision, Node, PowPolicy
from .notifier import Notifier
from .redis_store import RedisStore
from .yaml_io import sync_config_dirs

logger = logging.getLogger(__name__)


def create_app(
    config: Config | None = None,
    *,
    start_background: bool | None = None,
) -> Flask:
    cfg = config or Config.from_env()
    db = DatabaseManager(
        cfg.database_url,
        logs_database_url=cfg.logs_database_url,
        initial_enroll_token=cfg.enroll_token,
    )
    redis_store = RedisStore(cfg.redis_url, prefix=cfg.redis_prefix)
    geoip = GeoIPIndex(db=db, redis_store=redis_store)
    geoip.load_cached()
    cache = SyncCache(db, redis_store, geoip=geoip)
    sync_config_dirs(db, cfg.seed_dir, mode=cfg.config_sync_mode, cache=cache)

    should_start_bg = (
        (not cfg.disable_background) if start_background is None else start_background
    )
    notifier = Notifier(db, redis_store, start_worker=should_start_bg)
    if should_start_bg:
        atexit.register(notifier.stop)
    engine = BehavioralEngine(db, cache, redis_store, geoip=geoip, notifier=notifier)
    heartbeats = HeartbeatTracker(redis_store)
    enroll_limiter = EnrollRateLimiter(redis_store)

    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.secret_key = (
        cfg.flask_secret_key
        or db.get_setting("flask_secret_key", "")
        or secrets.token_hex(32)
    )
    app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = (
        not cfg.dev_no_auth and cfg.public_url.startswith("https://")
    )
    if cfg.dev_no_auth:
        app.config["TEMPLATES_AUTO_RELOAD"] = True

    app.extensions["fairway"] = {
        "config": cfg,
        "db": db,
        "redis": redis_store,
        "cache": cache,
        "heartbeats": heartbeats,
        "enroll_limiter": enroll_limiter,
        "geoip": geoip,
        "notifier": notifier,
        "engine": engine,
    }

    app.register_blueprint(api_bp)
    app.register_blueprint(mgmt_api_bp)

    @app.get("/healthz")
    def healthz():
        return jsonify({"status": "ok"}), 200

    @app.get("/readyz")
    def readyz():
        pg_ok = db.ping()
        redis_ok = redis_store.ping()
        body = {
            "status": "ready" if (pg_ok and redis_ok) else "not_ready",
            "postgres": "ok" if pg_ok else "error",
            "redis": "ok" if redis_ok else "error",
        }
        return jsonify(body), (200 if (pg_ok and redis_ok) else 503)

    @app.before_request
    def _enforce_ui_auth_and_csrf():
        path = request.path
        if (
            path.startswith("/api/v1/")
            or path in ("/healthz", "/readyz")
            or path.startswith("/static/")
        ):
            return None

        if cfg.dev_no_auth:
            g.admin_user = "dev@localhost"
        else:
            remote = request.remote_addr or ""
            if remote not in ("127.0.0.1", "::1"):
                return jsonify({"error": "forbidden_direct_access"}), 401
            forwarded = (
                request.headers.get("X-Forwarded-Email", "").strip()
                or request.headers.get("X-Forwarded-User", "").strip()
            )
            if not forwarded:
                return jsonify({"error": "unauthorized"}), 401
            g.admin_user = forwarded

        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(32)

        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            expected = session.get("csrf_token", "")
            supplied = (
                request.headers.get("X-CSRF-Token", "").strip()
                or request.form.get("csrf_token", "").strip()
            )
            if not expected or not supplied or not hmac.compare_digest(expected, supplied):
                return jsonify({"error": "invalid_csrf_token"}), 403

        return None

    @app.after_request
    def _apply_security_headers(resp):
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self' data:; "
            "connect-src 'self'; "
            "worker-src 'self' blob:; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'",
        )
        return resp

    @app.context_processor
    def _inject_shell_context():
        token = session.get("csrf_token", "")
        if request.path.startswith("/partials/") or request.path.startswith("/api/"):
            return {
                "csrf_token": token,
                "public_url": cfg.public_url,
            }

        from . import __version__

        admin_user = getattr(g, "admin_user", "admin")
        initials = (admin_user[:2] if admin_user else "AD").upper()
        now = int(time.time())

        with db.fairway_session() as session_db:
            alerts_24h = (
                session_db.scalar(
                    select(func.count()).select_from(Alert).where(Alert.created_at >= now - 86400)
                )
                or 0
            )
            active_decisions = (
                session_db.scalar(
                    select(func.count())
                    .select_from(Decision)
                    .where(
                        Decision.action.in_(("ban", "challenge")),
                        or_(Decision.expires_at == 0, Decision.expires_at > now),
                    )
                )
                or 0
            )
            active_pow_policies = (
                session_db.scalar(
                    select(func.count()).select_from(PowPolicy).where(PowPolicy.enabled == 1)
                )
                or 0
            )
            nodes_rows = session_db.execute(
                select(Node.id, Node.status, Node.last_seen)
            ).mappings().all()
        overlay = heartbeats.get_overlay()
        active_nodes = 0
        online_nodes = 0
        stale_or_offline = False
        for nr in nodes_rows:
            if nr["status"] != "active":
                continue
            active_nodes += 1
            last_seen = int(nr["last_seen"])
            if nr["id"] in overlay:
                last_seen = max(last_seen, overlay[nr["id"]]["last_seen"])
            age = now - last_seen if last_seen > 0 else 999999
            if age < 60:
                online_nodes += 1
            else:
                stale_or_offline = True

        return {
            "fairway_version": __version__,
            "csrf_token": token,
            "admin_user": admin_user,
            "admin_initials": initials,
            "dev_no_auth": cfg.dev_no_auth,
            "fleet_etag": cache.get_etag(rebuild=False),
            "nav_alerts_24h": alerts_24h,
            "nav_decisions_active": active_decisions,
            "nav_pow_policies_active": active_pow_policies,
            "nav_online_nodes": online_nodes,
            "nav_total_nodes": active_nodes,
            "fleet_has_stale": stale_or_offline,
            "public_url": cfg.public_url,
        }

    try:
        from .ui import ui_bp

        app.register_blueprint(ui_bp)
    except ImportError as exc:
        logger.warning("UI blueprint unavailable: %s", exc)

    return app
