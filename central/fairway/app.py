"""Flask application factory for fairway-central."""

import hmac
import logging
import secrets
import time

from flask import Flask, g, jsonify, request, session

from .api import EnrollRateLimiter, HeartbeatTracker, api_bp
from .cache import SyncCache
from .config import Config
from .db import DatabaseManager
from .yaml_io import seed_if_empty

logger = logging.getLogger(__name__)


def create_app(
    config: Config | None = None,
    *,
    start_background: bool | None = None,
) -> Flask:
    cfg = config or Config.from_env()
    db = DatabaseManager(cfg.data_dir, initial_enroll_token=cfg.enroll_token)
    cache = SyncCache(db)
    seed_if_empty(db, cfg.seed_file, cache=cache)

    geoip = None
    notifier = None
    engine = None
    scheduler = None

    try:
        from .geoip import GeoIPIndex

        geoip = GeoIPIndex(cfg.data_dir)
    except ImportError as exc:
        logger.warning("GeoIPIndex unavailable: %s", exc)

    try:
        from .notifier import Notifier

        notifier = Notifier(
            db,
            start_worker=not cfg.disable_background
            if start_background is None
            else start_background,
        )
    except ImportError as exc:
        logger.warning("Notifier unavailable: %s", exc)

    try:
        from .engine import BehavioralEngine

        engine = BehavioralEngine(db, cache, geoip=geoip, notifier=notifier)
    except ImportError as exc:
        logger.warning("BehavioralEngine unavailable: %s", exc)

    heartbeats = HeartbeatTracker()
    enroll_limiter = EnrollRateLimiter()

    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.secret_key = db.get_setting("flask_secret_key", "") or secrets.token_hex(32)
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
        "cache": cache,
        "heartbeats": heartbeats,
        "enroll_limiter": enroll_limiter,
        "geoip": geoip,
        "notifier": notifier,
        "engine": engine,
        "scheduler": None,
    }

    app.register_blueprint(api_bp)

    @app.get("/healthz")
    def healthz():
        return jsonify({"status": "ok"}), 200

    @app.before_request
    def _enforce_ui_auth_and_csrf():
        path = request.path
        if path.startswith("/api/v1/") or path == "/healthz" or path.startswith("/static/"):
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
        resp.headers.setdefault("Content-Security-Policy", "frame-ancestors 'none'")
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

        conn = db.get_fairway_conn()
        alerts_24h = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE created_at >= ?", (now - 86400,)
        ).fetchone()[0]
        active_decisions = conn.execute(
            "SELECT COUNT(*) FROM decisions WHERE action = 'ban' AND (expires_at = 0 OR expires_at > ?)",
            (now,),
        ).fetchone()[0]

        nodes_rows = conn.execute("SELECT id, status, last_seen FROM nodes").fetchall()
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

    should_start_bg = (
        (not cfg.disable_background) if start_background is None else start_background
    )
    if should_start_bg:
        if geoip is not None:
            geoip.load_cached()
        try:
            from .scheduler import Scheduler

            scheduler = Scheduler(
                db=db,
                cache=cache,
                heartbeats=heartbeats,
                engine=engine,
                geoip=geoip,
                notifier=notifier,
                enroll_limiter=enroll_limiter,
            )
            scheduler.start()
            app.extensions["fairway"]["scheduler"] = scheduler
        except ImportError as exc:
            logger.warning("Scheduler unavailable: %s", exc)

    return app
