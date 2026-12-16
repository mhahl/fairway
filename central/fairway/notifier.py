"""HA Redis-coordinated SMTP + Telegram notifier supporting async web workers and sync CronJobs."""

from email.message import EmailMessage
import html
import ipaddress
import logging
import os
import queue
import re
import secrets
import smtplib
import socket
import ssl
import threading
import time

import requests

from .feeds import _is_disallowed_feed_ip, allow_private_feeds_enabled

logger = logging.getLogger(__name__)

_TELEGRAM_TOKEN_RE = re.compile(r"^[0-9]{4,16}:[A-Za-z0-9_-]{20,128}$")
_TELEGRAM_URL_SECRET_RE = re.compile(r"(bot)[0-9]+:[A-Za-z0-9_-]+")


def _redact_telegram_secrets(msg: str, token: str = "") -> str:
    sanitized = _TELEGRAM_URL_SECRET_RE.sub(r"\1[REDACTED]", msg or "")
    if token:
        sanitized = sanitized.replace(token, "[REDACTED]")
    return sanitized

BAN_COOLDOWN_SEC = 900  # 15 minutes per (ip, scenario)
BURST_WINDOW_SEC = 60
BURST_MAX_PER_MIN = 10

_LUA_ALLOW_BAN_DISPATCH = """
local cool_key = KEYS[1]
local burst_key = KEYS[2]
local supp_key = KEYS[3]
local now = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
local cool_ttl = tonumber(ARGV[3])
local burst_ttl = tonumber(ARGV[4])
local burst_max = tonumber(ARGV[5])
local member = ARGV[6]

local acquired = redis.call('SET', cool_key, '1', 'NX', 'EX', cool_ttl)
if not acquired then
    return 'skip'
end

redis.call('ZREMRANGEBYSCORE', burst_key, '-inf', cutoff)
local count = redis.call('ZCARD', burst_key)
if count >= burst_max then
    local supp = redis.call('SET', supp_key, '1', 'NX', 'EX', burst_ttl)
    if supp then
        return 'summary'
    end
    return 'skip'
end

redis.call('DEL', supp_key)
redis.call('ZADD', burst_key, now, member)
redis.call('EXPIRE', burst_key, burst_ttl + 60)
return 'send'
"""


def _sanitize_header(value: str) -> str:
    """Strip CR/LF characters from email headers to prevent header injection."""
    return (value or "").replace("\r", " ").replace("\n", " ").strip()


def _parse_smtp_port(raw: str | int | None, default: int = 587) -> int:
    try:
        port = int(str(raw if raw is not None else default).strip() or str(default))
    except ValueError:
        return default
    return port if 1 <= port <= 65535 else default


class Notifier:
    """HA notification dispatcher with Redis-backed cooldowns, burst suppression, and sync/async modes."""

    def __init__(
        self,
        db,
        redis_store,
        *,
        start_worker: bool = True,
        sync: bool = False,
    ) -> None:
        self._db = db
        self._redis = redis_store
        self._sync = bool(sync)
        self._queue: queue.Queue[dict] = queue.Queue(maxsize=500)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._k_burst = self._redis.key("notify", "burst")
        self._k_burst_suppressed = self._redis.key("notify", "burst_suppressed")
        self._k_failing_feeds = self._redis.key("notify", "failing_feeds")
        self._allow_ban_script = self._redis.register_script(_LUA_ALLOW_BAN_DISPATCH)

        if not self._sync and start_worker:
            self._thread = threading.Thread(
                target=self._run_loop, name="fairway-notifier", daemon=True
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _enqueue(self, subject: str, body: str, html_body: str) -> bool:
        item = {"subject": subject, "body": body, "html_body": html_body}
        if self._sync:
            self._deliver(item)
            return True
        try:
            self._queue.put_nowait(item)
            return True
        except queue.Full:
            logger.warning(
                "Notification queue full; dropping message: %s",
                _sanitize_header(subject),
            )
            return False

    def prune_cooldowns(self, now: float | None = None) -> int:
        """No-op retained for backward compatibility; Redis key EXPIRE handles cooldown expiry."""
        return 0

    def _allow_ban_dispatch(self, ip: str, scenario: str, now: float | None = None) -> str:
        """Returns 'send', 'summary', or 'skip' atomically across all replicas."""
        ts = time.time() if now is None else float(now)
        cutoff = ts - BURST_WINDOW_SEC
        cool_key = self._redis.key("notify", "cool", ip, scenario)
        member = f"{ts:.6f}:{secrets.token_hex(4)}"
        res = self._allow_ban_script(
            keys=[cool_key, self._k_burst, self._k_burst_suppressed],
            args=[
                ts,
                cutoff,
                BAN_COOLDOWN_SEC,
                BURST_WINDOW_SEC,
                BURST_MAX_PER_MIN,
                member,
            ],
        )
        if isinstance(res, bytes):
            return res.decode("utf-8", errors="replace")
        return str(res)

    def notify_ban(
        self,
        ip: str,
        scenario: str,
        duration_sec: int,
        node_name: str = "",
        host: str = "",
        country: str = "",
        asn_org: str = "",
        engine: str = "http",
        target_engines: list[str] | tuple[str, ...] | None = None,
    ) -> bool:
        if self._db.get_setting("notify_on_ban", "false").lower() != "true":
            return False
        mode = self._allow_ban_dispatch(ip, scenario)
        if mode == "skip":
            return False
        if mode == "summary":
            return self._enqueue(
                "[Fairway] High alert volume: burst suppression active",
                "More than 10 ban notifications occurred in 60s. Further ban alerts are temporarily summarized.",
                "<b>[Fairway] High alert volume</b>\nMore than 10 ban notifications occurred in 60s. Further ban alerts are temporarily summarized.",
            )

        dur_str = "permanent" if duration_sec == 0 else f"{duration_sec}s"
        loc = f"{country} {asn_org}".strip() or "Unknown"
        eng_lbl = "SSH" if (engine or "http").strip().lower() == "ssh" else "Web"
        t_list = list(target_engines or [])
        if not t_list:
            scope_lbl = "All engines"
        elif t_list == ["http"]:
            scope_lbl = "Web only"
        elif t_list == ["host"]:
            scope_lbl = "Host firewalls only"
        else:
            scope_lbl = ", ".join(t_list)
        subject = f"[Fairway] [{eng_lbl}] Banned {ip} ({scenario})"
        body = (
            f"IP: {ip}\n"
            f"Engine: {eng_lbl} -> {scope_lbl}\n"
            f"Location/ASN: {loc}\n"
            f"Scenario: {scenario}\n"
            f"Duration: {dur_str}\n"
            f"Node: {node_name or '-'}\n"
            f"Host: {host or '-'}\n"
        )
        html_body = (
            f"<b>[Fairway] IP Banned ({html.escape(eng_lbl)})</b>\n"
            f"<b>IP:</b> <code>{html.escape(ip)}</code>\n"
            f"<b>Applies to:</b> {html.escape(scope_lbl)}\n"
            f"<b>Location:</b> {html.escape(loc)}\n"
            f"<b>Scenario:</b> <code>{html.escape(scenario)}</code>\n"
            f"<b>Duration:</b> {html.escape(dur_str)}\n"
            f"<b>Node:</b> {html.escape(node_name or '-')} · <b>Host:</b> {html.escape(host or '-')}"
        )
        return self._enqueue(subject, body, html_body)

    def notify_node_offline(self, node_name: str, last_seen: int) -> bool:
        if self._db.get_setting("notify_on_node_offline", "false").lower() != "true":
            return False
        subject = f"[Fairway] Node offline: {node_name}"
        body = f"Security engine '{node_name}' has not polled in >120s (last_seen={last_seen})."
        html_body = (
            f"<b>[Fairway] Node Offline</b>\n"
            f"Engine <code>{html.escape(node_name)}</code> has not polled in &gt;120s."
        )
        return self._enqueue(subject, body, html_body)

    def notify_feed_error(self, feed_id: str, feed_name: str, error_msg: str) -> bool:
        added = int(self._redis.client.sadd(self._k_failing_feeds, feed_id) or 0)
        if added == 0:
            return False
        if self._db.get_setting("notify_on_feed_error", "false").lower() != "true":
            return False
        subject = f"[Fairway] Blocklist feed error: {feed_name}"
        body = f"Feed '{feed_name}' ({feed_id}) failed refresh (previous entries kept): {error_msg}"
        html_body = (
            f"<b>[Fairway] Blocklist Feed Error</b>\n"
            f"<b>Feed:</b> {html.escape(feed_name)} (<code>{html.escape(feed_id)}</code>)\n"
            f"<b>Error:</b> {html.escape(error_msg)}"
        )
        return self._enqueue(subject, body, html_body)

    def clear_feed_error(self, feed_id: str) -> None:
        self._redis.client.srem(self._k_failing_feeds, feed_id)

    def send_test(self, channel: str) -> tuple[bool, str]:
        """Synchronously send a test notification on 'smtp' or 'telegram'."""
        settings = self._db.get_all_settings()
        subject = "[Fairway] Test Notification"
        body = "This is a test notification from fairway-central."
        html_body = "<b>[Fairway] Test Notification</b>\nNotifications are configured correctly."
        try:
            if channel == "smtp":
                self._send_smtp(settings, subject, body)
                return True, "SMTP test message sent"
            if channel == "telegram":
                self._send_telegram(settings, html_body)
                return True, "Telegram test message sent"
            return False, f"Unknown channel: {channel}"
        except Exception as exc:
            token = settings.get("telegram_bot_token", "").strip()
            smtp_pw = settings.get("smtp_password", "").strip()
            msg = _redact_telegram_secrets(str(exc), token)
            if smtp_pw and smtp_pw in msg:
                msg = msg.replace(smtp_pw, "[REDACTED]")
            return False, msg

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._deliver(item)
            except Exception:
                logger.exception("Unhandled error delivering notification")
            finally:
                self._queue.task_done()

    def _deliver(self, item: dict) -> None:
        settings = self._db.get_all_settings()
        if settings.get("smtp_host") and settings.get("smtp_to_addrs"):
            try:
                self._send_smtp(settings, item["subject"], item["body"])
            except Exception as exc:
                logger.warning("SMTP notification delivery failed: %s", exc)
        if settings.get("telegram_bot_token") and settings.get("telegram_chat_id"):
            try:
                self._send_telegram(settings, item["html_body"])
            except Exception as exc:
                token = settings.get("telegram_bot_token", "").strip()
                logger.warning(
                    "Telegram notification delivery failed: %s",
                    _redact_telegram_secrets(str(exc), token),
                )

    @staticmethod
    def _validate_smtp_target(host: str, port: int) -> None:
        allow_private = (
            os.environ.get("FAIRWAY_ALLOW_PRIVATE_SMTP", "").strip().lower()
            in ("1", "true", "yes")
            or allow_private_feeds_enabled()
        )
        if allow_private:
            return
        try:
            literal_ip = ipaddress.ip_address(host.split("%", 1)[0])
        except ValueError:
            literal_ip = None
        if literal_ip is not None:
            if _is_disallowed_feed_ip(literal_ip):
                raise ValueError(
                    f"SMTP host {host!r} is a disallowed non-public IP address "
                    "(set FAIRWAY_ALLOW_PRIVATE_SMTP=true to allow internal relays)"
                )
            return
        try:
            addrinfo = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"Could not resolve SMTP host {host!r}: {exc}") from exc
        for _, _, _, _, sockaddr in addrinfo:
            raw_ip = str(sockaddr[0]).split("%", 1)[0]
            try:
                addr = ipaddress.ip_address(raw_ip)
            except ValueError:
                continue
            if _is_disallowed_feed_ip(addr):
                raise ValueError(
                    f"SMTP host {host!r} resolves to disallowed non-public IP ({addr}) "
                    "(set FAIRWAY_ALLOW_PRIVATE_SMTP=true to allow internal relays)"
                )

    @staticmethod
    def _send_smtp(settings: dict[str, str], subject: str, body: str) -> None:
        host = _sanitize_header(settings.get("smtp_host", ""))
        port = _parse_smtp_port(settings.get("smtp_port", "587"), default=587)
        username = settings.get("smtp_username", "").strip()
        password = settings.get("smtp_password", "")
        from_addr = _sanitize_header(
            settings.get("smtp_from_addr", "").strip() or username or "fairway@localhost"
        )
        to_addrs = [
            addr
            for addr in (_sanitize_header(a) for a in settings.get("smtp_to_addrs", "").split(","))
            if addr
        ]
        use_tls = settings.get("smtp_use_tls", "true").lower() == "true"

        if not host or not to_addrs:
            raise ValueError("SMTP host and recipient addresses are required")

        Notifier._validate_smtp_target(host, port)

        msg = EmailMessage()
        msg["Subject"] = _sanitize_header(subject)
        msg["From"] = from_addr
        msg["To"] = ", ".join(to_addrs)
        msg.set_content(body)

        ssl_ctx = ssl.create_default_context() if use_tls else None
        if port == 465 and use_tls:
            with smtplib.SMTP_SSL(host, port, timeout=15, context=ssl_ctx) as smtp:
                if username:
                    smtp.login(username, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=15) as smtp:
                if use_tls:
                    smtp.starttls(context=ssl_ctx)
                if username:
                    smtp.login(username, password)
                smtp.send_message(msg)

    @staticmethod
    def _send_telegram(settings: dict[str, str], html_body: str) -> None:
        token = settings.get("telegram_bot_token", "").strip()
        chat_id = settings.get("telegram_chat_id", "").strip()
        if not token or not chat_id:
            raise ValueError("Telegram bot token and chat ID are required")
        if not _TELEGRAM_TOKEN_RE.match(token):
            raise ValueError("Invalid Telegram bot token format")
        resp = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": html_body, "parse_mode": "HTML"},
            timeout=10,
        )
        resp.raise_for_status()
