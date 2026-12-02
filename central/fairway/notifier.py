"""Async SMTP + Telegram notification worker with cooldown and burst suppression."""

from collections import deque
from email.message import EmailMessage
import html
import logging
import queue
import smtplib
import threading
import time

import requests

logger = logging.getLogger(__name__)

BAN_COOLDOWN_SEC = 900  # 15 minutes per (ip, scenario)
BURST_WINDOW_SEC = 60
BURST_MAX_PER_MIN = 10
COOLDOWN_PRUNE_THRESHOLD = 2000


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
    """Single-worker async notification dispatcher with cooldown and deduplication."""

    def __init__(self, db, *, start_worker: bool = True) -> None:
        self._db = db
        self._queue: queue.Queue[dict] = queue.Queue(maxsize=500)
        self._lock = threading.Lock()
        self._ban_cooldowns: dict[tuple[str, str], float] = {}
        self._burst_timestamps: deque[float] = deque()
        self._burst_suppressed = False
        self._failing_feeds: set[str] = set()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        if start_worker:
            self._thread = threading.Thread(
                target=self._run_loop, name="fairway-notifier", daemon=True
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _enqueue(self, subject: str, body: str, html_body: str) -> bool:
        try:
            self._queue.put_nowait(
                {"subject": subject, "body": body, "html_body": html_body}
            )
            return True
        except queue.Full:
            logger.warning("Notification queue full; dropping message: %s", _sanitize_header(subject))
            return False

    def _prune_cooldowns_locked(self, now: float) -> int:
        cutoff = now - BAN_COOLDOWN_SEC
        expired = [k for k, ts in self._ban_cooldowns.items() if ts <= cutoff]
        for k in expired:
            self._ban_cooldowns.pop(k, None)
        return len(expired)

    def prune_cooldowns(self, now: float | None = None) -> int:
        now = time.monotonic() if now is None else now
        with self._lock:
            return self._prune_cooldowns_locked(now)

    def _allow_ban_dispatch(self, ip: str, scenario: str, now: float | None = None) -> str:
        """Returns 'send', 'summary', or 'skip'."""
        now = time.monotonic() if now is None else now
        with self._lock:
            if len(self._ban_cooldowns) >= COOLDOWN_PRUNE_THRESHOLD:
                self._prune_cooldowns_locked(now)
            last = self._ban_cooldowns.get((ip, scenario))
            if last is not None and (now - last) < BAN_COOLDOWN_SEC:
                return "skip"
            self._ban_cooldowns[(ip, scenario)] = now

            cutoff = now - BURST_WINDOW_SEC
            while self._burst_timestamps and self._burst_timestamps[0] <= cutoff:
                self._burst_timestamps.popleft()

            if len(self._burst_timestamps) >= BURST_MAX_PER_MIN:
                if not self._burst_suppressed:
                    self._burst_suppressed = True
                    return "summary"
                return "skip"

            self._burst_suppressed = False
            self._burst_timestamps.append(now)
            return "send"

    def notify_ban(
        self,
        ip: str,
        scenario: str,
        duration_sec: int,
        node_name: str = "",
        host: str = "",
        country: str = "",
        asn_org: str = "",
    ) -> bool:
        if self._db.get_setting("notify_on_ban", "false").lower() != "true":
            return False
        mode = self._allow_ban_dispatch(ip, scenario)
        if mode == "skip":
            return False
        if mode == "summary":
            return self._enqueue(
                "[Fairway] High alert volume — burst suppression active",
                "More than 10 ban notifications occurred in 60s. Further ban alerts are temporarily summarized.",
                "<b>[Fairway] High alert volume</b>\nMore than 10 ban notifications occurred in 60s. Further ban alerts are temporarily summarized.",
            )

        dur_str = "permanent" if duration_sec == 0 else f"{duration_sec}s"
        loc = f"{country} {asn_org}".strip() or "Unknown"
        subject = f"[Fairway] Banned {ip} ({scenario})"
        body = (
            f"IP: {ip}\n"
            f"Location/ASN: {loc}\n"
            f"Scenario: {scenario}\n"
            f"Duration: {dur_str}\n"
            f"Node: {node_name or '-'}\n"
            f"Host: {host or '-'}\n"
        )
        html_body = (
            f"<b>[Fairway] IP Banned</b>\n"
            f"<b>IP:</b> <code>{html.escape(ip)}</code>\n"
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
        body = f"Caddy security engine '{node_name}' has not polled in >120s (last_seen={last_seen})."
        html_body = (
            f"<b>[Fairway] Node Offline</b>\n"
            f"Engine <code>{html.escape(node_name)}</code> has not polled in &gt;120s."
        )
        return self._enqueue(subject, body, html_body)

    def notify_feed_error(self, feed_id: str, feed_name: str, error_msg: str) -> bool:
        with self._lock:
            if feed_id in self._failing_feeds:
                return False
            self._failing_feeds.add(feed_id)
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
        with self._lock:
            self._failing_feeds.discard(feed_id)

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
            return False, str(exc)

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
                logger.warning("Telegram notification delivery failed: %s", exc)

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

        msg = EmailMessage()
        msg["Subject"] = _sanitize_header(subject)
        msg["From"] = from_addr
        msg["To"] = ", ".join(to_addrs)
        msg.set_content(body)

        if port == 465 and use_tls:
            with smtplib.SMTP_SSL(host, port, timeout=15) as smtp:
                if username:
                    smtp.login(username, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=15) as smtp:
                if use_tls:
                    smtp.starttls()
                if username:
                    smtp.login(username, password)
                smtp.send_message(msg)

    @staticmethod
    def _send_telegram(settings: dict[str, str], html_body: str) -> None:
        token = settings.get("telegram_bot_token", "").strip()
        chat_id = settings.get("telegram_chat_id", "").strip()
        if not token or not chat_id:
            raise ValueError("Telegram bot token and chat ID are required")
        resp = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": html_body, "parse_mode": "HTML"},
            timeout=10,
        )
        resp.raise_for_status()
