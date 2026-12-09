"""Tests for IPtoASN GeoIP binary search index, SystemBlob storage, and Redis Notifier cooldowns."""

import logging
import threading
import time

from fairway.geoip import GEOIP_BLOB_KEY, GeoIPIndex
from fairway.models import SystemBlob
from fairway.notifier import Notifier


def test_iptoasn_ipv4_and_ipv6_bisect_lookup():
    idx = GeoIPIndex()
    lines = [
        "1.0.0.0\t1.0.0.255\t13335\tAU\tCLOUDFLARENET",
        "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE",
        "198.51.100.0\t198.51.100.255\t0\tNone\tNot routed",
        "2001:4860:4860::\t2001:4860:4860::ffff\t15169\tUS\tGOOGLE",
    ]
    loaded = idx.load_from_lines(lines)
    assert loaded == 4

    assert idx.lookup("1.0.0.1") == ("AU", "AS13335 CLOUDFLARENET")
    assert idx.lookup("8.8.8.8") == ("US", "AS15169 GOOGLE")
    assert idx.lookup("198.51.100.42") == ("", "")
    assert idx.lookup("2001:4860:4860::8888") == ("US", "AS15169 GOOGLE")
    # IPv4-mapped IPv6 unmapping
    assert idx.lookup("::ffff:8.8.8.8") == ("US", "AS15169 GOOGLE")
    assert idx.lookup("not-an-ip") == ("", "")


def test_notifier_cooldown_and_burst_suppression(fairway_ctx):
    db = fairway_ctx["db"]
    redis_store = fairway_ctx["redis"]
    db.set_setting("notify_on_ban", "true")
    notifier = Notifier(db, redis_store, start_worker=False)

    # First ban dispatches; repeat for same (ip, scenario) within 15m is suppressed via Redis
    assert notifier.notify_ban("198.51.100.1", "http_404_probing", 3600) is True
    assert notifier.notify_ban("198.51.100.1", "http_404_probing", 3600) is False

    cool_key = redis_store.key("notify", "cool", "198.51.100.1", "http_404_probing")
    assert redis_store.client.ttl(cool_key) > 0

    # Burst cap: 10/min total (1 already sent -> 9 more pass, 11th triggers 1 summary, 12th skipped)
    for i in range(2, 11):
        assert notifier.notify_ban(f"198.51.100.{i}", "http_404_probing", 3600) is True
    assert notifier.notify_ban("198.51.100.50", "http_404_probing", 3600) is True  # summary
    assert notifier.notify_ban("198.51.100.51", "http_404_probing", 3600) is False  # suppressed

    # prune_cooldowns() is a safe compatibility no-op (Redis EXPIRE handles TTL)
    assert notifier.prune_cooldowns(now=9999999999.0) == 0


def test_geoip_cidrs_snapshot_concurrent_and_corrupt_blob_logging(fairway_ctx, caplog):
    db = fairway_ctx["db"]
    redis_store = fairway_ctx["redis"]
    idx = GeoIPIndex(db=db, redis_store=redis_store)
    lines = [
        "1.0.0.0\t1.0.0.255\t13335\tAU\tCLOUDFLARENET",
        "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE",
        "2001:4860:4860::\t2001:4860:4860::ffff\t15169\tUS\tGOOGLE",
    ]
    idx.load_from_lines(lines)

    cc_cidrs = idx.cidrs_for_countries(["US"])
    assert ("8.8.8.0/24", "cidr") in cc_cidrs
    assert any(c.startswith("2001:4860:4860::") for c, _ in cc_cidrs)

    asn_cidrs = idx.cidrs_for_asns(["AS13335"])
    assert asn_cidrs == [("1.0.0.0/24", "cidr")]

    # Concurrent readers + writer must complete cleanly without deadlocks or exceptions
    errors: list[Exception] = []

    def reader():
        try:
            for _ in range(30):
                assert idx.lookup("8.8.8.8")[0] == "US"
                assert idx.cidrs_for_countries(["AU"])
                assert idx.cidrs_for_asns(["15169"])
        except Exception as exc:
            errors.append(exc)

    def writer():
        try:
            for _ in range(15):
                idx.load_from_lines(lines)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=reader) for _ in range(3)] + [threading.Thread(target=writer)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)
    assert not errors

    # Corrupt PostgreSQL SystemBlob logs a warning instead of failing silently
    with db.fairway_tx() as session:
        session.add(
            SystemBlob(
                key=GEOIP_BLOB_KEY,
                sha256="deadbeef",
                updated_at=int(time.time()),
                data=b"not-a-valid-gzip-stream",
            )
        )
    with caplog.at_level(logging.WARNING, logger="fairway.geoip"):
        assert idx.load_cached() is False
    assert any("Failed to load cached GeoIP database" in rec.message for rec in caplog.records)


def test_notifier_smtp_port_fallback_header_sanitization_and_logging(fairway_ctx, monkeypatch, caplog):
    db = fairway_ctx["db"]
    redis_store = fairway_ctx["redis"]
    sent_calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=15):
            self.host = host
            self.port = port
            self.timeout = timeout

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def starttls(self, context=None):
            pass

        def login(self, user, pw):
            pass

        def send_message(self, msg):
            sent_calls.append((self.host, self.port, msg))

    import socket as _socket

    _real_getaddrinfo = _socket.getaddrinfo
    monkeypatch.setattr(
        "fairway.notifier.socket.getaddrinfo",
        lambda host, port, *a, **kw: (
            [(2, 1, 6, "", ("93.184.216.34", port))]
            if str(host).endswith(".example.test")
            else _real_getaddrinfo(host, port, *a, **kw)
        ),
    )
    monkeypatch.setattr("fairway.notifier.smtplib.SMTP", FakeSMTP)

    settings = {
        "smtp_host": "smtp.example.test",
        "smtp_port": "not-a-number",
        "smtp_from_addr": "fairway@example.test\r\nBcc: evil@example.test",
        "smtp_to_addrs": "ops@example.test\nX-Injected: yes",
        "smtp_use_tls": "true",
    }
    Notifier._send_smtp(settings, "Alert\r\nCc: attacker@example.test", "body text")
    assert len(sent_calls) == 1
    host, port, msg = sent_calls[0]
    assert host == "smtp.example.test"
    assert port == 587
    assert "\r" not in msg["Subject"] and "\n" not in msg["Subject"]
    assert "\r" not in msg["From"] and "\n" not in msg["From"]
    assert "\r" not in msg["To"] and "\n" not in msg["To"]

    # Delivery failure is logged instead of silently swallowed
    def failing_smtp(*args, **kwargs):
        raise OSError("connection refused")

    monkeypatch.setattr("fairway.notifier.smtplib.SMTP", failing_smtp)
    db.set_setting("smtp_host", "smtp.example.test")
    db.set_setting("smtp_to_addrs", "ops@example.test")
    notifier = Notifier(db, redis_store, start_worker=False)
    with caplog.at_level(logging.WARNING, logger="fairway.notifier"):
        notifier._deliver({"subject": "s", "body": "b", "html_body": "h"})
    assert any("SMTP notification delivery failed" in rec.message for rec in caplog.records)


def test_notifier_smtp_tls_context_and_telegram_token_redaction(fairway_ctx, monkeypatch, caplog):
    import logging
    import ssl
    import requests
    from fairway.notifier import Notifier

    db = fairway_ctx["db"]
    redis_store = fairway_ctx["redis"]
    fake_token = "123456789:AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPP123"

    db.set_settings_bulk(
        {
            "smtp_host": "mail.example.test",
            "smtp_port": "587",
            "smtp_use_tls": "true",
            "smtp_to_addrs": "ops@example.test",
            "telegram_bot_token": fake_token,
            "telegram_chat_id": "999999",
        }
    )

    seen_contexts: list[ssl.SSLContext | None] = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None, context=None):
            if context is not None:
                seen_contexts.append(context)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, context=None):
            seen_contexts.append(context)

        def send_message(self, msg):
            pass

    import socket as _socket

    _real_getaddrinfo = _socket.getaddrinfo
    monkeypatch.setattr(
        "fairway.notifier.socket.getaddrinfo",
        lambda host, port, *a, **kw: (
            [(2, 1, 6, "", ("93.184.216.34", port))]
            if str(host).endswith(".example.test")
            else _real_getaddrinfo(host, port, *a, **kw)
        ),
    )
    monkeypatch.setattr("smtplib.SMTP", FakeSMTP)
    monkeypatch.setattr("smtplib.SMTP_SSL", FakeSMTP)

    notif = Notifier(db, redis_store, start_worker=False, sync=True)
    ok_smtp, _ = notif.send_test("smtp")
    assert ok_smtp is True
    assert len(seen_contexts) == 1
    assert isinstance(seen_contexts[0], ssl.SSLContext)
    assert seen_contexts[0].verify_mode == ssl.CERT_REQUIRED
    assert seen_contexts[0].check_hostname is True

    # Port 465 SMTP_SSL also enforces SSLContext
    db.set_setting("smtp_port", "465")
    ok_ssl, _ = notif.send_test("smtp")
    assert ok_ssl is True
    assert len(seen_contexts) == 2
    assert isinstance(seen_contexts[1], ssl.SSLContext)
    assert seen_contexts[1].verify_mode == ssl.CERT_REQUIRED

    # Telegram error must redact bot token from both send_test return value and logs
    def _boom(url, **_kwargs):
        raise requests.exceptions.ConnectionError(f"Failed connecting to {url}")

    monkeypatch.setattr("requests.post", _boom)
    ok_tg, err_msg = notif.send_test("telegram")
    assert ok_tg is False
    assert fake_token not in err_msg
    assert "bot[REDACTED]" in err_msg

    with caplog.at_level(logging.WARNING, logger="fairway.notifier"):
        notif._deliver({"subject": "s", "body": "b", "html_body": "h"})
    joined_logs = "\n".join(r.message for r in caplog.records)
    assert fake_token not in joined_logs
    assert "bot[REDACTED]" in joined_logs

    # Malformed token rejected before request
    db.set_setting("telegram_bot_token", "bad/token?x=1")
    ok_bad, bad_msg = notif.send_test("telegram")
    assert ok_bad is False
    assert "Invalid Telegram bot token format" in bad_msg

