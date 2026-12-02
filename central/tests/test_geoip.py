"""Tests for IPtoASN GeoIP binary search index and Notifier cooldowns."""

from fairway.geoip import GeoIPIndex
from fairway.notifier import Notifier


def test_iptoasn_ipv4_and_ipv6_bisect_lookup(tmp_path):
    idx = GeoIPIndex(str(tmp_path))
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
    db.set_setting("notify_on_ban", "true")
    notifier = Notifier(db, start_worker=False)

    # First ban dispatches; repeat for same (ip, scenario) within 15m is suppressed
    assert notifier.notify_ban("198.51.100.1", "http_404_probing", 3600) is True
    assert notifier.notify_ban("198.51.100.1", "http_404_probing", 3600) is False

    # Burst cap: 10/min total (1 already sent -> 9 more pass, 11th triggers 1 summary, 12th skipped)
    for i in range(2, 11):
        assert notifier.notify_ban(f"198.51.100.{i}", "http_404_probing", 3600) is True
    assert notifier.notify_ban("198.51.100.50", "http_404_probing", 3600) is True  # summary
    assert notifier.notify_ban("198.51.100.51", "http_404_probing", 3600) is False  # suppressed

    # Pruning expired cooldowns clears stale entries
    assert len(notifier._ban_cooldowns) > 0
    removed = notifier.prune_cooldowns(now=9999999999.0)
    assert removed > 0
    assert len(notifier._ban_cooldowns) == 0
