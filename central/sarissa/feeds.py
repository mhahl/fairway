"""Blocklist feed ingestor, universal parser, circuit breaker, and Cloudflare sync."""

import ipaddress
import time
from typing import Iterable

import requests

MAX_FEED_BYTES = 25 * 1024 * 1024  # 25 MB
FEED_TIMEOUT_SEC = 30
CF_V4_URL = "https://www.cloudflare.com/ips-v4/"
CF_V6_URL = "https://www.cloudflare.com/ips-v6/"


class CircuitBreakerError(ValueError):
    """Raised when a feed update violates safety thresholds."""


def parse_feed_lines(lines: Iterable[str], min_score: int = 0) -> list[tuple[str, str]]:
    """
    Parse universal line-based IP/CIDR blocklist entries.
    Returns deduplicated list of (normalized_cidr, scope) tuples.
    Raises CircuitBreakerError if an overly broad prefix (0.0.0.0/0, ::/0, </8 v4, </24 v6) is present.
    """
    seen: set[str] = set()
    entries: list[tuple[str, str]] = []

    for raw in lines:
        # Strip inline comments starting with # or ;
        for marker in ("#", ";"):
            idx = raw.find(marker)
            if idx != -1:
                raw = raw[:idx]
        line = raw.strip()
        if not line:
            continue

        parts = line.split()
        tok = parts[0]

        if min_score > 0:
            if len(parts) < 2:
                continue
            try:
                score = int(parts[1])
            except ValueError:
                continue
            if score < min_score:
                continue

        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            continue

        # Circuit breaker: reject default routes and dangerously broad prefixes
        if net.version == 4 and net.prefixlen < 8:
            raise CircuitBreakerError(f"Rejected overly broad IPv4 prefix: {net}")
        if net.version == 6 and net.prefixlen < 24:
            raise CircuitBreakerError(f"Rejected overly broad IPv6 prefix: {net}")

        norm = str(net)
        if norm in seen:
            continue
        seen.add(norm)
        scope = "ip" if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128) else "cidr"
        entries.append((norm, scope))

    return entries


def validate_feed_delta(
    entries: list[tuple[str, str]],
    prev_count: int,
) -> None:
    """Enforce empty-feed and sudden-spike circuit breaker rules."""
    new_count = len(entries)
    if new_count == 0 and prev_count > 0:
        raise CircuitBreakerError(
            f"Circuit breaker: feed returned 0 entries (previously {prev_count})"
        )
    if prev_count > 1000 and new_count > prev_count * 3:
        raise CircuitBreakerError(
            f"Circuit breaker: feed spiked from {prev_count} to {new_count} entries (>3x)"
        )


def _stream_feed_lines(url: str) -> list[str]:
    resp = requests.get(
        url,
        stream=True,
        timeout=FEED_TIMEOUT_SEC,
        headers={"User-Agent": "sarissa-central/0.1"},
    )
    resp.raise_for_status()

    chunks: list[bytes] = []
    total = 0
    for chunk in resp.iter_content(chunk_size=65536):
        if not chunk:
            continue
        total += len(chunk)
        if total > MAX_FEED_BYTES:
            raise CircuitBreakerError(f"Feed exceeded maximum size ({MAX_FEED_BYTES} bytes)")
        chunks.append(chunk)

    text = b"".join(chunks).decode("utf-8", errors="replace")
    return text.splitlines()


def refresh_blocklist(db, cache, feed_id: str, notifier=None) -> tuple[bool, str]:
    """Fetch, validate, and atomically update a single blocklist feed."""
    row = db.get_sarissa_conn().execute(
        "SELECT id, name, url, min_score, entry_count FROM blocklists WHERE id = ?",
        (feed_id,),
    ).fetchone()
    if row is None:
        return False, "Blocklist not found"

    now = int(time.time())
    try:
        lines = _stream_feed_lines(row["url"])
        entries = parse_feed_lines(lines, min_score=int(row["min_score"]))
        validate_feed_delta(entries, int(row["entry_count"]))
    except Exception as exc:
        err_msg = str(exc)[:500]
        with db.sarissa_tx() as conn:
            conn.execute(
                "UPDATE blocklists SET last_fetched = ?, last_error = ? WHERE id = ?",
                (now, err_msg, feed_id),
            )
        if notifier is not None:
            notifier.notify_feed_error(feed_id, row["name"], err_msg)
        return False, err_msg

    with db.sarissa_tx() as conn:
        conn.execute("DELETE FROM blocklist_entries WHERE blocklist_id = ?", (feed_id,))
        conn.executemany(
            "INSERT INTO blocklist_entries(blocklist_id, target, scope) VALUES (?, ?, ?)",
            [(feed_id, target, scope) for target, scope in entries],
        )
        conn.execute(
            "UPDATE blocklists SET entry_count = ?, last_fetched = ?, last_error = '' WHERE id = ?",
            (len(entries), now, feed_id),
        )

    if notifier is not None:
        notifier.clear_feed_error(feed_id)
    if cache is not None:
        cache.mark_dirty()
    return True, f"Synced {len(entries)} entries"


def sync_cloudflare_ips(db, cache) -> tuple[bool, str]:
    """Fetch Cloudflare IPv4 & IPv6 ranges and upsert as trusted_proxy allowlists."""
    now = int(time.time())
    cidrs: list[str] = []
    try:
        for url in (CF_V4_URL, CF_V6_URL):
            lines = _stream_feed_lines(url)
            parsed = parse_feed_lines(lines, min_score=0)
            cidrs.extend(target for target, _ in parsed)
        if not cidrs:
            raise ValueError("Cloudflare IP list returned empty")
    except Exception as exc:
        return False, str(exc)

    with db.sarissa_tx() as conn:
        for cidr in cidrs:
            conn.execute(
                """
                INSERT INTO allowlists(cidr, kind, note, created_at)
                VALUES (?, 'trusted_proxy', 'Cloudflare Edge (auto-synced)', ?)
                ON CONFLICT(cidr) DO UPDATE SET
                    kind = 'trusted_proxy',
                    note = 'Cloudflare Edge (auto-synced)'
                """,
                (cidr, now),
            )
    db.set_setting("cloudflare_last_synced", str(now))
    if cache is not None:
        cache.mark_dirty()
    return True, f"Synced {len(cidrs)} Cloudflare proxy ranges"
