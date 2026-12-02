"""Blocklist feed ingestor, multi-format parser, GeoIP compiler, impact preview, and Cloudflare sync."""

import csv
import io
import ipaddress
import json
import re
import time
from typing import Any, Iterable

import requests

MAX_FEED_BYTES = 25 * 1024 * 1024  # 25 MB
FEED_TIMEOUT_SEC = 30
CF_V4_URL = "https://www.cloudflare.com/ips-v4/"
CF_V6_URL = "https://www.cloudflare.com/ips-v6/"
CF_AUTO_NOTE = "Cloudflare Edge (auto-synced)"

VALID_FEED_KINDS = {"http", "geo_country", "geo_asn"}
VALID_FEED_FORMATS = {"lines", "csv", "json"}

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_COUNTRY_CODE_RE = re.compile(r"^[A-Z]{2}$")
_ASN_TOKEN_RE = re.compile(r"^(?:AS)?[0-9]{1,10}$")

_CSV_IP_HEADERS = {"ip", "cidr", "network", "prefix", "ipaddress", "ip_address", "address", "target"}
_CSV_SCORE_HEADERS = {"score", "confidence", "abuseconfidencescore", "abuse_confidence_score", "risk", "hits"}
_JSON_IP_KEYS = ("cidr", "ip", "ipAddress", "ip_address", "network", "prefix", "address", "target")
_JSON_SCORE_KEYS = ("score", "abuseConfidenceScore", "abuse_confidence_score", "confidence", "risk", "hits")


class CircuitBreakerError(ValueError):
    """Raised when a feed update violates safety thresholds."""


def parse_auth_header(raw: str) -> dict[str, str]:
    """Parse an optional 'Header-Name: Value' string for authenticated feeds."""
    s = (raw or "").strip()
    if not s:
        return {}
    if "\r" in s or "\n" in s:
        raise ValueError("auth_header must not contain newline characters")
    if ":" not in s:
        raise ValueError("auth_header must use 'Header-Name: Value' format")
    name, val = s.split(":", 1)
    name = name.strip()
    val = val.strip()
    if not name or not _HEADER_NAME_RE.match(name):
        raise ValueError(f"Invalid auth_header name: {name!r}")
    if not val:
        raise ValueError("auth_header value cannot be empty")
    return {name: val}


def _normalize_network_token(tok: str) -> tuple[str, str] | None:
    """Validate and normalize a single IP or CIDR token with broad-prefix protection."""
    tok = tok.strip()
    if not tok:
        return None
    try:
        net = ipaddress.ip_network(tok, strict=False)
    except ValueError:
        return None

    # Circuit breaker: reject default routes and dangerously broad prefixes
    if net.version == 4 and net.prefixlen < 8:
        raise CircuitBreakerError(f"Rejected overly broad IPv4 prefix: {net}")
    if net.version == 6 and net.prefixlen < 24:
        raise CircuitBreakerError(f"Rejected overly broad IPv6 prefix: {net}")

    scope = (
        "ip"
        if (net.version == 4 and net.prefixlen == 32)
        or (net.version == 6 and net.prefixlen == 128)
        else "cidr"
    )
    return (str(net), scope)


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

        normalized = _normalize_network_token(tok)
        if normalized is None:
            continue
        norm, scope = normalized
        if norm in seen:
            continue
        seen.add(norm)
        entries.append((norm, scope))

    return entries


def parse_feed_csv(text: str, min_score: int = 0) -> list[tuple[str, str]]:
    """Parse CSV blocklists (with or without header rows) into deduplicated (cidr, scope) tuples."""
    seen: set[str] = set()
    entries: list[tuple[str, str]] = []
    ip_col = 0
    score_col: int | None = 1
    header_checked = False

    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if not row:
            continue
        first = row[0].strip()
        if not first or first.startswith("#") or first.startswith(";"):
            continue

        if not header_checked:
            header_checked = True
            lower_cols = [c.strip().lower() for c in row]
            if _normalize_network_token(first) is None:
                # Treat as header row if column names are recognized
                found_ip = next(
                    (idx for idx, col in enumerate(lower_cols) if col in _CSV_IP_HEADERS),
                    None,
                )
                found_score = next(
                    (idx for idx, col in enumerate(lower_cols) if col in _CSV_SCORE_HEADERS),
                    None,
                )
                if found_ip is not None:
                    ip_col = found_ip
                    score_col = found_score
                    continue
                # Unrecognized non-IP first row (e.g. generic header) -> skip
                continue

        if ip_col >= len(row):
            continue
        tok = row[ip_col].strip()

        if min_score > 0:
            if score_col is None or score_col >= len(row):
                continue
            try:
                score = int(float(row[score_col].strip()))
            except ValueError:
                continue
            if score < min_score:
                continue

        normalized = _normalize_network_token(tok)
        if normalized is None:
            continue
        norm, scope = normalized
        if norm in seen:
            continue
        seen.add(norm)
        entries.append((norm, scope))

    return entries


def _extract_json_items(text: str) -> list[Any]:
    """Decode either a JSON document (list/object) or NDJSON stream into a list of items."""
    stripped = text.strip()
    if not stripped:
        return []
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            return parsed
        if isinstance(parsed, dict):
            for key in ("data", "items", "entries", "ips", "cidrs", "results"):
                val = parsed.get(key)
                if isinstance(val, list):
                    return val
            return [parsed]
        return []
    except json.JSONDecodeError:
        items: list[Any] = []
        for raw_line in stripped.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return items


def parse_feed_json(text: str, min_score: int = 0) -> list[tuple[str, str]]:
    """Parse JSON or NDJSON threat feeds (Spamhaus DROP JSON, AbuseIPDB JSON, string arrays)."""
    items = _extract_json_items(text)
    seen: set[str] = set()
    entries: list[tuple[str, str]] = []

    for item in items:
        tok = ""
        score_val: int | None = None

        if isinstance(item, str):
            tok = item.strip()
        elif isinstance(item, dict):
            for key in _JSON_IP_KEYS:
                val = item.get(key)
                if isinstance(val, str) and val.strip():
                    tok = val.strip()
                    break
            if not tok:
                continue
            for key in _JSON_SCORE_KEYS:
                if key in item and item[key] is not None:
                    try:
                        score_val = int(float(item[key]))
                    except (TypeError, ValueError):
                        score_val = None
                    break
        else:
            continue

        if min_score > 0:
            if score_val is None or score_val < min_score:
                continue

        normalized = _normalize_network_token(tok)
        if normalized is None:
            continue
        norm, scope = normalized
        if norm in seen:
            continue
        seen.add(norm)
        entries.append((norm, scope))

    return entries


def parse_feed_content(
    text: str,
    *,
    fmt: str = "lines",
    min_score: int = 0,
) -> list[tuple[str, str]]:
    """Dispatch feed parsing by configured format ('lines', 'csv', or 'json')."""
    fmt_clean = (fmt or "lines").strip().lower()
    if fmt_clean == "csv":
        return parse_feed_csv(text, min_score=min_score)
    if fmt_clean == "json":
        return parse_feed_json(text, min_score=min_score)
    return parse_feed_lines(text.splitlines(), min_score=min_score)


def parse_geo_tokens(kind: str, spec: str) -> list[str]:
    """Validate and normalize comma/whitespace-separated country codes or ASNs."""
    raw_tokens = [t.strip().upper() for t in re.split(r"[\s,;]+", spec or "") if t.strip()]
    if not raw_tokens:
        label = "country codes (e.g. RU, KP)" if kind == "geo_country" else "ASN numbers (e.g. AS14061, AS4134)"
        raise ValueError(f"Please specify one or more {label}")

    cleaned: list[str] = []
    seen: set[str] = set()
    for tok in raw_tokens:
        if kind == "geo_country":
            if not _COUNTRY_CODE_RE.match(tok):
                raise ValueError(f"Invalid 2-letter ISO country code: {tok!r}")
            norm = tok
        elif kind == "geo_asn":
            if not _ASN_TOKEN_RE.match(tok):
                raise ValueError(f"Invalid ASN identifier: {tok!r} (expected e.g. AS14061 or 14061)")
            norm = tok if tok.startswith("AS") else f"AS{tok}"
        else:
            raise ValueError(f"Unsupported GeoIP feed kind: {kind!r}")
        if norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    return cleaned


def compile_geo_entries(kind: str, spec: str, geoip) -> list[tuple[str, str]]:
    """Compile IPv4/IPv6 CIDR entries from the local IPtoASN GeoIPIndex."""
    tokens = parse_geo_tokens(kind, spec)
    if geoip is None or not geoip.is_loaded():
        raise ValueError(
            "GeoIP database (IPtoASN) is not loaded yet — wait for initial background download and retry"
        )
    if kind == "geo_country":
        entries = geoip.cidrs_for_countries(tokens)
    else:
        entries = geoip.cidrs_for_asns(tokens)
    if not entries:
        raise ValueError(f"No IP ranges found in GeoIP database for: {', '.join(tokens)}")
    return entries


def validate_feed_delta(
    entries: list[tuple[str, str]],
    prev_count: int,
    *,
    allow_spike: bool = False,
) -> None:
    """Enforce empty-feed and sudden-spike circuit breaker rules."""
    new_count = len(entries)
    if new_count == 0 and prev_count > 0:
        raise CircuitBreakerError(
            f"Circuit breaker: feed returned 0 entries (previously {prev_count})"
        )
    if not allow_spike and prev_count > 1000 and new_count > prev_count * 3:
        raise CircuitBreakerError(
            f"Circuit breaker: feed spiked from {prev_count} to {new_count} entries (>3x)"
        )


def _stream_feed_lines(url: str) -> list[str]:
    resp = requests.get(
        url,
        stream=True,
        timeout=FEED_TIMEOUT_SEC,
        headers={"User-Agent": "fairway-central/0.1"},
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


_DEFAULT_STREAM_FEED_LINES = _stream_feed_lines


def _fetch_feed_raw(
    url: str,
    *,
    etag: str = "",
    last_modified: str = "",
    auth_header: str = "",
    force: bool = False,
) -> tuple[bool, str, str, str]:
    """Fetch feed content with optional ETag/If-Modified-Since and custom auth header.

    Returns (not_modified, text, new_etag, new_last_modified).
    """
    if _stream_feed_lines is not _DEFAULT_STREAM_FEED_LINES:
        lines = _stream_feed_lines(url)
        return (False, "\n".join(lines), "", "")

    headers = {"User-Agent": "fairway-central/0.1"}
    if auth_header:
        headers.update(parse_auth_header(auth_header))
    if not force:
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified

    resp = requests.get(
        url,
        stream=True,
        timeout=FEED_TIMEOUT_SEC,
        headers=headers,
    )
    if resp.status_code == 304:
        return (
            True,
            "",
            resp.headers.get("ETag", etag) or etag,
            resp.headers.get("Last-Modified", last_modified) or last_modified,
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
    new_etag = resp.headers.get("ETag", "") or ""
    new_lm = resp.headers.get("Last-Modified", "") or ""
    return (False, text, new_etag, new_lm)


def refresh_blocklist(
    db,
    cache,
    feed_id: str,
    notifier=None,
    geoip=None,
    force: bool = False,
) -> tuple[bool, str]:
    """Fetch/compile, validate, and atomically update a single blocklist feed."""
    row = db.get_fairway_conn().execute(
        """
        SELECT id, name, kind, url, format, auth_header, min_score,
               entry_count, etag, last_modified
        FROM blocklists WHERE id = ?
        """,
        (feed_id,),
    ).fetchone()
    if row is None:
        return False, "Blocklist not found"

    now = int(time.time())
    kind = (row["kind"] or "http").strip().lower()
    fmt = (row["format"] or "lines").strip().lower()
    prev_count = int(row["entry_count"])
    new_etag = row["etag"] or ""
    new_lm = row["last_modified"] or ""

    try:
        if kind in ("geo_country", "geo_asn"):
            entries = compile_geo_entries(kind, row["url"], geoip)
        else:
            not_modified, text, new_etag, new_lm = _fetch_feed_raw(
                row["url"],
                etag=row["etag"] or "",
                last_modified=row["last_modified"] or "",
                auth_header=row["auth_header"] or "",
                force=force,
            )
            if not_modified:
                with db.fairway_tx() as conn:
                    conn.execute(
                        """
                        UPDATE blocklists
                        SET last_fetched = ?, last_error = '', etag = ?, last_modified = ?
                        WHERE id = ?
                        """,
                        (now, new_etag, new_lm, feed_id),
                    )
                if notifier is not None:
                    notifier.clear_feed_error(feed_id)
                return True, f"Not modified (304) — {prev_count:,} entries unchanged"

            entries = parse_feed_content(text, fmt=fmt, min_score=int(row["min_score"]))

        validate_feed_delta(entries, prev_count, allow_spike=force)
    except Exception as exc:
        err_msg = str(exc)[:500]
        with db.fairway_tx() as conn:
            conn.execute(
                "UPDATE blocklists SET last_fetched = ?, last_error = ? WHERE id = ?",
                (now, err_msg, feed_id),
            )
        if notifier is not None:
            notifier.notify_feed_error(feed_id, row["name"], err_msg)
        return False, err_msg

    with db.fairway_tx() as conn:
        conn.execute("DELETE FROM blocklist_entries WHERE blocklist_id = ?", (feed_id,))
        conn.executemany(
            "INSERT INTO blocklist_entries(blocklist_id, target, scope) VALUES (?, ?, ?)",
            [(feed_id, target, scope) for target, scope in entries],
        )
        conn.execute(
            """
            UPDATE blocklists
            SET entry_count = ?, last_fetched = ?, last_error = '', etag = ?, last_modified = ?
            WHERE id = ?
            """,
            (len(entries), now, new_etag, new_lm, feed_id),
        )

    if notifier is not None:
        notifier.clear_feed_error(feed_id)
    if cache is not None:
        cache.mark_blocklists_dirty()
    return True, f"Synced {len(entries):,} entries"


def _build_entry_matcher(
    entries: list[tuple[str, str]],
) -> tuple[dict[str, str], list[tuple[int, int, str]], list[tuple[int, int, str]]]:
    """Build fast exact-IP dict + integer-range v4/v6 CIDR lists for impact checks."""
    exact_map: dict[str, str] = {}
    v4_ranges: list[tuple[int, int, str]] = []
    v6_ranges: list[tuple[int, int, str]] = []
    for target, scope in entries:
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            continue
        if scope == "ip":
            exact_map[str(net.network_address)] = target
        elif net.version == 4:
            v4_ranges.append((int(net.network_address), int(net.broadcast_address), target))
        else:
            v6_ranges.append((int(net.network_address), int(net.broadcast_address), target))
    return exact_map, v4_ranges, v6_ranges


def _match_ip_in_matcher(
    ip_str: str,
    exact_map: dict[str, str],
    v4_ranges: list[tuple[int, int, str]],
    v6_ranges: list[tuple[int, int, str]],
) -> str | None:
    if ip_str in exact_map:
        return exact_map[ip_str]
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
        if str(addr) in exact_map:
            return exact_map[str(addr)]
    ip_int = int(addr)
    ranges = v4_ranges if addr.version == 4 else v6_ranges
    for start, end, cidr in ranges:
        if start <= ip_int <= end:
            return cidr
    return None


def preview_feed_impact(
    db,
    cache,
    *,
    kind: str,
    url: str,
    fmt: str = "lines",
    min_score: int = 0,
    auth_header: str = "",
    geoip=None,
) -> dict[str, Any]:
    """Fetch/compile a candidate feed without saving and compare against last-24h client IPs."""
    kind_clean = (kind or "http").strip().lower()
    fmt_clean = (fmt or "lines").strip().lower()
    if kind_clean not in VALID_FEED_KINDS:
        return {"ok": False, "error": f"Unsupported feed kind: {kind_clean}"}
    if fmt_clean not in VALID_FEED_FORMATS:
        return {"ok": False, "error": f"Unsupported feed format: {fmt_clean}"}

    try:
        if kind_clean in ("geo_country", "geo_asn"):
            entries = compile_geo_entries(kind_clean, url, geoip)
        else:
            if not url.strip().startswith(("http://", "https://")):
                return {"ok": False, "error": "URL must start with http:// or https://"}
            _, text, _, _ = _fetch_feed_raw(url.strip(), auth_header=auth_header, force=True)
            entries = parse_feed_content(text, fmt=fmt_clean, min_score=min_score)
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:500]}

    exact_map, v4_ranges, v6_ranges = _build_entry_matcher(entries)
    since = int(time.time()) - 86400
    recent_rows = db.get_logs_conn().execute(
        """
        SELECT ip, COUNT(*) AS hits
        FROM access_logs
        WHERE ts >= ?
        GROUP BY ip
        ORDER BY hits DESC
        LIMIT 5000
        """,
        (since,),
    ).fetchall()

    would_block_ips = 0
    would_block_requests = 0
    allowlisted_exempt_ips = 0
    matched_samples: list[dict[str, Any]] = []

    for r in recent_rows:
        ip_str = r["ip"]
        cidr = _match_ip_in_matcher(ip_str, exact_map, v4_ranges, v6_ranges)
        if cidr is None:
            continue
        is_allowed = bool(cache is not None and cache.is_allowlisted(ip_str))
        hits = int(r["hits"])
        if is_allowed:
            allowlisted_exempt_ips += 1
        else:
            would_block_ips += 1
            would_block_requests += hits
        if len(matched_samples) < 10:
            matched_samples.append(
                {
                    "ip": ip_str,
                    "cidr": cidr,
                    "hits": hits,
                    "allowlisted": is_allowed,
                }
            )

    return {
        "ok": True,
        "entry_count": len(entries),
        "sample_entries": [t for t, _ in entries[:5]],
        "recent_ips_checked": len(recent_rows),
        "would_block_ips": would_block_ips,
        "would_block_requests": would_block_requests,
        "allowlisted_exempt_ips": allowlisted_exempt_ips,
        "matched_samples": matched_samples,
    }


def lookup_ip_in_blocklists(db, cache, ip_str: str) -> dict[str, Any]:
    """Perform true CIDR containment lookup of an IP across all blocklists, allowlists, and decisions."""
    raw = (ip_str or "").strip()
    addr = ipaddress.ip_address(raw)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    norm_ip = str(addr)
    host_cidr = f"{norm_ip}/32" if addr.version == 4 else f"{norm_ip}/128"
    ip_int = int(addr)

    conn = db.get_fairway_conn()
    matches: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()

    # 1. Exact host matches (fast indexed lookup on target)
    exact_rows = conn.execute(
        """
        SELECT e.blocklist_id, e.target, e.scope, b.name AS feed_name, b.enabled
        FROM blocklist_entries e
        JOIN blocklists b ON b.id = e.blocklist_id
        WHERE e.target IN (?, ?)
        ORDER BY b.enabled DESC, b.name ASC
        """,
        (norm_ip, host_cidr),
    ).fetchall()
    for r in exact_rows:
        key = (r["blocklist_id"], r["target"])
        if key not in seen_pairs:
            seen_pairs.add(key)
            matches.append(
                {
                    "feed_id": r["blocklist_id"],
                    "feed_name": r["feed_name"],
                    "enabled": bool(r["enabled"]),
                    "target": r["target"],
                    "scope": r["scope"],
                }
            )

    # 2. CIDR containment matches across all CIDR rows
    cidr_rows = conn.execute(
        """
        SELECT e.blocklist_id, e.target, e.scope, b.name AS feed_name, b.enabled
        FROM blocklist_entries e
        JOIN blocklists b ON b.id = e.blocklist_id
        WHERE e.scope = 'cidr'
        ORDER BY b.enabled DESC, b.name ASC
        """
    ).fetchall()
    for r in cidr_rows:
        try:
            net = ipaddress.ip_network(r["target"], strict=False)
        except ValueError:
            continue
        if net.version != addr.version:
            continue
        if int(net.network_address) <= ip_int <= int(net.broadcast_address):
            key = (r["blocklist_id"], r["target"])
            if key not in seen_pairs:
                seen_pairs.add(key)
                matches.append(
                    {
                        "feed_id": r["blocklist_id"],
                        "feed_name": r["feed_name"],
                        "enabled": bool(r["enabled"]),
                        "target": r["target"],
                        "scope": r["scope"],
                    }
                )

    # 3. Check allowlists
    allowlist_matches: list[dict[str, Any]] = []
    for r in conn.execute("SELECT cidr, kind, note FROM allowlists").fetchall():
        try:
            net = ipaddress.ip_network(r["cidr"], strict=False)
        except ValueError:
            continue
        if net.version == addr.version and int(net.network_address) <= ip_int <= int(net.broadcast_address):
            allowlist_matches.append(
                {"cidr": r["cidr"], "kind": r["kind"], "note": r["note"]}
            )

    # 4. Check active decisions
    now = int(time.time())
    decision_matches: list[dict[str, Any]] = []
    for r in conn.execute(
        """
        SELECT id, target, scope, action, reason, source, expires_at
        FROM decisions
        WHERE expires_at = 0 OR expires_at > ?
        """,
        (now,),
    ).fetchall():
        try:
            net = ipaddress.ip_network(r["target"], strict=False)
        except ValueError:
            continue
        if net.version == addr.version and int(net.network_address) <= ip_int <= int(net.broadcast_address):
            decision_matches.append(
                {
                    "id": r["id"],
                    "target": r["target"],
                    "action": r["action"],
                    "reason": r["reason"],
                    "source": r["source"],
                    "expires_at": int(r["expires_at"]),
                }
            )

    enabled_matches = [m for m in matches if m["enabled"]]
    allowlisted = bool(cache is not None and cache.is_allowlisted(norm_ip)) or any(
        a["kind"] == "allow" for a in allowlist_matches
    )

    return {
        "ip": norm_ip,
        "matches": matches,
        "enabled_match_count": len(enabled_matches),
        "allowlisted": allowlisted,
        "allowlist_matches": allowlist_matches,
        "decision_matches": decision_matches,
    }


def compute_feed_hits_24h(db) -> dict[str, int]:
    """Attribute 24h blocked requests (without a URL rule_id) back to matching enabled blocklist feeds."""
    since = int(time.time()) - 86400
    blocked_rows = db.get_logs_conn().execute(
        """
        SELECT ip, COUNT(*) AS hits
        FROM access_logs
        WHERE ts >= ? AND action = 'blocked' AND rule_id = ''
        GROUP BY ip
        LIMIT 5000
        """,
        (since,),
    ).fetchall()
    if not blocked_rows:
        return {}

    entry_rows = db.get_fairway_conn().execute(
        """
        SELECT e.blocklist_id, e.target, e.scope
        FROM blocklist_entries e
        JOIN blocklists b ON b.id = e.blocklist_id
        WHERE b.enabled = 1
        """
    ).fetchall()
    if not entry_rows:
        return {}

    exact_map: dict[str, list[str]] = {}
    v4_ranges: list[tuple[int, int, str]] = []
    v6_ranges: list[tuple[int, int, str]] = []
    for r in entry_rows:
        feed_id = r["blocklist_id"]
        try:
            net = ipaddress.ip_network(r["target"], strict=False)
        except ValueError:
            continue
        if r["scope"] == "ip":
            exact_map.setdefault(str(net.network_address), []).append(feed_id)
        elif net.version == 4:
            v4_ranges.append((int(net.network_address), int(net.broadcast_address), feed_id))
        else:
            v6_ranges.append((int(net.network_address), int(net.broadcast_address), feed_id))

    hits_by_feed: dict[str, int] = {}
    for br in blocked_rows:
        ip_str = br["ip"]
        cnt = int(br["hits"])
        matched_feeds: set[str] = set()
        if ip_str in exact_map:
            matched_feeds.update(exact_map[ip_str])
        try:
            addr = ipaddress.ip_address(ip_str)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
                if str(addr) in exact_map:
                    matched_feeds.update(exact_map[str(addr)])
            ip_int = int(addr)
            ranges = v4_ranges if addr.version == 4 else v6_ranges
            for start, end, feed_id in ranges:
                if start <= ip_int <= end:
                    matched_feeds.add(feed_id)
        except ValueError:
            pass

        for feed_id in matched_feeds:
            hits_by_feed[feed_id] = hits_by_feed.get(feed_id, 0) + cnt

    return hits_by_feed


def sync_cloudflare_ips(db, cache) -> tuple[bool, str]:
    """Fetch Cloudflare IPv4 & IPv6 ranges and sync as trusted_proxy allowlists."""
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

    fresh_set = set(cidrs)
    with db.fairway_tx() as conn:
        existing_cf = conn.execute(
            """
            SELECT id, cidr FROM allowlists
            WHERE kind = 'trusted_proxy' AND note = ?
            """,
            (CF_AUTO_NOTE,),
        ).fetchall()
        stale_ids = [r["id"] for r in existing_cf if r["cidr"] not in fresh_set]
        if stale_ids:
            conn.executemany(
                "DELETE FROM allowlists WHERE id = ?",
                [(sid,) for sid in stale_ids],
            )
        for cidr in cidrs:
            conn.execute(
                """
                INSERT INTO allowlists(cidr, kind, note, created_at)
                VALUES (?, 'trusted_proxy', ?, ?)
                ON CONFLICT(cidr) DO UPDATE SET
                    kind = 'trusted_proxy',
                    note = excluded.note
                """,
                (cidr, CF_AUTO_NOTE, now),
            )
    db.set_setting("cloudflare_last_synced", str(now))
    if cache is not None:
        cache.mark_allowlists_dirty()
    return True, f"Synced {len(cidrs)} Cloudflare proxy ranges"
