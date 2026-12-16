"""Blocklist feed ingestor, multi-format parser, GeoIP compiler, impact preview, and Cloudflare sync."""

import csv
import io
import ipaddress
import json
import re
import socket
import time
from typing import Any, Iterable
import urllib.parse

from flask import current_app, has_app_context
import requests
from requests.adapters import HTTPAdapter
from sqlalchemy import delete, func, insert, or_, select, update
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.poolmanager import PoolManager
from urllib3.util import connection as urllib3_connection

_ORIG_REQUESTS_GET = requests.get

from .cache import (
    BlocklistCIDRIndex,
    CF_AUTO_NOTE,
    normalize_target_engines,
    target_matches_surface,
)
from .config import allow_private_feeds_enabled
from .models import (
    AccessLog,
    Allowlist,
    Blocklist,
    BlocklistEntry,
    Decision,
    SecurityEvent,
)

MAX_FEED_BYTES = 25 * 1024 * 1024  # 25 MB
FEED_TIMEOUT_SEC = 30
MAX_FEED_REDIRECTS = 5
FEED_HITS_CACHE_TTL_SEC = 30
CF_V4_URL = "https://www.cloudflare.com/ips-v4/"
CF_V6_URL = "https://www.cloudflare.com/ips-v6/"

VALID_FEED_KINDS = {"http", "geo_country", "geo_asn"}
VALID_FEED_FORMATS = {"lines", "csv", "json"}

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_COUNTRY_CODE_RE = re.compile(r"^[A-Z]{2}$")
_ASN_TOKEN_RE = re.compile(r"^(?:AS)?[0-9]{1,10}$")

_BLOCKED_AUTH_HEADER_EXACT = {
    "host",
    "cookie",
    "x-real-ip",
    "forwarded",
    "proxy-authorization",
}
_BLOCKED_AUTH_HEADER_PREFIXES = (
    "x-forwarded-",
    "x-auth-request-",
)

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
    lower_name = name.lower()
    if lower_name in _BLOCKED_AUTH_HEADER_EXACT or lower_name.startswith(
        _BLOCKED_AUTH_HEADER_PREFIXES
    ):
        raise ValueError(f"Disallowed auth_header name: {name!r}")
    if not val:
        raise ValueError("auth_header value cannot be empty")
    return {name: val}


def _is_disallowed_feed_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (
        not addr.is_global
        or addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _url_origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def resolve_and_validate_feed_url(
    url: str, *, allow_private: bool | None = None
) -> tuple[str, list[str]]:
    """Validate feed URL scheme, host, and resolved IP addresses against SSRF targets.

    Returns ``(normalized_url, validated_ips)`` so callers can pin outbound TCP sockets
    to the verified IP(s) and defeat DNS-rebinding (TOCTOU) attacks.
    """
    s = (url or "").strip()
    parsed = urllib.parse.urlparse(s)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("Feed URL must start with http:// or https://")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Feed URL must include a valid hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Feed URL has an invalid port") from exc
    if port is None:
        port = 443 if scheme == "https" else 80

    private_ok = allow_private_feeds_enabled() if allow_private is None else bool(allow_private)

    # Check literal IP address first (no DNS needed)
    try:
        literal_ip = ipaddress.ip_address(hostname.split("%", 1)[0])
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not private_ok and _is_disallowed_feed_ip(literal_ip):
            raise ValueError(
                f"Feed URL target {hostname!r} is a disallowed non-public IP address ({literal_ip})"
            )
        return s, [str(literal_ip)]

    try:
        addrinfo = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Could not resolve feed host {hostname!r}: {exc}") from exc

    if not addrinfo:
        raise ValueError(f"Could not resolve feed host {hostname!r}")

    resolved_ips: list[str] = []
    for _, _, _, _, sockaddr in addrinfo:
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if not private_ok and _is_disallowed_feed_ip(addr):
            raise ValueError(
                f"Feed URL host {hostname!r} resolves to disallowed non-public IP ({addr})"
            )
        ip_str = str(addr)
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise ValueError(f"Could not resolve feed host {hostname!r}")

    return s, resolved_ips


def validate_feed_url(url: str, *, allow_private: bool | None = None) -> str:
    """Validate feed URL scheme, host, and resolved IP addresses against SSRF targets."""
    normalized, _ = resolve_and_validate_feed_url(url, allow_private=allow_private)
    return normalized


def _make_pinned_http_adapter(pinned_ips: list[str]) -> HTTPAdapter:
    """Build a thread-safe HTTPAdapter that connects only to pre-validated IPs while preserving TLS SNI & Host."""
    ips = tuple(pinned_ips)

    def _connect_pinned(conn: HTTPConnection) -> socket.socket:
        last_err: OSError | None = None
        for ip_str in ips:
            try:
                return urllib3_connection.create_connection(
                    (ip_str, conn.port),
                    conn.timeout,
                    source_address=conn.source_address,
                    socket_options=conn.socket_options,
                )
            except OSError as exc:
                last_err = exc
        raise last_err or OSError(f"Failed to connect to pinned IP(s) for {conn.host}")

    class _PinnedHTTPConnection(HTTPConnection):
        def _new_conn(self) -> socket.socket:
            return _connect_pinned(self)

    class _PinnedHTTPSConnection(HTTPSConnection):
        def _new_conn(self) -> socket.socket:
            return _connect_pinned(self)

    class _PinnedAdapter(HTTPAdapter):
        def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
            self.poolmanager = PoolManager(
                num_pools=connections,
                maxsize=maxsize,
                block=block,
                **pool_kwargs,
            )
            self.poolmanager.pool_classes_by_scheme = {
                "http": type(
                    "_PinnedHTTPPool",
                    (self.poolmanager.pool_classes_by_scheme["http"],),
                    {"ConnectionCls": _PinnedHTTPConnection},
                ),
                "https": type(
                    "_PinnedHTTPSPool",
                    (self.poolmanager.pool_classes_by_scheme["https"],),
                    {"ConnectionCls": _PinnedHTTPSConnection},
                ),
            }

    return _PinnedAdapter(max_retries=0)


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
            "GeoIP database (IPtoASN) is not loaded yet. Wait for the initial background download and retry."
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


def _fetch_stream_validated(
    url: str,
    *,
    headers: dict[str, str],
    auth_header_names: set[str] | None = None,
    allow_304: bool = False,
    etag: str = "",
    last_modified: str = "",
) -> tuple[bool, bytes, str, str]:
    """Fetch a feed over HTTP(S) with per-hop SSRF validation, bounded redirects, and socket cleanup."""
    current_url = url.strip()
    initial_origin = _url_origin(current_url)
    req_headers = dict(headers)
    auth_names = set(auth_header_names or ())

    for hop in range(MAX_FEED_REDIRECTS + 1):
        current_url, pinned_ips = resolve_and_validate_feed_url(current_url)
        if requests.get is _ORIG_REQUESTS_GET:
            session = requests.Session()
            session.trust_env = False
            adapter = _make_pinned_http_adapter(pinned_ips)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            resp_cm = session.get(
                current_url,
                stream=True,
                timeout=FEED_TIMEOUT_SEC,
                headers=req_headers,
                allow_redirects=False,
            )
        else:
            session = None
            resp_cm = requests.get(
                current_url,
                stream=True,
                timeout=FEED_TIMEOUT_SEC,
                headers=req_headers,
                allow_redirects=False,
            )
        try:
            with resp_cm as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = (resp.headers.get("Location") or "").strip()
                    if not location:
                        raise ValueError(
                            f"Redirect response ({resp.status_code}) missing Location header"
                        )
                    if hop >= MAX_FEED_REDIRECTS:
                        raise ValueError(f"Too many redirects (max {MAX_FEED_REDIRECTS})")
                    next_url = urllib.parse.urljoin(current_url, location)
                    if auth_names and _url_origin(next_url) != initial_origin:
                        for name in auth_names:
                            req_headers.pop(name, None)
                    current_url = next_url
                    continue

                if allow_304 and resp.status_code == 304:
                    return (
                        True,
                        b"",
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
                        raise CircuitBreakerError(
                            f"Feed exceeded maximum size ({MAX_FEED_BYTES} bytes)"
                        )
                    chunks.append(chunk)

                new_etag = resp.headers.get("ETag", "") or ""
                new_lm = resp.headers.get("Last-Modified", "") or ""
                return (False, b"".join(chunks), new_etag, new_lm)
        finally:
            if session is not None:
                session.close()

    raise ValueError(f"Too many redirects (max {MAX_FEED_REDIRECTS})")


def _stream_feed_lines(url: str) -> list[str]:
    _, raw, _, _ = _fetch_stream_validated(
        url,
        headers={"User-Agent": "fairway-central/0.1"},
    )
    text = raw.decode("utf-8", errors="replace")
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
    auth_names: set[str] = set()
    if auth_header:
        parsed_auth = parse_auth_header(auth_header)
        headers.update(parsed_auth)
        auth_names.update(parsed_auth.keys())
    if not force:
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified

    not_modified, raw, new_etag, new_lm = _fetch_stream_validated(
        url,
        headers=headers,
        auth_header_names=auth_names,
        allow_304=True,
        etag=etag,
        last_modified=last_modified,
    )
    if not_modified:
        return (True, "", new_etag, new_lm)
    return (False, raw.decode("utf-8", errors="replace"), new_etag, new_lm)


def refresh_blocklist(
    db,
    cache,
    feed_id: str,
    notifier=None,
    geoip=None,
    force: bool = False,
) -> tuple[bool, str]:
    """Fetch/compile, validate, and atomically update a single blocklist feed."""
    with db.fairway_session() as session:
        bl = session.get(Blocklist, feed_id)
    if bl is None:
        return False, "Blocklist not found"

    now = int(time.time())
    kind = (bl.kind or "http").strip().lower()
    fmt = (bl.format or "lines").strip().lower()
    prev_count = int(bl.entry_count)
    new_etag = bl.etag or ""
    new_lm = bl.last_modified or ""

    try:
        if kind in ("geo_country", "geo_asn"):
            entries = compile_geo_entries(kind, bl.url, geoip)
        else:
            not_modified, text_body, new_etag, new_lm = _fetch_feed_raw(
                bl.url,
                etag=bl.etag or "",
                last_modified=bl.last_modified or "",
                auth_header=bl.auth_header or "",
                force=force,
            )
            if not_modified:
                with db.fairway_tx() as session:
                    session.execute(
                        update(Blocklist)
                        .where(Blocklist.id == feed_id)
                        .values(
                            last_fetched=now,
                            last_error="",
                            etag=new_etag,
                            last_modified=new_lm,
                        )
                    )
                if notifier is not None:
                    notifier.clear_feed_error(feed_id)
                return True, f"Not modified (304): {prev_count:,} entries unchanged"

            entries = parse_feed_content(text_body, fmt=fmt, min_score=int(bl.min_score))

        validate_feed_delta(entries, prev_count, allow_spike=force)
    except Exception as exc:
        err_msg = str(exc)[:500]
        with db.fairway_tx() as session:
            session.execute(
                update(Blocklist)
                .where(Blocklist.id == feed_id)
                .values(last_fetched=now, last_error=err_msg)
            )
        if notifier is not None:
            notifier.notify_feed_error(feed_id, bl.name, err_msg)
        return False, err_msg

    with db.fairway_tx() as session:
        session.execute(delete(BlocklistEntry).where(BlocklistEntry.blocklist_id == feed_id))
        if entries:
            payload = [
                {"blocklist_id": feed_id, "target": target, "scope": scope}
                for target, scope in entries
            ]
            for i in range(0, len(payload), 5000):
                session.execute(insert(BlocklistEntry), payload[i : i + 5000])
        session.execute(
            update(Blocklist)
            .where(Blocklist.id == feed_id)
            .values(
                entry_count=len(entries),
                last_fetched=now,
                last_error="",
                etag=new_etag,
                last_modified=new_lm,
            )
        )

    if notifier is not None:
        notifier.clear_feed_error(feed_id)
    if cache is not None:
        cache.mark_blocklists_dirty()
    return True, f"Synced {len(entries):,} entries"


def _build_entry_matcher(entries: list[tuple[str, str]]) -> BlocklistCIDRIndex:
    """Build O(P log N) bisect CIDR index for impact preview checks."""
    rows = [
        {"blocklist_id": "", "target": target, "scope": scope}
        for target, scope in entries
    ]
    return BlocklistCIDRIndex.from_rows(rows)


def _match_ip_in_matcher(ip_str: str, matcher: BlocklistCIDRIndex) -> str | None:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    hits = matcher.lookup(addr)
    return hits[0][1] if hits else None


def preview_feed_impact(
    db,
    cache,
    *,
    kind: str,
    url: str,
    fmt: str = "lines",
    min_score: int = 0,
    auth_header: str = "",
    action: str = "ban",
    target_engines: list[str] | tuple[str, ...] | str | None = None,
    geoip=None,
) -> dict[str, Any]:
    """Fetch/compile a candidate feed without saving and compare against last-24h Web & Host IPs."""
    kind_clean = (kind or "http").strip().lower()
    fmt_clean = (fmt or "lines").strip().lower()
    action_clean = (action or "ban").strip().lower()
    if action_clean not in ("ban", "challenge"):
        action_clean = "ban"
    eff_targets = ("http",) if action_clean == "challenge" else normalize_target_engines(target_engines)
    if kind_clean not in VALID_FEED_KINDS:
        return {"ok": False, "error": f"Unsupported feed kind: {kind_clean}"}
    if fmt_clean not in VALID_FEED_FORMATS:
        return {"ok": False, "error": f"Unsupported feed format: {fmt_clean}"}

    try:
        if kind_clean in ("geo_country", "geo_asn"):
            entries = compile_geo_entries(kind_clean, url, geoip)
        else:
            url_clean = url.strip()
            if not url_clean.startswith(("http://", "https://")):
                return {"ok": False, "error": "URL must start with http:// or https://"}
            if _stream_feed_lines is _DEFAULT_STREAM_FEED_LINES:
                validate_feed_url(url_clean)
            _, text, _, _ = _fetch_feed_raw(url_clean, auth_header=auth_header, force=True)
            entries = parse_feed_content(text, fmt=fmt_clean, min_score=min_score)
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:500]}

    matcher = _build_entry_matcher(entries)
    since = int(time.time()) - 86400
    hits_col = func.count().label("hits")

    applies_http = target_matches_surface(eff_targets, "http")
    applies_host = action_clean == "ban" and target_matches_surface(eff_targets, "host")

    web_rows = []
    host_rows = []
    with db.logs_session() as session:
        if applies_http:
            web_rows = session.execute(
                select(AccessLog.ip, hits_col)
                .where(AccessLog.ts >= since)
                .group_by(AccessLog.ip)
                .order_by(hits_col.desc())
                .limit(5000)
            ).mappings().all()
        if applies_host:
            host_rows = session.execute(
                select(SecurityEvent.ip, hits_col)
                .where(SecurityEvent.ts >= since)
                .group_by(SecurityEvent.ip)
                .order_by(hits_col.desc())
                .limit(5000)
            ).mappings().all()

    web_would_block_ips = 0
    web_would_block_requests = 0
    host_would_block_ips = 0
    host_would_block_events = 0
    allowlisted_exempt_ips = 0
    seen_affected_ips: set[str] = set()
    seen_allowlisted_ips: set[str] = set()
    matched_samples: list[dict[str, Any]] = []

    for r in web_rows:
        ip_str = r["ip"]
        cidr = _match_ip_in_matcher(ip_str, matcher)
        if cidr is None:
            continue
        is_allowed = bool(cache is not None and cache.is_allowlisted(ip_str, include_trusted_proxies=True))
        hits = int(r["hits"])
        if is_allowed:
            if ip_str not in seen_allowlisted_ips:
                seen_allowlisted_ips.add(ip_str)
                allowlisted_exempt_ips += 1
        else:
            web_would_block_ips += 1
            web_would_block_requests += hits
            seen_affected_ips.add(ip_str)
        if len(matched_samples) < 10:
            matched_samples.append(
                {
                    "ip": ip_str,
                    "cidr": cidr,
                    "hits": hits,
                    "surface": "http",
                    "allowlisted": is_allowed,
                }
            )

    for r in host_rows:
        ip_str = r["ip"]
        cidr = _match_ip_in_matcher(ip_str, matcher)
        if cidr is None:
            continue
        is_allowed = bool(cache is not None and cache.is_allowlisted(ip_str, include_trusted_proxies=False))
        hits = int(r["hits"])
        if is_allowed:
            if ip_str not in seen_allowlisted_ips:
                seen_allowlisted_ips.add(ip_str)
                allowlisted_exempt_ips += 1
        else:
            host_would_block_ips += 1
            host_would_block_events += hits
            seen_affected_ips.add(ip_str)
        if len(matched_samples) < 10:
            matched_samples.append(
                {
                    "ip": ip_str,
                    "cidr": cidr,
                    "hits": hits,
                    "surface": "host",
                    "allowlisted": is_allowed,
                }
            )

    return {
        "ok": True,
        "entry_count": len(entries),
        "sample_entries": [t for t, _ in entries[:5]],
        "recent_ips_checked": len(web_rows) + len(host_rows),
        "would_block_ips": len(seen_affected_ips),
        "would_block_requests": web_would_block_requests + host_would_block_events,
        "web_would_block_ips": web_would_block_ips,
        "web_would_block_requests": web_would_block_requests,
        "host_would_block_ips": host_would_block_ips,
        "host_would_block_events": host_would_block_events,
        "target_engines": list(eff_targets),
        "allowlisted_exempt_ips": allowlisted_exempt_ips,
        "matched_samples": matched_samples,
    }


def _get_cidr_index(db, cache) -> BlocklistCIDRIndex:
    if cache is not None and hasattr(cache, "get_blocklist_cidr_index"):
        return cache.get_blocklist_cidr_index()
    with db.fairway_session() as session:
        rows = session.execute(
            select(BlocklistEntry.blocklist_id, BlocklistEntry.target, BlocklistEntry.scope)
        ).mappings().all()
    return BlocklistCIDRIndex.from_rows(rows)


def lookup_ip_in_blocklists(db, cache, ip_str: str) -> dict[str, Any]:
    """Perform true CIDR containment lookup of an IP across all blocklists, allowlists, and decisions."""
    raw = (ip_str or "").strip()
    addr = ipaddress.ip_address(raw)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    norm_ip = str(addr)
    ip_int = int(addr)

    now = int(time.time())
    with db.fairway_session() as session:
        feed_meta = {
            r["id"]: (
                r["name"],
                bool(r["enabled"]),
                (r["action"] or "ban"),
                normalize_target_engines(r["target_engines_json"]),
            )
            for r in session.execute(
                select(
                    Blocklist.id,
                    Blocklist.name,
                    Blocklist.enabled,
                    Blocklist.action,
                    Blocklist.target_engines_json,
                )
            ).mappings().all()
        }
        allow_rows = session.execute(
            select(Allowlist.cidr, Allowlist.kind, Allowlist.note)
        ).mappings().all()
        dec_rows = session.execute(
            select(
                Decision.id,
                Decision.target,
                Decision.scope,
                Decision.action,
                Decision.target_engines_json,
                Decision.reason,
                Decision.source,
                Decision.expires_at,
            ).where(or_(Decision.expires_at == 0, Decision.expires_at > now))
        ).mappings().all()

    cidr_index = _get_cidr_index(db, cache)
    matches: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for feed_id, target, scope in cidr_index.lookup(addr):
        meta = feed_meta.get(feed_id)
        if meta is None:
            continue
        key = (feed_id, target)
        if key in seen_pairs:
            continue
        seen_pairs.add(key)
        feed_name, enabled, feed_action, feed_targets = meta
        eff_targets = feed_targets
        matches.append(
            {
                "feed_id": feed_id,
                "feed_name": feed_name,
                "enabled": enabled,
                "action": feed_action,
                "target_engines": list(eff_targets),
                "target_tags": list(eff_targets),
                "target": target,
                "scope": scope,
            }
        )
    matches.sort(key=lambda m: (not m["enabled"], m["feed_name"], m["target"]))

    # Check allowlists
    allowlist_matches: list[dict[str, Any]] = []
    for r in allow_rows:
        try:
            net = ipaddress.ip_network(r["cidr"], strict=False)
        except ValueError:
            continue
        if net.version == addr.version and int(net.network_address) <= ip_int <= int(net.broadcast_address):
            allowlist_matches.append(
                {"cidr": r["cidr"], "kind": r["kind"], "note": r["note"]}
            )

    # Check active decisions
    decision_matches: list[dict[str, Any]] = []
    for r in dec_rows:
        try:
            net = ipaddress.ip_network(r["target"], strict=False)
        except ValueError:
            continue
        if net.version == addr.version and int(net.network_address) <= ip_int <= int(net.broadcast_address):
            dec_action = r["action"] or "ban"
            dec_targets = normalize_target_engines(r["target_engines_json"])
            decision_matches.append(
                {
                    "id": r["id"],
                    "target": r["target"],
                    "action": dec_action,
                    "target_engines": list(dec_targets),
                    "target_tags": list(dec_targets),
                    "reason": r["reason"],
                    "source": r["source"],
                    "expires_at": int(r["expires_at"]),
                }
            )

    enabled_matches = [m for m in matches if m["enabled"]]
    allowlisted_http = bool(
        cache is not None and cache.is_allowlisted(norm_ip, include_trusted_proxies=True)
    ) or bool(allowlist_matches)
    allowlisted_host = bool(
        cache is not None and cache.is_allowlisted(norm_ip, include_trusted_proxies=False)
    ) or any(a["kind"] == "allow" for a in allowlist_matches)

    http_verdict = "allow"
    if not allowlisted_http:
        has_http_ban = any(
            d["action"] == "ban" and target_matches_surface(d["target_engines"], "http")
            for d in decision_matches
        ) or any(
            m["action"] == "ban" and target_matches_surface(m["target_engines"], "http")
            for m in enabled_matches
        )
        has_http_chal = any(
            d["action"] == "challenge" for d in decision_matches
        ) or any(m["action"] == "challenge" for m in enabled_matches)
        if has_http_ban:
            http_verdict = "ban"
        elif has_http_chal:
            http_verdict = "challenge"

    host_verdict = "allow"
    if not allowlisted_host:
        has_host_ban = any(
            d["action"] == "ban" and target_matches_surface(d["target_engines"], "host")
            for d in decision_matches
        ) or any(
            m["action"] == "ban" and target_matches_surface(m["target_engines"], "host")
            for m in enabled_matches
        )
        if has_host_ban:
            host_verdict = "ban"

    return {
        "ip": norm_ip,
        "matches": matches,
        "enabled_match_count": len(enabled_matches),
        "allowlisted": allowlisted_http,
        "allowlisted_http": allowlisted_http,
        "allowlisted_host": allowlisted_host,
        "verdicts": {
            "http": http_verdict,
            "host": host_verdict,
        },
        "verdicts_agree": (http_verdict == host_verdict and allowlisted_http == allowlisted_host),
        "allowlist_matches": allowlist_matches,
        "decision_matches": decision_matches,
    }


def compute_feed_hits_24h(db, cache=None) -> dict[str, int]:
    """Attribute 24h blocked requests (without a URL rule_id) back to matching enabled blocklist feeds."""
    if cache is None and has_app_context():
        ext = current_app.extensions.get("fairway")
        if ext and ext.get("db") is db:
            cache = ext.get("cache")

    now = int(time.time())
    bucket = now // FEED_HITS_CACHE_TTL_SEC
    bl_gen = 0
    if cache is not None and hasattr(cache, "get_cached_feed_hits"):
        cached = cache.get_cached_feed_hits(bucket)
        if cached is not None:
            return cached
        bl_gen = cache.get_blocklist_gen()

    with db.fairway_session() as session:
        enabled_ids = set(
            session.scalars(select(Blocklist.id).where(Blocklist.enabled == 1)).all()
        )
    if not enabled_ids:
        if cache is not None and hasattr(cache, "set_cached_feed_hits"):
            cache.set_cached_feed_hits(bl_gen, bucket, {})
        return {}

    since = now - 86400
    with db.logs_session() as session:
        blocked_rows = session.execute(
            select(AccessLog.ip, func.count().label("hits"))
            .where(
                AccessLog.ts >= since,
                AccessLog.action == "blocked",
                AccessLog.rule_id == "",
            )
            .group_by(AccessLog.ip)
            .limit(5000)
        ).mappings().all()
    if not blocked_rows:
        if cache is not None and hasattr(cache, "set_cached_feed_hits"):
            cache.set_cached_feed_hits(bl_gen, bucket, {})
        return {}

    cidr_index = _get_cidr_index(db, cache)
    hits_by_feed: dict[str, int] = {}
    for br in blocked_rows:
        ip_str = br["ip"]
        cnt = int(br["hits"])
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        matched_feeds = {
            feed_id
            for feed_id, _, _ in cidr_index.lookup(addr)
            if feed_id in enabled_ids
        }
        for feed_id in matched_feeds:
            hits_by_feed[feed_id] = hits_by_feed.get(feed_id, 0) + cnt

    if cache is not None and hasattr(cache, "set_cached_feed_hits"):
        cache.set_cached_feed_hits(bl_gen, bucket, hits_by_feed)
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
    with db.fairway_tx() as session:
        existing_cf = session.execute(
            select(Allowlist.id, Allowlist.cidr).where(
                Allowlist.kind == "trusted_proxy",
                Allowlist.note == CF_AUTO_NOTE,
            )
        ).mappings().all()
        stale_ids = [r["id"] for r in existing_cf if r["cidr"] not in fresh_set]
        if stale_ids:
            session.execute(delete(Allowlist).where(Allowlist.id.in_(stale_ids)))
        if cidrs:
            stmt = db.upsert(Allowlist).values(
                [
                    {
                        "cidr": cidr,
                        "kind": "trusted_proxy",
                        "note": CF_AUTO_NOTE,
                        "created_at": now,
                    }
                    for cidr in cidrs
                ]
            )
            session.execute(
                stmt.on_conflict_do_update(
                    index_elements=[Allowlist.cidr],
                    set_={"kind": "trusted_proxy", "note": stmt.excluded.note},
                )
            )
    db.set_setting("cloudflare_last_synced", str(now))
    if cache is not None:
        cache.mark_allowlists_dirty()
    return True, f"Synced {len(cidrs)} Cloudflare proxy ranges"
