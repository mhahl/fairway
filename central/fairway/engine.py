"""Behavioral detection engine: Redis sliding windows, progressive & /24 escalation."""

import ipaddress
import json
import re
import secrets
import time
from typing import Any

from sqlalchemy import case, select, text, update

from .cache import normalize_target_engines, target_matches_surface
from .changelog import record_decision_upsert
from .db import scalar_max
from .models import Alert, Decision, OffenseHistory

STATIC_ASSET_RE = re.compile(
    r"\.(css|js|mjs|map|png|jpg|jpeg|gif|webp|avif|svg|ico|woff|woff2|ttf|eot|otf|mp4|webm|mp3)$",
    re.IGNORECASE,
)

MAX_DECISION_DURATION_SEC = 604800  # 7 days
OFFENSE_WINDOW_SEC = 86400  # 24 hours
PROPAGATION_GRACE_SEC = 60  # Multi-node sync propagation dedup grace window
SUBNET_WINDOW_SEC = 600  # 10 minutes
SUBNET_THRESHOLD = 5
SUBNET_BAN_DURATION_SEC = 7200  # 2 hours
MAX_DISTINCT_WINDOW_CARDINALITY = 2000

# Atomic ZSET sliding window for count-based rules and non-distinct scenarios.
# Returns {triggered (0|1), count, recent_members}.
_LUA_COUNT_WINDOW = """
local key = KEYS[1]
local ts = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
local threshold = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local member = ARGV[5]

redis.call('ZADD', key, ts, member)
redis.call('ZREMRANGEBYSCORE', key, '-inf', '(' .. tostring(cutoff))
local count = redis.call('ZCARD', key)
if count >= threshold then
    local members = redis.call('ZRANGE', key, -100, -1)
    redis.call('DEL', key)
    return {1, count, members}
end
redis.call('EXPIRE', key, ttl)
return {0, count, {}}
"""

# Atomic distinct-path sliding window using ZSET (path -> ts) + companion Hash (path -> hits\x1furl\x1fref).
# Returns {triggered (0|1), distinct_count, metas}.
_LUA_DISTINCT_PATH_WINDOW = """
local zkey = KEYS[1]
local hkey = KEYS[2]
local ts = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
local threshold = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local path = ARGV[5]
local sample_url = ARGV[6]
local ref_id = ARGV[7]

local expired = redis.call('ZRANGEBYSCORE', zkey, '-inf', '(' .. tostring(cutoff))
if #expired > 0 then
    redis.call('ZREMRANGEBYSCORE', zkey, '-inf', '(' .. tostring(cutoff))
    for i = 1, #expired, 128 do
        local j = math.min(i + 127, #expired)
        redis.call('HDEL', hkey, unpack(expired, i, j))
    end
end

local sep_char = string.char(31)
local existing_score = redis.call('ZSCORE', zkey, path)
local hits = 1
if existing_score then
    local prev_meta = redis.call('HGET', hkey, path)
    if prev_meta then
        local sep = string.find(prev_meta, sep_char, 1, true)
        if sep then
            local prev_hits = tonumber(string.sub(prev_meta, 1, sep - 1))
            if prev_hits then
                hits = prev_hits + 1
            end
        end
    end
end

redis.call('ZADD', zkey, ts, path)
redis.call('HSET', hkey, path, tostring(hits) .. sep_char .. sample_url .. sep_char .. ref_id)

local count = redis.call('ZCARD', zkey)
if count > 2000 then
    local overflow = redis.call('ZRANGE', zkey, 0, count - 2001)
    if #overflow > 0 then
        redis.call('ZREMRANGEBYRANK', zkey, 0, count - 2001)
        for i = 1, #overflow, 128 do
            local j = math.min(i + 127, #overflow)
            redis.call('HDEL', hkey, unpack(overflow, i, j))
        end
    end
    count = redis.call('ZCARD', zkey)
end
if count >= threshold then
    local paths = redis.call('ZRANGE', zkey, -50, -1)
    local metas = {}
    for i = 1, #paths do
        local m = redis.call('HGET', hkey, paths[i])
        if m then
            metas[#metas + 1] = m
        end
    end
    redis.call('DEL', zkey, hkey)
    return {1, count, metas}
end

redis.call('EXPIRE', zkey, ttl)
redis.call('EXPIRE', hkey, ttl)
return {0, count, {}}
"""

# Atomic dual-ZSET ratio sliding window (numerator hits / total hits >= ratio_threshold with >= min_samples).
# Returns {triggered (0|1), total_count, num_count, recent_members}.
_LUA_RATIO_WINDOW = """
local z_total = KEYS[1]
local z_num = KEYS[2]
local ts = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
local min_samples = tonumber(ARGV[3])
local ratio_threshold = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])
local member = ARGV[6]
local is_num = tonumber(ARGV[7])

redis.call('ZADD', z_total, ts, member)
redis.call('ZREMRANGEBYSCORE', z_total, '-inf', '(' .. tostring(cutoff))
if is_num == 1 then
    redis.call('ZADD', z_num, ts, member)
end
redis.call('ZREMRANGEBYSCORE', z_num, '-inf', '(' .. tostring(cutoff))

local total = redis.call('ZCARD', z_total)
local num = redis.call('ZCARD', z_num)
if total >= min_samples and total > 0 and (num / total) >= ratio_threshold then
    local members = redis.call('ZRANGE', z_num, -100, -1)
    if #members == 0 then
        members = redis.call('ZRANGE', z_total, -100, -1)
    end
    redis.call('DEL', z_total, z_num)
    return {1, total, num, members}
end

redis.call('EXPIRE', z_total, ttl)
if redis.call('EXISTS', z_num) == 1 then
    redis.call('EXPIRE', z_num, ttl)
end
return {0, total, num, {}}
"""

# Atomic subnet escalation window (distinct banned IPs in CIDR within window).
# Returns {triggered (0|1), distinct_ip_count}.
_LUA_SUBNET_WINDOW = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
local threshold = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local ip = ARGV[5]

redis.call('ZADD', key, now, ip)
redis.call('ZREMRANGEBYSCORE', key, '-inf', '(' .. tostring(cutoff))
local count = redis.call('ZCARD', key)
if count >= threshold then
    redis.call('DEL', key)
    return {1, count}
end
redis.call('EXPIRE', key, ttl)
return {0, count}
"""


def is_static_asset(path: str) -> bool:
    return bool(STATIC_ASSET_RE.search(path or ""))


def _offense_multiplier(offense_count: int) -> int:
    if offense_count <= 1:
        return 1
    if offense_count == 2:
        return 4
    return 12


def _format_sample_url(path: str, query: str) -> str:
    if query:
        return f"{path}?{query}"[:512]
    return (path or "/")[:512]


def _format_sample_event(ev: dict[str, Any]) -> str:
    """Format a compact sample context line for Alert.sample_urls_json across HTTP and non-HTTP engines."""
    ev_engine = str(ev.get("engine") or "http").strip().lower()
    if ev_engine == "http":
        return _format_sample_url(str(ev.get("path", "/")), str(ev.get("query", "")))
    ev_type = str(ev.get("event_type") or ev_engine).strip()
    parts = [ev_type]
    user = str(ev.get("username") or "").strip()
    if user:
        parts.append(f"user={user}")
    attrs = ev.get("attributes") if isinstance(ev.get("attributes"), dict) else {}
    auth_m = str(attrs.get("auth_method") or "").strip()
    if auth_m:
        parts.append(f"method={auth_m}")
    svc = str(ev.get("service") or "").strip()
    if svc and svc not in ev_type:
        parts.append(f"svc={svc}")
    return " ".join(parts)[:512]


def _merge_target_engines(
    existing: tuple[str, ...] | list[str], incoming: tuple[str, ...] | list[str]
) -> tuple[str, ...]:
    a = normalize_target_engines(existing)
    b = normalize_target_engines(incoming)
    if not a or not b:
        return ()
    return normalize_target_engines(list(a) + list(b))


def _targets_cover(
    existing: tuple[str, ...] | list[str], incoming: tuple[str, ...] | list[str]
) -> bool:
    a = normalize_target_engines(existing)
    b = normalize_target_engines(incoming)
    if not a:
        return True
    if not b:
        return False
    return set(b).issubset(set(a))


def _normalize_host_str(raw: str) -> str:
    h = (raw or "").strip().lower()
    if not h:
        return ""
    if h.startswith("["):
        end = h.find("]")
        h = h[1:end] if end != -1 else h.strip("[]")
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    return h.rstrip(".")


def host_matches_patterns(host: str, patterns: list[str]) -> bool:
    """Match a normalized host against exact names and leading '*.example.com' wildcards."""
    norm = _normalize_host_str(host)
    if not norm or not patterns:
        return False
    for raw_pat in patterns:
        pat = _normalize_host_str(raw_pat)
        if not pat:
            continue
        if pat.startswith("*."):
            suffix = pat[1:]  # ".example.com"
            if norm.endswith(suffix) and len(norm) > len(suffix):
                return True
        elif norm == pat:
            return True
    return False


def path_matches_prefixes(path: str, prefixes: list[str]) -> bool:
    if not prefixes:
        return False
    low = (path or "/").lower()
    for pfx in prefixes:
        p = (pfx or "").strip().lower()
        if p and low.startswith(p):
            return True
    return False


_ASN_PREFIX_RE = re.compile(r"^(AS[1-9][0-9]*)\b", re.IGNORECASE)


def _extract_asn_token(asn_org: str) -> str:
    m = _ASN_PREFIX_RE.match((asn_org or "").strip())
    return m.group(1).upper() if m else ""


def _ip_to_subnet(ip_str: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        addr = ipaddress.ip_address((ip_str or "").strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    prefix = 24 if addr.version == 4 else 48
    return ipaddress.ip_network(f"{addr}/{prefix}", strict=False)


def _status_matches(status: int, specs: list[Any]) -> bool:
    if not specs:
        return True
    for item in specs:
        if isinstance(item, int):
            if status == item:
                return True
            continue
        s = str(item).strip().lower()
        if not s:
            continue
        if s.isdigit():
            if status == int(s):
                return True
        elif len(s) == 3 and s.endswith("xx") and s[0].isdigit():
            if status // 100 == int(s[0]):
                return True
        elif "-" in s:
            lo_s, hi_s = s.split("-", 1)
            if lo_s.strip().isdigit() and hi_s.strip().isdigit():
                if int(lo_s.strip()) <= status <= int(hi_s.strip()):
                    return True
    return False


def _ua_matches(ua: str, patterns: list[str]) -> bool:
    low_ua = (ua or "").lower()
    for raw in patterns:
        p = str(raw)
        if p in ("", "<empty>"):
            if not low_ua:
                return True
        elif p.lower() in low_ua:
            return True
    return False


def _compile_opt_regex(pat: str) -> re.Pattern | None:
    p = (pat or "").strip()
    if not p:
        return None
    try:
        return re.compile(p)
    except re.error:
        return None


def _match_predicate(
    ev: dict[str, Any],
    pred: dict[str, Any],
    *,
    path_re: re.Pattern | None = None,
    query_re: re.Pattern | None = None,
    methods_override: frozenset[str] | None = None,
) -> bool:
    if not pred and not methods_override:
        return True

    method = str(ev.get("method") or "GET").strip().upper()
    if methods_override is not None:
        if methods_override and method not in methods_override:
            return False
    else:
        raw_methods = [str(m).strip().upper() for m in (pred.get("methods") or []) if str(m).strip()]
        if raw_methods and method not in raw_methods:
            return False

    status = int(ev.get("status") or 200)
    statuses = pred.get("statuses") or []
    if statuses and not _status_matches(status, statuses):
        return False

    path = str(ev.get("path") or "/")
    query = str(ev.get("query") or "")
    inc_paths = pred.get("include_paths") or []
    if inc_paths and not path_matches_prefixes(path, inc_paths):
        return False
    exc_paths = pred.get("exclude_paths") or []
    if exc_paths and path_matches_prefixes(path, exc_paths):
        return False

    eff_path_re = path_re or _compile_opt_regex(str(pred.get("path_regex") or ""))
    if eff_path_re is not None and not eff_path_re.search(path):
        return False
    eff_query_re = query_re or _compile_opt_regex(str(pred.get("query_regex") or ""))
    if eff_query_re is not None and not eff_query_re.search(query):
        return False

    ua = str(ev.get("ua") or "")
    ua_pats = pred.get("ua_patterns") or []
    if ua_pats and not _ua_matches(ua, ua_pats):
        return False
    exc_ua_pats = pred.get("exclude_ua_patterns") or []
    if exc_ua_pats and _ua_matches(ua, exc_ua_pats):
        return False

    min_lat = int(pred.get("min_latency_ms") or 0)
    if min_lat > 0 and int(ev.get("latency_ms") or 0) < min_lat:
        return False

    ev_actions = [str(a).strip().lower() for a in (pred.get("event_actions") or []) if str(a).strip()]
    if ev_actions and str(ev.get("action") or "allow").strip().lower() not in ev_actions:
        return False

    rule_ids = [str(r).strip() for r in (pred.get("rule_ids") or []) if str(r).strip()]
    if rule_ids and str(ev.get("rule_id") or "").strip() not in rule_ids:
        return False

    ev_types = [str(t).strip().lower() for t in (pred.get("event_types") or []) if str(t).strip()]
    if ev_types:
        actual_type = str(ev.get("event_type") or "").strip().lower()
        matched_type = any(
            (actual_type.startswith(pat[:-1]) if pat.endswith("*") else actual_type == pat)
            for pat in ev_types
        )
        if not matched_type:
            return False

    services = [str(s).strip().lower() for s in (pred.get("services") or []) if str(s).strip()]
    if services and str(ev.get("service") or "").strip().lower() not in services:
        return False

    ev_user = str(ev.get("username") or "").strip().lower()
    usernames = [str(u).strip().lower() for u in (pred.get("usernames") or []) if str(u).strip()]
    if usernames and ev_user not in usernames:
        return False
    exc_usernames = [
        str(u).strip().lower() for u in (pred.get("exclude_usernames") or []) if str(u).strip()
    ]
    if exc_usernames and ev_user in exc_usernames:
        return False

    attr_preds = pred.get("attributes")
    if isinstance(attr_preds, dict) and attr_preds:
        ev_attrs = ev.get("attributes") if isinstance(ev.get("attributes"), dict) else {}
        for ak, allowed in attr_preds.items():
            raw_val = ev_attrs.get(ak)
            if raw_val is None:
                return False
            ev_val = str(raw_val).strip().lower()
            allowed_list = (
                [str(x).strip().lower() for x in allowed if str(x).strip()]
                if isinstance(allowed, list)
                else [str(allowed).strip().lower()]
            )
            if allowed_list and ev_val not in allowed_list:
                return False

    return True


def _decode_str(val: Any) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val or "")


def _extract_urls_and_refs(
    members: list[Any], *, deduplicate_urls: bool = False
) -> tuple[list[str], list[str], int]:
    """Unpack count-window members ('seq\\x1furl\\x1fref') into (urls, refs, parsed_count)."""
    parsed: list[tuple[str, str]] = []
    for raw in members:
        text_m = _decode_str(raw)
        parts = text_m.split("\x1f", 2)
        if len(parts) == 3:
            parsed.append((parts[1], parts[2]))
        elif len(parts) == 2:
            parsed.append((parts[1], ""))

    if deduplicate_urls:
        urls: list[str] = []
        seen: set[str] = set()
        for url, _ in reversed(parsed):
            if url not in seen:
                seen.add(url)
                urls.append(url)
            if len(urls) >= 10:
                break
        urls.reverse()
    else:
        urls = [u for u, _ in parsed][-10:]

    refs = [r for _, r in parsed if r][-10:]
    return urls, refs, len(parsed)


def _extract_distinct_meta(metas: list[Any]) -> tuple[list[str], list[str], int]:
    """Unpack distinct-path metadata ('hits\\x1furl\\x1fref') into (urls, refs, total_hits)."""
    parsed: list[tuple[int, str, str]] = []
    total_hits = 0
    for raw in metas:
        text_m = _decode_str(raw)
        parts = text_m.split("\x1f", 2)
        if len(parts) == 3:
            try:
                hits = max(1, int(parts[0]))
            except ValueError:
                hits = 1
            total_hits += hits
            parsed.append((hits, parts[1], parts[2]))

    urls: list[str] = []
    seen: set[str] = set()
    for _, url, _ in reversed(parsed):
        if url not in seen:
            seen.add(url)
            urls.append(url)
        if len(urls) >= 10:
            break
    urls.reverse()
    refs = [r for _, _, r in parsed if r][-10:]
    return urls, refs, max(total_hits, len(parsed))


class BehavioralEngine:
    """HA Redis-backed sliding-window behavioral and URL-rule escalation engine."""

    def __init__(self, db, cache, redis_store, geoip=None, notifier=None) -> None:
        self._db = db
        self._cache = cache
        self._redis = redis_store
        self._geoip = geoip
        self._notifier = notifier
        self._count_window_script = self._redis.register_script(_LUA_COUNT_WINDOW)
        self._distinct_window_script = self._redis.register_script(_LUA_DISTINCT_PATH_WINDOW)
        self._ratio_window_script = self._redis.register_script(_LUA_RATIO_WINDOW)
        self._subnet_window_script = self._redis.register_script(_LUA_SUBNET_WINDOW)

    def process_batch(self, node_name: str, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        scenarios = self._cache.get_scenarios()
        server_now = int(time.time())

        for ev in events:
            ip = str(ev.get("ip", "")).strip()
            ev_engine = str(ev.get("engine") or "http").strip().lower()
            if not ip or self._cache.is_allowlisted(
                ip, include_trusted_proxies=(ev_engine == "http")
            ):
                continue

            ts = int(ev.get("ts") or server_now)
            host = str(ev.get("host", ""))
            path = str(ev.get("path", "/"))
            query = str(ev.get("query", ""))
            status = int(ev.get("status") or 200)
            ua = str(ev.get("ua", ""))
            rule_id = str(ev.get("rule_id", ""))
            action = str(ev.get("action", "allow"))
            ref_id = str(ev.get("ref_id", ""))
            sample_url = _format_sample_event(ev)

            # 1. URL Rule escalation (Web/HTTP only)
            if ev_engine == "http" and rule_id:
                rule = self._cache.get_url_rule(rule_id)
                if rule is not None and rule["enabled"]:
                    is_dry = bool(rule["dry_run"]) or (
                        action in ("dry_run_rule", "dry_run_challenge")
                    )
                    if is_dry:
                        self._record_dry_run_alert(
                            ip=ip,
                            scenario=rule["id"],
                            node_name=node_name,
                            host=host,
                            ua=ua,
                            sample_urls=[sample_url],
                            ref_ids=[ref_id] if ref_id else [],
                            now=server_now,
                            events_count=1,
                        )
                    else:
                        if rule["action"] == "instant_ban":
                            self._trigger_decision(
                                ip=ip,
                                scenario=rule["id"],
                                reason=rule["name"],
                                source="url_rule",
                                decision_action="ban",
                                base_duration=int(rule["ban_duration_sec"]),
                                node_name=node_name,
                                host=host,
                                ua=ua,
                                sample_urls=[sample_url],
                                ref_ids=[ref_id] if ref_id else [],
                                now=server_now,
                                events_count=1,
                            )
                        elif rule["action"] == "block_and_count":
                            win_sec = max(1, int(rule["count_window_sec"]))
                            threshold = max(1, int(rule["count_threshold"]))
                            key = self._redis.key("win", "rule", rule["id"], ip)
                            member = f"{ts}:{secrets.token_hex(4)}\x1f{sample_url}\x1f{ref_id}"
                            res = self._count_window_script(
                                keys=[key],
                                args=[ts, ts - win_sec, threshold, win_sec + 60, member],
                            )
                            if int(res[0]) == 1:
                                cnt = int(res[1])
                                urls, refs, _ = _extract_urls_and_refs(
                                    res[2] or [], deduplicate_urls=False
                                )
                                self._trigger_decision(
                                    ip=ip,
                                    scenario=rule["id"],
                                    reason=rule["name"],
                                    source="url_rule",
                                    decision_action="ban",
                                    base_duration=int(rule["ban_duration_sec"]),
                                    node_name=node_name,
                                    host=host,
                                    ua=ua,
                                    sample_urls=urls,
                                    ref_ids=refs,
                                    now=server_now,
                                    events_count=cnt,
                                )

            # 2. Behavioral Scenarios (skip if explicitly bypassed by an allow URL rule)
            if action == "rule_allow":
                continue
            static = is_static_asset(path) if ev_engine == "http" else False
            for sc in scenarios:
                if not self._scenario_matches_scope(sc, ev, server_now=server_now, static=static):
                    continue

                if not self._scenario_matches_event(sc, ev, static=static):
                    continue

                sc_targets = normalize_target_engines(sc.get("target_engines"))
                group_info = self._resolve_group_target(
                    str(sc.get("group_by") or "ip"),
                    ip=ip,
                    host=host,
                    asn_org=str(ev.get("asn_org") or ""),
                    include_trusted_proxies=target_matches_surface(sc_targets, "http"),
                )
                if group_info is None:
                    continue
                group_key, target_val, target_scope = group_info

                cooldown_sec = int(sc.get("cooldown_sec") or 0)
                cooldown_key = group_key if str(sc.get("group_by") or "ip").strip().lower() == "asn" else target_val
                if cooldown_sec > 0 and self._is_cooldown_active(sc["id"], cooldown_key):
                    continue

                win_sec = max(1, int(sc["window_sec"]))
                threshold = max(1, int(sc["threshold"]))
                metric = str(sc.get("metric") or ("distinct_paths" if sc["distinct_paths"] else "count"))
                zkey = self._redis.key("win", "sc", sc["id"], group_key)

                triggered = False
                urls: list[str] = []
                refs: list[str] = []
                total_hits = 0

                if metric in (
                    "distinct_paths",
                    "distinct_ips",
                    "distinct_uas",
                    "distinct_queries",
                    "distinct_users",
                ) or metric.startswith("distinct_attr:"):
                    if metric == "distinct_paths":
                        distinct_token = path
                    elif metric == "distinct_ips":
                        distinct_token = ip
                    elif metric == "distinct_uas":
                        distinct_token = ua or "(empty)"
                    elif metric == "distinct_users":
                        distinct_token = str(ev.get("username") or "").strip().lower() or "(empty)"
                    elif metric.startswith("distinct_attr:"):
                        attr_key = metric[len("distinct_attr:") :].strip()
                        ev_attrs = ev.get("attributes") if isinstance(ev.get("attributes"), dict) else {}
                        raw_attr = ev_attrs.get(attr_key)
                        if raw_attr is None:
                            raw_attr = ev.get(attr_key)
                        distinct_token = str(raw_attr or "").strip().lower() or "(empty)"
                    else:
                        distinct_token = f"{path}?{query}" if query else path
                    hkey = self._redis.key("win", "scmeta", sc["id"], group_key)
                    res = self._distinct_window_script(
                        keys=[zkey, hkey],
                        args=[
                            ts,
                            ts - win_sec,
                            threshold,
                            win_sec + 60,
                            distinct_token[:512],
                            sample_url,
                            ref_id,
                        ],
                    )
                    triggered = int(res[0]) == 1
                    if triggered:
                        urls, refs, total_hits = _extract_distinct_meta(res[2] or [])
                elif metric == "ratio":
                    match_cfg = sc.get("match") if isinstance(sc.get("match"), dict) else {}
                    num_cfg = match_cfg.get("numerator") if isinstance(match_cfg.get("numerator"), dict) else {}
                    try:
                        ratio_thr = float(match_cfg.get("ratio_threshold", 0.8))
                    except (TypeError, ValueError):
                        ratio_thr = 0.8
                    ratio_thr = max(0.01, min(1.0, ratio_thr))
                    is_num = 1 if _match_predicate(
                        ev,
                        num_cfg,
                        path_re=sc.get("_num_path_regex"),
                        query_re=sc.get("_num_query_regex"),
                    ) else 0
                    num_zkey = self._redis.key("win", "scnum", sc["id"], group_key)
                    member = f"{ts}:{secrets.token_hex(4)}\x1f{sample_url}\x1f{ref_id}"
                    res = self._ratio_window_script(
                        keys=[zkey, num_zkey],
                        args=[
                            ts,
                            ts - win_sec,
                            threshold,
                            f"{ratio_thr:.4f}",
                            win_sec + 60,
                            member,
                            is_num,
                        ],
                    )
                    triggered = int(res[0]) == 1
                    if triggered:
                        total_hits = int(res[1])
                        urls, refs, _ = _extract_urls_and_refs(
                            res[3] or [], deduplicate_urls=True
                        )
                else:
                    member = f"{ts}:{secrets.token_hex(4)}\x1f{sample_url}\x1f{ref_id}"
                    res = self._count_window_script(
                        keys=[zkey],
                        args=[ts, ts - win_sec, threshold, win_sec + 60, member],
                    )
                    triggered = int(res[0]) == 1
                    if triggered:
                        total_hits = int(res[1])
                        urls, refs, _ = _extract_urls_and_refs(
                            res[2] or [], deduplicate_urls=True
                        )

                if triggered:
                    if cooldown_sec > 0:
                        self._set_cooldown(sc["id"], cooldown_key, cooldown_sec)
                    sc_action = sc.get("action") or "ban"
                    if sc["dry_run"] or sc_action == "log_only":
                        self._record_dry_run_alert(
                            ip=target_val,
                            scenario=sc["id"],
                            engine=ev_engine,
                            node_name=node_name,
                            host=host,
                            ua=ua,
                            sample_urls=urls,
                            ref_ids=refs,
                            now=server_now,
                            events_count=total_hits,
                            country_override="" if target_scope == "cidr" else None,
                            asn_override="" if target_scope == "cidr" else None,
                        )
                    else:
                        if sc_action not in ("ban", "challenge"):
                            sc_action = "ban"
                        if ev_engine != "http" and sc_action == "challenge":
                            sc_action = "ban"
                        sc_chal_diff = int(sc.get("challenge_difficulty") or 0) if sc_action == "challenge" else 0
                        self._trigger_decision(
                            ip=target_val,
                            scenario=sc["id"],
                            reason=sc["name"],
                            source="scenario",
                            engine=ev_engine,
                            target_engines=list(sc_targets),
                            decision_action=sc_action,
                            challenge_difficulty=sc_chal_diff,
                            target_scope=target_scope,
                            base_duration=int(sc["ban_duration_sec"]),
                            node_name=node_name,
                            host=host,
                            ua=ua,
                            sample_urls=urls,
                            ref_ids=refs,
                            now=server_now,
                            events_count=total_hits,
                        )

    def _scenario_matches_scope(
        self, sc: dict[str, Any], ev: dict[str, Any], *, server_now: int, static: bool
    ) -> bool:
        if not sc["enabled"]:
            return False
        exp_at = int(sc.get("expires_at") or 0)
        if exp_at > 0 and exp_at <= server_now:
            return False

        ev_engine = str(ev.get("engine") or "http").strip().lower()
        src_engines = sc.get("_source_engines_set")
        if src_engines is None:
            raw_src = sc.get("source_engines")
            if raw_src:
                src_engines = frozenset(str(x).strip().lower() for x in raw_src if str(x).strip())
            else:
                src_engines = frozenset({"ssh"} if str(sc.get("kind") or "").startswith("ssh_") else {"http"})
        if "*" not in src_engines and ev_engine not in src_engines:
            return False

        if ev_engine == "http":
            if sc["ignore_static_assets"] and static:
                return False

            method = str(ev.get("method") or "GET").strip().upper()
            methods_set = sc.get("_methods_set")
            if methods_set is None:
                methods_set = frozenset(
                    str(m).strip().upper() for m in (sc.get("methods") or []) if str(m).strip()
                )
            if methods_set and method not in methods_set:
                return False

            path = str(ev.get("path") or "/")
            inc_paths = sc.get("include_paths") or []
            if inc_paths and not path_matches_prefixes(path, inc_paths):
                return False
            exc_paths = sc.get("exclude_paths") or []
            if exc_paths and path_matches_prefixes(path, exc_paths):
                return False

        host = str(ev.get("host") or "")
        inc_hosts = sc.get("include_hosts") or []
        if inc_hosts and not host_matches_patterns(host, inc_hosts):
            return False
        exc_hosts = sc.get("exclude_hosts") or []
        if exc_hosts and host_matches_patterns(host, exc_hosts):
            return False

        country = str(ev.get("country") or "").strip().upper()
        inc_cc = sc.get("_inc_countries_set")
        if inc_cc is None:
            inc_cc = frozenset(str(c).strip().upper() for c in (sc.get("include_countries") or []) if str(c).strip())
        if inc_cc and country not in inc_cc:
            return False
        exc_cc = sc.get("_exc_countries_set")
        if exc_cc is None:
            exc_cc = frozenset(str(c).strip().upper() for c in (sc.get("exclude_countries") or []) if str(c).strip())
        if exc_cc and country in exc_cc:
            return False

        asn_tok = _extract_asn_token(str(ev.get("asn_org") or ""))
        inc_asns = sc.get("_inc_asns_set")
        if inc_asns is None:
            inc_asns = frozenset(str(a).strip().upper() for a in (sc.get("include_asns") or []) if str(a).strip())
        if inc_asns and asn_tok not in inc_asns:
            return False
        exc_asns = sc.get("_exc_asns_set")
        if exc_asns is None:
            exc_asns = frozenset(str(a).strip().upper() for a in (sc.get("exclude_asns") or []) if str(a).strip())
        if exc_asns and asn_tok in exc_asns:
            return False

        inc_nets = sc.get("_inc_cidr_nets")
        exc_nets = sc.get("_exc_cidr_nets")
        if inc_nets or exc_nets:
            try:
                ip_obj = ipaddress.ip_address(str(ev.get("ip") or "").strip())
            except ValueError:
                return False
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                ip_obj = ip_obj.ipv4_mapped
            if inc_nets and not any(ip_obj.version == net.version and ip_obj in net for net in inc_nets):
                return False
            if exc_nets and any(ip_obj.version == net.version and ip_obj in net for net in exc_nets):
                return False

        return True

    def _scenario_matches_event(self, sc: dict[str, Any], ev: dict[str, Any], *, static: bool) -> bool:
        kind = sc["kind"]
        ev_engine = str(ev.get("engine") or "http").strip().lower()
        status = int(ev.get("status") or 200)
        action = str(ev.get("action") or "allow")
        rule_id = str(ev.get("rule_id") or "")
        ev_type = str(ev.get("event_type") or "").strip().lower()
        match_cfg = sc.get("match") if isinstance(sc.get("match"), dict) else {}

        if kind == "404_probing":
            matched = ev_engine == "http" and status == 404 and action != "blocked"
        elif kind == "auth_bruteforce":
            matched = ev_engine == "http" and status in (401, 403) and rule_id == "" and action == "allow"
        elif kind == "crawl_non_statics":
            matched = ev_engine == "http" and (not static) and action != "challenge_passed"
        elif kind == "rate_flood":
            matched = ev_engine == "http" and action != "challenge_passed"
        elif kind == "5xx_abuse":
            matched = ev_engine == "http" and 500 <= status <= 599 and action != "blocked"
        elif kind == "pow_abuse":
            matched = ev_engine == "http" and action == "challenge_failed"
        elif kind == "ssh_bruteforce":
            matched = (
                ev_engine == "ssh"
                and ev_type in ("ssh.auth_failed", "ssh.invalid_user", "ssh.max_auth_exceeded", "ssh.key_rejected")
                and action != "blocked"
            )
        elif kind == "ssh_user_enum":
            matched = (
                ev_engine == "ssh"
                and ev_type in ("ssh.invalid_user", "ssh.auth_failed")
                and action != "blocked"
            )
        elif kind == "ssh_preauth_scan":
            matched = (
                ev_engine == "ssh"
                and ev_type in ("ssh.connection_closed_preauth", "ssh.banner_error", "ssh.kex_error")
                and action != "blocked"
            )
        elif kind == "custom":
            matched = True
        else:
            return False

        if not matched:
            return False

        if match_cfg:
            return _match_predicate(
                ev,
                match_cfg,
                path_re=sc.get("_path_regex"),
                query_re=sc.get("_query_regex"),
                methods_override=sc.get("_methods_set") if ev_engine == "http" else None,
            )
        return True

    def _resolve_group_target(
        self,
        group_by: str,
        *,
        ip: str,
        host: str,
        asn_org: str,
        include_trusted_proxies: bool = True,
    ) -> tuple[str, str, str] | None:
        gb = (group_by or "ip").strip().lower()
        if gb == "ip":
            return (ip, ip, "ip")
        if gb == "ip_host":
            norm_h = _normalize_host_str(host) or "_"
            return (f"{ip}|{norm_h}", ip, "ip")
        if gb in ("subnet", "subnet_host"):
            subnet = _ip_to_subnet(ip)
            if subnet is None or self._cache.subnet_overlaps_allowlist(
                subnet, include_trusted_proxies=include_trusted_proxies
            ):
                return None
            cidr_str = str(subnet)
            if gb == "subnet":
                return (cidr_str, cidr_str, "cidr")
            norm_h = _normalize_host_str(host) or "_"
            return (f"{cidr_str}|{norm_h}", cidr_str, "cidr")
        if gb == "asn":
            asn_tok = _extract_asn_token(asn_org)
            if not asn_tok:
                return None
            return (asn_tok, ip, "ip")
        return (ip, ip, "ip")

    def _is_cooldown_active(self, scenario_id: str, target: str) -> bool:
        key = self._redis.key("cool", "sc", scenario_id, target)
        return bool(self._redis.client.exists(key))

    def _set_cooldown(self, scenario_id: str, target: str, cooldown_sec: int) -> None:
        if cooldown_sec <= 0:
            return
        key = self._redis.key("cool", "sc", scenario_id, target)
        self._redis.client.set(key, "1", ex=cooldown_sec)

    def _lookup_geo(self, ip: str) -> tuple[str, str]:
        if self._geoip is not None:
            return self._geoip.lookup(ip)
        return ("", "")

    def _record_dry_run_alert(
        self,
        *,
        ip: str,
        scenario: str,
        node_name: str,
        host: str,
        ua: str,
        sample_urls: list[str],
        ref_ids: list[str],
        now: int,
        events_count: int,
        engine: str = "http",
        country_override: str | None = None,
        asn_override: str | None = None,
    ) -> None:
        if country_override is not None and asn_override is not None:
            country, asn_org = country_override, asn_override
        else:
            country, asn_org = self._lookup_geo(ip)
        with self._db.fairway_tx() as session:
            session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:k))"),
                {"k": f"fairway_dry:{ip}:{scenario}"},
            )
            recent = session.scalar(
                select(Alert)
                .where(
                    Alert.ip == ip,
                    Alert.scenario == scenario,
                    Alert.decision_id.is_(None),
                    Alert.created_at >= now - 60,
                )
                .order_by(Alert.id.desc())
                .limit(1)
            )
            if recent is not None:
                merged_urls = _merge_limited(json.loads(recent.sample_urls_json), sample_urls, 10)
                merged_refs = _merge_limited(json.loads(recent.ref_ids_json), ref_ids, 10)
                session.execute(
                    update(Alert)
                    .where(Alert.id == recent.id)
                    .values(
                        events_count=Alert.events_count + events_count,
                        sample_urls_json=json.dumps(merged_urls),
                        ref_ids_json=json.dumps(merged_refs),
                    )
                )
                return

            session.add(
                Alert(
                    ip=ip,
                    country=country,
                    asn_org=asn_org,
                    scenario=scenario,
                    engine=engine,
                    node_name=node_name,
                    host=host,
                    events_count=events_count,
                    sample_urls_json=json.dumps(sample_urls[:10]),
                    user_agent=ua[:512],
                    ref_ids_json=json.dumps(ref_ids[:10]),
                    decision_id=None,
                    created_at=now,
                )
            )

    def _trigger_decision(
        self,
        *,
        ip: str,
        scenario: str,
        reason: str,
        source: str,
        engine: str = "http",
        target_engines: list[str] | tuple[str, ...] | None = None,
        decision_action: str = "ban",
        challenge_difficulty: int = 0,
        target_scope: str = "ip",
        base_duration: int,
        node_name: str,
        host: str,
        ua: str,
        sample_urls: list[str],
        ref_ids: list[str],
        now: int,
        events_count: int,
    ) -> None:
        progressive = self._db.get_setting("progressive_bans", "true").lower() == "true"
        subnet_enabled = (
            self._db.get_setting("subnet_escalation_enabled", "false").lower() == "true"
        )
        country, asn_org = ("", "") if target_scope == "cidr" else self._lookup_geo(ip)
        chal_diff = max(0, min(8, int(challenge_difficulty or 0))) if decision_action == "challenge" else 0
        eff_targets = (
            ("http",)
            if decision_action == "challenge"
            else normalize_target_engines(target_engines)
        )

        offense_count = 1
        final_duration = base_duration
        final_targets = eff_targets
        created_or_upgraded = False

        with self._db.fairway_tx() as session:
            session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:k))"),
                {"k": f"fairway_dec:{ip}"},
            )
            existing = session.scalar(select(Decision).where(Decision.target == ip))
            if existing is not None:
                exp = int(existing.expires_at)
                is_active = exp == 0 or exp > now
                existing_action = existing.action or "ban"
                existing_diff = int(getattr(existing, "challenge_difficulty", 0) or 0)
                existing_created = int(existing.created_at or 0)
                existing_targets = (
                    ("http",)
                    if existing_action == "challenge"
                    else normalize_target_engines(getattr(existing, "target_engines_json", "[]"))
                )
                target_exp = 0 if base_duration == 0 else (now + base_duration)

                # Account for multi-node sync propagation delay: if an identical-action decision
                # was created within PROPAGATION_GRACE_SEC and covers the base duration (minus grace)
                # AND covers the requested target_engines, merge instead of escalating offense_count.
                same_action_covered = (
                    existing_action == decision_action
                    and _targets_cover(existing_targets, eff_targets)
                    and (existing_action != "challenge" or existing_diff >= chal_diff)
                    and (
                        exp == 0
                        or (
                            target_exp != 0
                            and (
                                exp >= target_exp
                                or (
                                    now - existing_created <= PROPAGATION_GRACE_SEC
                                    and exp >= target_exp - PROPAGATION_GRACE_SEC
                                )
                            )
                        )
                    )
                )
                same_or_stronger = is_active and (
                    (
                        existing_action == "ban"
                        and decision_action == "challenge"
                        and _targets_cover(existing_targets, ("http",))
                    )
                    or same_action_covered
                )
                if same_or_stronger:
                    recent = session.scalar(
                        select(Alert)
                        .where(
                            Alert.ip == ip,
                            Alert.scenario == scenario,
                            Alert.created_at >= now - 60,
                        )
                        .order_by(Alert.id.desc())
                        .limit(1)
                    )
                    if recent is not None:
                        merged_urls = _merge_limited(
                            json.loads(recent.sample_urls_json), sample_urls, 10
                        )
                        merged_refs = _merge_limited(
                            json.loads(recent.ref_ids_json), ref_ids, 10
                        )
                        session.execute(
                            update(Alert)
                            .where(Alert.id == recent.id)
                            .values(
                                events_count=Alert.events_count + events_count,
                                sample_urls_json=json.dumps(merged_urls),
                                ref_ids_json=json.dumps(merged_refs),
                            )
                        )
                    return

                # Monotonic union of target_engines when merging/upgrading an active ban
                if is_active and existing_action == "ban" and decision_action == "ban":
                    final_targets = _merge_target_engines(existing_targets, eff_targets)

            if progressive and base_duration > 0 and target_scope == "ip":
                hist = session.get(OffenseHistory, ip)
                if hist is not None and (now - int(hist.last_ban_at)) <= OFFENSE_WINDOW_SEC:
                    offense_count = int(hist.offense_count) + 1
                else:
                    offense_count = 1
                oh_stmt = self._db.upsert(OffenseHistory).values(
                    ip=ip, offense_count=offense_count, last_ban_at=now
                )
                session.execute(
                    oh_stmt.on_conflict_do_update(
                        index_elements=[OffenseHistory.ip],
                        set_={
                            "offense_count": oh_stmt.excluded.offense_count,
                            "last_ban_at": oh_stmt.excluded.last_ban_at,
                        },
                    )
                )
                final_duration = min(
                    base_duration * _offense_multiplier(offense_count),
                    MAX_DECISION_DURATION_SEC,
                )

            expires_at = 0 if final_duration == 0 else (now + final_duration)
            final_targets_json = json.dumps(list(final_targets))
            dec_stmt = self._db.upsert(Decision).values(
                target=ip,
                scope=target_scope,
                action=decision_action,
                challenge_difficulty=chal_diff,
                target_engines_json=final_targets_json,
                reason=reason,
                scenario=scenario,
                source=source,
                country=country,
                asn_org=asn_org,
                offense_count=offense_count,
                created_at=now,
                expires_at=expires_at,
            )
            decision_id = session.scalar(
                dec_stmt.on_conflict_do_update(
                    index_elements=[Decision.target],
                    set_={
                        "scope": target_scope,
                        "action": dec_stmt.excluded.action,
                        "challenge_difficulty": dec_stmt.excluded.challenge_difficulty,
                        "target_engines_json": dec_stmt.excluded.target_engines_json,
                        "reason": dec_stmt.excluded.reason,
                        "scenario": dec_stmt.excluded.scenario,
                        "source": dec_stmt.excluded.source,
                        "country": dec_stmt.excluded.country,
                        "asn_org": dec_stmt.excluded.asn_org,
                        "offense_count": dec_stmt.excluded.offense_count,
                        "created_at": dec_stmt.excluded.created_at,
                        "expires_at": dec_stmt.excluded.expires_at,
                    },
                ).returning(Decision.id)
            )
            record_decision_upsert(
                session,
                {
                    "id": decision_id,
                    "target": ip,
                    "scope": target_scope,
                    "action": decision_action,
                    "challenge_difficulty": chal_diff,
                    "target_engines_json": final_targets_json,
                    "source": source,
                    "scenario": scenario,
                    "reason": reason,
                    "expires_at": expires_at,
                },
                now=now,
            )

            session.add(
                Alert(
                    ip=ip,
                    country=country,
                    asn_org=asn_org,
                    scenario=scenario,
                    engine=engine,
                    node_name=node_name,
                    host=host,
                    events_count=events_count,
                    sample_urls_json=json.dumps(sample_urls[:10]),
                    user_agent=ua[:512],
                    ref_ids_json=json.dumps(ref_ids[:10]),
                    decision_id=decision_id,
                    created_at=now,
                )
            )
            created_or_upgraded = True

        if not created_or_upgraded:
            return

        self._cache.mark_decisions_dirty()
        if self._notifier is not None and decision_action == "ban":
            self._notifier.notify_ban(
                ip=ip,
                scenario=scenario,
                duration_sec=final_duration,
                node_name=node_name,
                host=host,
                country=country,
                asn_org=asn_org,
                engine=engine,
                target_engines=list(final_targets),
            )

        if subnet_enabled and decision_action == "ban" and target_scope == "ip":
            self._check_subnet_escalation(
                ip=ip,
                node_name=node_name,
                host=host,
                now=now,
                engine=engine,
                target_engines=final_targets,
            )

    def _check_subnet_escalation(
        self,
        *,
        ip: str,
        node_name: str,
        host: str,
        now: int,
        engine: str = "http",
        target_engines: tuple[str, ...] | list[str] = (),
    ) -> None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped

        eff_targets = normalize_target_engines(target_engines)
        prefix = 24 if addr.version == 4 else 48
        subnet = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
        if self._cache.subnet_overlaps_allowlist(
            subnet, include_trusted_proxies=target_matches_surface(eff_targets, "http")
        ):
            return

        cidr_str = str(subnet)
        key = self._redis.key("win", "subnet", cidr_str)
        res = self._subnet_window_script(
            keys=[key],
            args=[
                now,
                now - SUBNET_WINDOW_SEC,
                SUBNET_THRESHOLD,
                SUBNET_WINDOW_SEC + 60,
                str(addr),
            ],
        )
        if int(res[0]) != 1:
            return

        distinct_count = int(res[1])
        expires_at = now + SUBNET_BAN_DURATION_SEC
        with self._db.fairway_tx() as session:
            session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:k))"),
                {"k": f"fairway_dec:{cidr_str}"},
            )
            existing_sub = session.scalar(select(Decision).where(Decision.target == cidr_str))
            merged_targets = eff_targets
            if existing_sub is not None and (
                int(existing_sub.expires_at) == 0 or int(existing_sub.expires_at) > now
            ):
                merged_targets = _merge_target_engines(
                    normalize_target_engines(getattr(existing_sub, "target_engines_json", "[]")),
                    eff_targets,
                )
            sub_targets_json = json.dumps(list(merged_targets))
            sub_stmt = self._db.upsert(Decision).values(
                target=cidr_str,
                scope="cidr",
                action="ban",
                challenge_difficulty=0,
                target_engines_json=sub_targets_json,
                reason=f"Subnet escalation ({distinct_count} banned hosts in {cidr_str})",
                scenario="subnet_escalation",
                source="scenario",
                country="",
                asn_org="",
                offense_count=1,
                created_at=now,
                expires_at=expires_at,
            )
            decision_id = session.scalar(
                sub_stmt.on_conflict_do_update(
                    index_elements=[Decision.target],
                    set_={
                        "action": "ban",
                        "target_engines_json": sub_stmt.excluded.target_engines_json,
                        "expires_at": case(
                            (Decision.expires_at == 0, 0),
                            else_=scalar_max(
                                Decision.expires_at, sub_stmt.excluded.expires_at
                            ),
                        ),
                        "created_at": sub_stmt.excluded.created_at,
                    },
                ).returning(Decision.id)
            )
            record_decision_upsert(
                session,
                {
                    "id": decision_id,
                    "target": cidr_str,
                    "scope": "cidr",
                    "action": "ban",
                    "challenge_difficulty": 0,
                    "target_engines_json": sub_targets_json,
                    "source": "scenario",
                    "scenario": "subnet_escalation",
                    "reason": f"Subnet escalation ({distinct_count} banned hosts in {cidr_str})",
                    "expires_at": expires_at,
                },
                now=now,
            )
            session.add(
                Alert(
                    ip=cidr_str,
                    country="",
                    asn_org="",
                    scenario="subnet_escalation",
                    engine=engine,
                    node_name=node_name,
                    host=host,
                    events_count=distinct_count,
                    sample_urls_json="[]",
                    user_agent="",
                    ref_ids_json="[]",
                    decision_id=decision_id,
                    created_at=now,
                )
            )
        self._cache.mark_decisions_dirty()
        if self._notifier is not None:
            self._notifier.notify_ban(
                ip=cidr_str,
                scenario="subnet_escalation",
                duration_sec=SUBNET_BAN_DURATION_SEC,
                node_name=node_name,
                host=host,
                country="",
                asn_org="",
                engine=engine,
                target_engines=list(merged_targets),
            )

    def prune_windows(self, now: int | None = None) -> None:
        """No-op retained for backward compatibility; Redis key EXPIRE handles pruning."""
        return None


def _merge_limited(existing: list[str], incoming: list[str], limit: int) -> list[str]:
    out = list(existing)
    seen = set(out)
    for item in incoming:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
            if len(out) >= limit:
                break
    return out[:limit]
