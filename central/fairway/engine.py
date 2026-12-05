"""Behavioral detection engine: Redis sliding windows, progressive & /24 escalation."""

import ipaddress
import json
import re
import secrets
import time
from typing import Any

from sqlalchemy import select, text, update

from .db import scalar_max
from .models import Alert, Decision, OffenseHistory

STATIC_ASSET_RE = re.compile(
    r"\.(css|js|mjs|map|png|jpg|jpeg|gif|webp|avif|svg|ico|woff|woff2|ttf|eot|otf|mp4|webm|mp3)$",
    re.IGNORECASE,
)

MAX_DECISION_DURATION_SEC = 604800  # 7 days
OFFENSE_WINDOW_SEC = 86400  # 24 hours
SUBNET_WINDOW_SEC = 600  # 10 minutes
SUBNET_THRESHOLD = 5
SUBNET_BAN_DURATION_SEC = 7200  # 2 hours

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

redis.call('ZREMRANGEBYSCORE', zkey, '-inf', '(' .. tostring(cutoff))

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
if count >= threshold then
    local paths = redis.call('ZRANGE', zkey, 0, -1)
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
        self._subnet_window_script = self._redis.register_script(_LUA_SUBNET_WINDOW)

    def process_batch(self, node_name: str, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        scenarios = self._cache.get_scenarios()
        server_now = int(time.time())

        for ev in events:
            ip = str(ev.get("ip", "")).strip()
            if not ip or self._cache.is_allowlisted(ip):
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
            sample_url = _format_sample_url(path, query)

            # 1. URL Rule escalation (or deduplicated dry-run alert)
            if rule_id:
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
            static = is_static_asset(path)
            for sc in scenarios:
                if not sc["enabled"]:
                    continue
                if sc["ignore_static_assets"] and static:
                    continue
                inc_hosts = sc.get("include_hosts") or []
                if inc_hosts and not host_matches_patterns(host, inc_hosts):
                    continue
                exc_hosts = sc.get("exclude_hosts") or []
                if exc_hosts and host_matches_patterns(host, exc_hosts):
                    continue
                exc_paths = sc.get("exclude_paths") or []
                if exc_paths and path_matches_prefixes(path, exc_paths):
                    continue

                kind = sc["kind"]
                matched = False
                if kind == "404_probing":
                    matched = status == 404 and action != "blocked"
                elif kind == "auth_bruteforce":
                    matched = status in (401, 403) and rule_id == "" and action == "allow"
                elif kind == "crawl_non_statics":
                    matched = (not static) and action != "challenge_passed"
                elif kind == "rate_flood":
                    matched = action != "challenge_passed"
                elif kind == "5xx_abuse":
                    matched = 500 <= status <= 599 and action != "blocked"
                elif kind == "pow_abuse":
                    matched = action == "challenge_failed"

                if not matched:
                    continue

                win_sec = max(1, int(sc["window_sec"]))
                threshold = max(1, int(sc["threshold"]))
                zkey = self._redis.key("win", "sc", sc["id"], ip)

                if sc["distinct_paths"]:
                    hkey = self._redis.key("win", "scmeta", sc["id"], ip)
                    res = self._distinct_window_script(
                        keys=[zkey, hkey],
                        args=[
                            ts,
                            ts - win_sec,
                            threshold,
                            win_sec + 60,
                            path,
                            sample_url,
                            ref_id,
                        ],
                    )
                    triggered = int(res[0]) == 1
                    if triggered:
                        urls, refs, total_hits = _extract_distinct_meta(res[2] or [])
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
                    if sc["dry_run"]:
                        self._record_dry_run_alert(
                            ip=ip,
                            scenario=sc["id"],
                            node_name=node_name,
                            host=host,
                            ua=ua,
                            sample_urls=urls,
                            ref_ids=refs,
                            now=server_now,
                            events_count=total_hits,
                        )
                    else:
                        sc_action = sc.get("action") or "ban"
                        if sc_action not in ("ban", "challenge"):
                            sc_action = "ban"
                        self._trigger_decision(
                            ip=ip,
                            scenario=sc["id"],
                            reason=sc["name"],
                            source="scenario",
                            decision_action=sc_action,
                            base_duration=int(sc["ban_duration_sec"]),
                            node_name=node_name,
                            host=host,
                            ua=ua,
                            sample_urls=urls,
                            ref_ids=refs,
                            now=server_now,
                            events_count=total_hits,
                        )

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
    ) -> None:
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
        decision_action: str = "ban",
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
        country, asn_org = self._lookup_geo(ip)

        offense_count = 1
        final_duration = base_duration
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
                target_exp = 0 if base_duration == 0 else (now + base_duration)

                same_or_stronger = is_active and (
                    (existing_action == "ban" and decision_action == "challenge")
                    or (
                        existing_action == decision_action
                        and (exp == 0 or (target_exp != 0 and exp >= target_exp))
                    )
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

            if progressive and base_duration > 0:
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
            dec_stmt = self._db.upsert(Decision).values(
                target=ip,
                scope="ip",
                action=decision_action,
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
                        "scope": "ip",
                        "action": dec_stmt.excluded.action,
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

            session.add(
                Alert(
                    ip=ip,
                    country=country,
                    asn_org=asn_org,
                    scenario=scenario,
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
            )

        if subnet_enabled and decision_action == "ban":
            self._check_subnet_escalation(ip=ip, node_name=node_name, host=host, now=now)

    def _check_subnet_escalation(
        self, *, ip: str, node_name: str, host: str, now: int
    ) -> None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped

        prefix = 24 if addr.version == 4 else 48
        subnet = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
        if self._cache.subnet_overlaps_allowlist(subnet):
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
            sub_stmt = self._db.upsert(Decision).values(
                target=cidr_str,
                scope="cidr",
                action="ban",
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
                        "expires_at": scalar_max(
                            Decision.expires_at, sub_stmt.excluded.expires_at
                        ),
                        "created_at": sub_stmt.excluded.created_at,
                    },
                ).returning(Decision.id)
            )
            session.add(
                Alert(
                    ip=cidr_str,
                    country="",
                    asn_org="",
                    scenario="subnet_escalation",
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
