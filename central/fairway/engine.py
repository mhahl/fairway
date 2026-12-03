"""Behavioral detection engine: RAM sliding windows, progressive & /24 escalation."""

from collections import deque
import ipaddress
import json
import re
import threading
import time
from typing import Any

from sqlalchemy import select, update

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


class BehavioralEngine:
    """Thread-safe RAM sliding-window behavioral and URL-rule escalation engine."""

    def __init__(self, db, cache, geoip=None, notifier=None) -> None:
        self._db = db
        self._cache = cache
        self._geoip = geoip
        self._notifier = notifier
        self._lock = threading.Lock()
        # (ip, rule_id) -> deque[(ts, url, ref_id)]
        self._url_rule_windows: dict[tuple[str, str], deque[tuple[int, str, str]]] = {}
        # (ip, scenario_id) -> deque[(ts, path, url, ref_id)]
        self._scenario_windows: dict[tuple[str, str], deque[tuple[int, str, str, str]]] = {}
        # cidr_str -> deque[(ts, ip)]
        self._subnet_windows: dict[str, deque[tuple[int, str]]] = {}

    def process_batch(self, node_name: str, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        scenarios = self._cache.get_scenarios()

        with self._lock:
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
                        is_dry = bool(rule["dry_run"]) or (action in ("dry_run_rule", "dry_run_challenge"))
                        if is_dry:
                            self._record_dry_run_alert_locked(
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
                                self._trigger_decision_locked(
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
                                key = (ip, rule["id"])
                                dq = self._url_rule_windows.setdefault(key, deque())
                                dq.append((ts, sample_url, ref_id))
                                cutoff = ts - int(rule["count_window_sec"])
                                while dq and dq[0][0] < cutoff:
                                    dq.popleft()
                                if len(dq) >= int(rule["count_threshold"]):
                                    urls = [item[1] for item in dq][-10:]
                                    refs = [item[2] for item in dq if item[2]][-10:]
                                    cnt = len(dq)
                                    dq.clear()
                                    self._trigger_decision_locked(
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

                # 2. Behavioral Scenarios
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
                        matched = status == 404
                    elif kind == "auth_bruteforce":
                        matched = status in (401, 403) and rule_id == "" and action == "allow"
                    elif kind == "crawl_non_statics":
                        matched = (not static) and action != "challenge_passed"
                    elif kind == "rate_flood":
                        matched = action != "challenge_passed"
                    elif kind == "5xx_abuse":
                        matched = 500 <= status <= 599
                    elif kind == "pow_abuse":
                        matched = action == "challenge_failed"

                    if not matched:
                        continue

                    s_key = (ip, sc["id"])
                    dq = self._scenario_windows.setdefault(s_key, deque())
                    dq.append((ts, path, sample_url, ref_id))
                    cutoff = ts - int(sc["window_sec"])
                    while dq and dq[0][0] < cutoff:
                        dq.popleft()

                    if sc["distinct_paths"]:
                        count = len({item[1] for item in dq})
                    else:
                        count = len(dq)

                    if count >= int(sc["threshold"]):
                        urls = []
                        seen_u: set[str] = set()
                        for item in reversed(dq):
                            if item[2] not in seen_u:
                                seen_u.add(item[2])
                                urls.append(item[2])
                            if len(urls) >= 10:
                                break
                        urls.reverse()
                        refs = [item[3] for item in dq if item[3]][-10:]
                        total_hits = len(dq)
                        dq.clear()
                        if sc["dry_run"]:
                            self._record_dry_run_alert_locked(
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
                            self._trigger_decision_locked(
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

    def _record_dry_run_alert_locked(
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
        with self._db.fairway_session() as session:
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
            with self._db.fairway_tx() as session:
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

        country, asn_org = self._lookup_geo(ip)
        with self._db.fairway_tx() as session:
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

    def _trigger_decision_locked(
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
        with self._db.fairway_session() as session:
            existing = session.scalar(select(Decision).where(Decision.target == ip))
        if existing is not None:
            exp = int(existing.expires_at)
            is_active = exp == 0 or exp > now
            existing_action = existing.action or "ban"
            target_exp = 0 if base_duration == 0 else (now + base_duration)

            # Hard ban always supersedes challenge; never downgrade an active ban to challenge.
            same_or_stronger = (
                is_active
                and (
                    (existing_action == "ban" and decision_action == "challenge")
                    or (
                        existing_action == decision_action
                        and (exp == 0 or (target_exp != 0 and exp >= target_exp))
                    )
                )
            )
            if same_or_stronger:
                with self._db.fairway_session() as session:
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
                    with self._db.fairway_tx() as session:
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

        progressive = self._db.get_setting("progressive_bans", "true").lower() == "true"
        subnet_enabled = (
            self._db.get_setting("subnet_escalation_enabled", "false").lower() == "true"
        )
        country, asn_org = self._lookup_geo(ip)

        offense_count = 1
        final_duration = base_duration
        with self._db.fairway_tx() as session:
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
            self._check_subnet_escalation_locked(ip=ip, node_name=node_name, host=host, now=now)

    def _check_subnet_escalation_locked(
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
        cidr_str = str(subnet)

        dq = self._subnet_windows.setdefault(cidr_str, deque())
        dq.append((now, str(addr)))
        cutoff = now - SUBNET_WINDOW_SEC
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        distinct_ips = {item[1] for item in dq}
        if len(distinct_ips) < SUBNET_THRESHOLD:
            return
        if self._cache.subnet_overlaps_allowlist(subnet):
            return

        dq.clear()
        expires_at = now + SUBNET_BAN_DURATION_SEC
        with self._db.fairway_tx() as session:
            sub_stmt = self._db.upsert(Decision).values(
                target=cidr_str,
                scope="cidr",
                action="ban",
                reason=f"Subnet escalation ({len(distinct_ips)} banned hosts in {cidr_str})",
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
                    events_count=len(distinct_ips),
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
        now = int(time.time()) if now is None else now
        scenarios_by_id = {
            sc["id"]: max(1, int(sc["window_sec"]))
            for sc in self._cache.get_scenarios()
        }
        with self._lock:
            for key in list(self._url_rule_windows.keys()):
                _, rule_id = key
                rule = self._cache.get_url_rule(rule_id)
                window_sec = max(1, int(rule["count_window_sec"])) if rule is not None else 3600
                dq = self._url_rule_windows[key]
                while dq and (now - dq[0][0]) > window_sec:
                    dq.popleft()
                if not dq:
                    self._url_rule_windows.pop(key, None)

            for key in list(self._scenario_windows.keys()):
                _, scenario_id = key
                window_sec = scenarios_by_id.get(scenario_id, 3600)
                dq = self._scenario_windows[key]
                while dq and (now - dq[0][0]) > window_sec:
                    dq.popleft()
                if not dq:
                    self._scenario_windows.pop(key, None)

            for key in list(self._subnet_windows.keys()):
                dq = self._subnet_windows[key]
                while dq and (now - dq[0][0]) > SUBNET_WINDOW_SEC:
                    dq.popleft()
                if not dq:
                    self._subnet_windows.pop(key, None)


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
