"""HA Redis-coordinated pre-gzipped /api/v1/sync snapshot, CIDR collapser, and ETag cache."""

from bisect import bisect_right
from dataclasses import dataclass
import gzip
import hashlib
import ipaddress
import json
import logging
import re
import socket
import threading
import time
from typing import Union

from sqlalchemy import or_, select

from .models import Allowlist, Blocklist, BlocklistEntry, Decision, PowPolicy, Scenario, URLRule

logger = logging.getLogger(__name__)

IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
CF_AUTO_NOTE = "Cloudflare Edge (auto-synced)"

_GEN_FIELDS = ("allowlists", "rules", "blocklists", "pow", "snapshot")


class BlocklistCIDRIndex:
    """Sorted integer-range CIDR & exact-IP index over blocklist entries with O(P log N) bisect lookup."""

    def __init__(
        self,
        *,
        exact_v4: dict[int, list[tuple[str, str, str]]],
        exact_v6: dict[int, list[tuple[str, str, str]]],
        v4_buckets: list[tuple[list[int], list[int], list[list[tuple[str, str, str]]]]],
        v6_buckets: list[tuple[list[int], list[int], list[list[tuple[str, str, str]]]]],
    ) -> None:
        self._exact_v4 = exact_v4
        self._exact_v6 = exact_v6
        self._v4_buckets = v4_buckets
        self._v6_buckets = v6_buckets

    @classmethod
    def from_rows(cls, rows) -> "BlocklistCIDRIndex":
        exact_v4: dict[int, list[tuple[str, str, str]]] = {}
        exact_v6: dict[int, list[tuple[str, str, str]]] = {}
        v4_by_pfx: dict[int, dict[int, tuple[int, list[tuple[str, str, str]]]]] = {}
        v6_by_pfx: dict[int, dict[int, tuple[int, list[tuple[str, str, str]]]]] = {}

        for row in rows:
            feed_id = row["blocklist_id"]
            target = row["target"]
            scope = row["scope"]
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError:
                continue
            item = (feed_id, target, scope)
            start = int(net.network_address)
            if net.version == 4:
                if net.prefixlen == 32:
                    exact_v4.setdefault(start, []).append(item)
                else:
                    end = int(net.broadcast_address)
                    by_start = v4_by_pfx.setdefault(net.prefixlen, {})
                    bucket = by_start.get(start)
                    if bucket is None:
                        by_start[start] = (end, [item])
                    else:
                        bucket[1].append(item)
            else:
                if net.prefixlen == 128:
                    exact_v6.setdefault(start, []).append(item)
                else:
                    end = int(net.broadcast_address)
                    by_start = v6_by_pfx.setdefault(net.prefixlen, {})
                    bucket = by_start.get(start)
                    if bucket is None:
                        by_start[start] = (end, [item])
                    else:
                        bucket[1].append(item)

        def _compile(by_pfx):
            compiled = []
            for pfx in sorted(by_pfx.keys(), reverse=True):
                items_sorted = sorted(by_pfx[pfx].items(), key=lambda kv: kv[0])
                starts = [k for k, _ in items_sorted]
                ends = [v[0] for _, v in items_sorted]
                payloads = [v[1] for _, v in items_sorted]
                compiled.append((starts, ends, payloads))
            return compiled

        return cls(
            exact_v4=exact_v4,
            exact_v6=exact_v6,
            v4_buckets=_compile(v4_by_pfx),
            v6_buckets=_compile(v6_by_pfx),
        )

    def lookup(
        self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address
    ) -> list[tuple[str, str, str]]:
        """Return all (blocklist_id, target, scope) entries containing addr."""
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        ip_int = int(addr)
        matches: list[tuple[str, str, str]] = []
        if addr.version == 4:
            exact = self._exact_v4.get(ip_int)
            if exact:
                matches.extend(exact)
            buckets = self._v4_buckets
        else:
            exact = self._exact_v6.get(ip_int)
            if exact:
                matches.extend(exact)
            buckets = self._v6_buckets

        for starts, ends, payloads in buckets:
            idx = bisect_right(starts, ip_int) - 1
            if idx >= 0 and ip_int <= ends[idx]:
                matches.extend(payloads[idx])
        return matches


@dataclass(frozen=True)
class SyncSnapshot:
    etag: str
    json_bytes: bytes
    gzip_bytes: bytes
    decision_ip_count: int
    decision_cidr_count: int
    url_rule_count: int
    decision_challenge_ip_count: int = 0
    decision_challenge_cidr_count: int = 0
    pow_policy_count: int = 0


def _parse_cidr_interval(raw: str) -> tuple[int, int, int] | None:
    """Fast-path parse of an IP or CIDR string into (version, start_int, end_int)."""
    s = (raw or "").strip()
    if not s:
        return None
    if "/" in s:
        addr_part, pfx_part = s.split("/", 1)
        try:
            pfx = int(pfx_part)
        except ValueError:
            try:
                net = ipaddress.ip_network(s, strict=False)
            except ValueError:
                return None
            return (net.version, int(net.network_address), int(net.broadcast_address))
    else:
        addr_part = s
        pfx = -1

    if ":" not in addr_part:
        try:
            packed = socket.inet_pton(socket.AF_INET, addr_part)
        except OSError:
            return None
        if pfx == -1:
            pfx = 32
        elif pfx < 0 or pfx > 32:
            return None
        val = int.from_bytes(packed, "big")
        host_bits = 32 - pfx
        if host_bits == 0:
            return (4, val, val)
        mask = (1 << host_bits) - 1
        start = val & ~mask
        return (4, start, start | mask)

    try:
        packed = socket.inet_pton(socket.AF_INET6, addr_part)
    except OSError:
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            return None
        if net.version == 6 and net.network_address.ipv4_mapped is not None and net.prefixlen >= 96:
            v4_net = ipaddress.IPv4Network((net.network_address.ipv4_mapped, net.prefixlen - 96), strict=False)
            return (4, int(v4_net.network_address), int(v4_net.broadcast_address))
        return (net.version, int(net.network_address), int(net.broadcast_address))
    if pfx == -1:
        pfx = 128
    elif pfx < 0 or pfx > 128:
        return None
    val = int.from_bytes(packed, "big")
    # Unwrap IPv4-mapped IPv6 addresses/CIDRs (::ffff:a.b.c.d/96..128) to native IPv4 intervals.
    if (val >> 32) == 0xFFFF and pfx >= 96:
        v4_val = val & 0xFFFFFFFF
        v4_host_bits = 32 - (pfx - 96)
        if v4_host_bits == 0:
            return (4, v4_val, v4_val)
        v4_mask = (1 << v4_host_bits) - 1
        v4_start = v4_val & ~v4_mask
        return (4, v4_start, v4_start | v4_mask)
    host_bits = 128 - pfx
    if host_bits == 0:
        return (6, val, val)
    mask = (1 << host_bits) - 1
    start = val & ~mask
    return (6, start, start | mask)


def _merge_intervals(ivs: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort and coalesce overlapping or adjacent closed integer intervals in O(N log N)."""
    if len(ivs) <= 1:
        return list(ivs)
    ivs.sort()
    out: list[tuple[int, int]] = []
    cur_s, cur_e = ivs[0]
    for s, e in ivs[1:]:
        if s <= cur_e + 1:
            if e > cur_e:
                cur_e = e
        else:
            out.append((cur_s, cur_e))
            cur_s, cur_e = s, e
    out.append((cur_s, cur_e))
    return out


def _subtract_intervals(
    base: list[tuple[int, int]], sub: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    """Subtract sorted disjoint closed intervals `sub` from `base` in O(N + M) linear time."""
    if not base or not sub:
        return list(base)
    out: list[tuple[int, int]] = []
    j = 0
    m = len(sub)
    for s, e in base:
        cur = s
        while j < m and sub[j][1] < cur:
            j += 1
        k = j
        while k < m and sub[k][0] <= e:
            a, b = sub[k]
            if a > cur:
                out.append((cur, a - 1))
            if b >= e:
                cur = e + 1
                break
            if b + 1 > cur:
                cur = b + 1
            k += 1
        if cur <= e:
            out.append((cur, e))
    return out


def _intervals_to_ips_and_cidrs(
    ivs: list[tuple[int, int]],
    version: int,
    ips: list[str],
    cidrs: list[str],
) -> None:
    """Decompose sorted disjoint closed integer intervals directly into minimal IPs and CIDRs."""
    max_bits = 32 if version == 4 else 128
    addr_cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    for s, e in ivs:
        while s <= e:
            if s == e:
                ips.append(str(addr_cls(s)))
                break
            tz = (s & -s).bit_length() - 1 if s > 0 else max_bits
            span = (e - s + 1).bit_length() - 1
            hb = tz if tz < span else span
            if hb > max_bits:
                hb = max_bits
            if hb == 0:
                ips.append(str(addr_cls(s)))
            else:
                cidrs.append(f"{addr_cls(s)}/{max_bits - hb}")
            s += 1 << hb


def _subtract_allowlist(nets: list[IPNet], allows: list[IPNet]) -> list[IPNet]:
    """Subtract all allowlist networks from candidate block networks in O((N+M) log(N+M))."""
    if not nets or not allows:
        return nets

    out: list[IPNet] = []
    for version, net_cls, max_bits in (
        (4, ipaddress.IPv4Network, 32),
        (6, ipaddress.IPv6Network, 128),
    ):
        base_iv = _merge_intervals(
            [
                (int(n.network_address), int(n.broadcast_address))
                for n in nets
                if n.version == version
            ]
        )
        if not base_iv:
            continue
        sub_iv = _merge_intervals(
            [
                (int(a.network_address), int(a.broadcast_address))
                for a in allows
                if a.version == version
            ]
        )
        rem_iv = _subtract_intervals(base_iv, sub_iv)
        for s, e in rem_iv:
            while s <= e:
                tz = (s & -s).bit_length() - 1 if s > 0 else max_bits
                span = (e - s + 1).bit_length() - 1
                hb = tz if tz < span else span
                if hb > max_bits:
                    hb = max_bits
                out.append(net_cls((s, max_bits - hb), strict=False))
                s += 1 << hb
    return out


class SyncCache:
    """HA Redis-coordinated cache holding the compiled /api/v1/sync payload and rule lookups."""

    def __init__(self, db, redis_store, *, geoip=None) -> None:
        self._db = db
        self._redis = redis_store
        self._geoip = geoip
        self._state_lock = threading.RLock()
        self._build_lock = threading.Lock()

        # Redis keys
        self._k_gens = self._redis.key("cache", "gens")
        self._k_version = self._redis.key("sync", "version")
        self._k_etag = self._redis.key("sync", "etag")
        self._k_digest = self._redis.key("sync", "digest")
        self._k_payload_gz = self._redis.key("sync", "payload_gz")
        self._k_meta = self._redis.key("sync", "meta")
        self._build_lock_name = "sync_build"

        # Local per-pod cached generations (-1 forces initial load)
        self._local_allowlist_gen = -1
        self._local_rules_gen = -1
        self._local_blocklists_gen = -1
        self._local_pow_gen = -1
        self._local_snapshot_gen = -1

        self._snapshot: SyncSnapshot | None = None

        self._allow_v4: list[ipaddress.IPv4Network] = []
        self._allow_v6: list[ipaddress.IPv6Network] = []
        self._allow_v4_iv: list[tuple[int, int]] = []
        self._allow_v6_iv: list[tuple[int, int]] = []
        self._allowlist_strs: list[str] = []
        self._trusted_proxies: list[str] = []
        self._cloudflare_proxies: list[str] = []

        self._bl_v4_iv: list[tuple[int, int]] = []
        self._bl_v6_iv: list[tuple[int, int]] = []
        self._bl_chal_v4_iv: list[tuple[int, int]] = []
        self._bl_chal_v6_iv: list[tuple[int, int]] = []
        self._bl_cidr_index: BlocklistCIDRIndex | None = None
        self._bl_cidr_index_gen: int = -1
        self._feed_hits_cache_key: tuple[int, int] | None = None
        self._feed_hits_cache_val: dict[str, int] = {}

        self._url_rules_by_id: dict[str, dict] = {}
        self._sync_url_rules: list[dict] = []
        self._scenarios: list[dict] = []
        self._sync_pow: dict = {}

    def _bump_gens(self, *fields: str) -> None:
        pipe = self._redis.client.pipeline(transaction=False)
        for field in fields:
            pipe.hincrby(self._k_gens, field, 1)
        pipe.execute()

    def _read_gen(self, field: str) -> int:
        raw = self._redis.client.hget(self._k_gens, field)
        if raw is None:
            return 0
        try:
            return int(raw)
        except (TypeError, ValueError):
            return 0

    def _read_all_gens(self) -> dict[str, int]:
        raw = self._redis.client.hgetall(self._k_gens) or {}
        out: dict[str, int] = {}
        for field in _GEN_FIELDS:
            val = raw.get(field.encode("utf-8"))
            if val is None:
                val = raw.get(field)
            try:
                out[field] = int(val) if val is not None else 0
            except (TypeError, ValueError):
                out[field] = 0
        return out

    def mark_dirty(self) -> None:
        """Invalidate all cached layers across all replicas."""
        self._bump_gens("allowlists", "rules", "blocklists", "pow", "snapshot")

    def mark_decisions_dirty(self) -> None:
        """Invalidate only the compiled sync snapshot across all replicas."""
        self._bump_gens("snapshot")

    def mark_pow_dirty(self) -> None:
        """Invalidate PoW settings/policies and the compiled sync snapshot."""
        self._bump_gens("pow", "snapshot")

    def mark_rules_dirty(self) -> None:
        """Invalidate URL rules, scenarios, and the compiled sync snapshot."""
        self._bump_gens("rules", "snapshot")

    def mark_allowlists_dirty(self) -> None:
        """Invalidate allowlists/trusted proxies and the compiled sync snapshot."""
        self._bump_gens("allowlists", "snapshot")

    def mark_blocklists_dirty(self) -> None:
        """Invalidate pre-collapsed blocklist CIDRs and the compiled sync snapshot."""
        self._bump_gens("blocklists", "snapshot")

    def _ensure_allowlists_fresh(self, remote_gen: int | None = None) -> None:
        gen = self._read_gen("allowlists") if remote_gen is None else remote_gen
        with self._state_lock:
            if self._local_allowlist_gen == gen:
                return

        with self._db.fairway_session() as session:
            allow_rows = session.execute(
                select(Allowlist.cidr, Allowlist.kind, Allowlist.note).order_by(Allowlist.id)
            ).mappings().all()

        trusted_proxies: list[str] = []
        cloudflare_proxies: list[str] = []
        allowlist_strs: list[str] = []
        allow_v4: list[ipaddress.IPv4Network] = []
        allow_v6: list[ipaddress.IPv6Network] = []

        for row in allow_rows:
            try:
                net = ipaddress.ip_network(row["cidr"], strict=False)
            except ValueError:
                continue
            norm = str(net)
            allowlist_strs.append(norm)
            if row["kind"] == "trusted_proxy":
                trusted_proxies.append(norm)
                if (row["note"] or "") == CF_AUTO_NOTE:
                    cloudflare_proxies.append(norm)
            if net.version == 4:
                allow_v4.append(net)
            else:
                allow_v6.append(net)

        allow_v4 = list(ipaddress.collapse_addresses(allow_v4)) if allow_v4 else []
        allow_v6 = list(ipaddress.collapse_addresses(allow_v6)) if allow_v6 else []
        allow_v4_iv = _merge_intervals(
            [(int(n.network_address), int(n.broadcast_address)) for n in allow_v4]
        )
        allow_v6_iv = _merge_intervals(
            [(int(n.network_address), int(n.broadcast_address)) for n in allow_v6]
        )

        with self._state_lock:
            self._allow_v4 = allow_v4
            self._allow_v6 = allow_v6
            self._allow_v4_iv = allow_v4_iv
            self._allow_v6_iv = allow_v6_iv
            self._allowlist_strs = sorted(set(allowlist_strs))
            self._trusted_proxies = sorted(set(trusted_proxies))
            self._cloudflare_proxies = sorted(set(cloudflare_proxies))
            self._local_allowlist_gen = gen

    def _ensure_rules_fresh(self, remote_gen: int | None = None) -> None:
        gen = self._read_gen("rules") if remote_gen is None else remote_gen
        with self._state_lock:
            if self._local_rules_gen == gen:
                return

        with self._db.fairway_session() as session:
            all_rule_rows = session.scalars(select(URLRule).order_by(URLRule.id)).all()
            sc_rows = session.scalars(select(Scenario).order_by(Scenario.id)).all()
        url_rules_by_id: dict[str, dict] = {}
        sync_url_rules: list[dict] = []
        for r in all_rule_rows:
            rule_obj = {
                "id": r.id,
                "name": r.name,
                "category": r.category,
                "target": r.target,
                "header_name": r.header_name or "",
                "match_type": r.match_type,
                "negate": bool(getattr(r, "negate", 0)),
                "patterns": json.loads(r.patterns_json or "[]"),
                "methods": json.loads(r.methods_json or "[]"),
                "include_hosts": json.loads(r.include_hosts_json or "[]"),
                "exclude_hosts": json.loads(r.exclude_hosts_json or "[]"),
                "include_paths": json.loads(getattr(r, "include_paths_json", "[]") or "[]"),
                "exclude_paths": json.loads(getattr(r, "exclude_paths_json", "[]") or "[]"),
                "include_countries": json.loads(getattr(r, "include_countries_json", "[]") or "[]"),
                "exclude_countries": json.loads(getattr(r, "exclude_countries_json", "[]") or "[]"),
                "include_asns": json.loads(getattr(r, "include_asns_json", "[]") or "[]"),
                "exclude_asns": json.loads(getattr(r, "exclude_asns_json", "[]") or "[]"),
                "include_cidrs": json.loads(getattr(r, "include_cidrs_json", "[]") or "[]"),
                "exclude_cidrs": json.loads(getattr(r, "exclude_cidrs_json", "[]") or "[]"),
                "action": r.action,
                "block_status": int(getattr(r, "block_status", 0) or 0),
                "challenge_difficulty": int(r.challenge_difficulty or 0),
                "rate_limit_requests": int(getattr(r, "rate_limit_requests", 0) or 0),
                "rate_limit_window_sec": int(getattr(r, "rate_limit_window_sec", 0) or 0),
                "count_threshold": int(r.count_threshold),
                "count_window_sec": int(r.count_window_sec),
                "ban_duration_sec": int(r.ban_duration_sec),
                "expires_at": int(getattr(r, "expires_at", 0) or 0),
                "enabled": bool(r.enabled),
                "dry_run": bool(r.dry_run),
            }
            url_rules_by_id[r.id] = rule_obj
            if rule_obj["enabled"]:
                sync_url_rules.append(
                    {
                        "id": rule_obj["id"],
                        "name": rule_obj["name"],
                        "target": rule_obj["target"],
                        "header_name": rule_obj["header_name"],
                        "match_type": rule_obj["match_type"],
                        "negate": rule_obj["negate"],
                        "patterns": rule_obj["patterns"],
                        "methods": rule_obj["methods"],
                        "include_hosts": rule_obj["include_hosts"],
                        "exclude_hosts": rule_obj["exclude_hosts"],
                        "include_paths": rule_obj["include_paths"],
                        "exclude_paths": rule_obj["exclude_paths"],
                        "include_countries": rule_obj["include_countries"],
                        "exclude_countries": rule_obj["exclude_countries"],
                        "include_asns": rule_obj["include_asns"],
                        "exclude_asns": rule_obj["exclude_asns"],
                        "include_cidrs": rule_obj["include_cidrs"],
                        "exclude_cidrs": rule_obj["exclude_cidrs"],
                        "action": rule_obj["action"],
                        "block_status": rule_obj["block_status"],
                        "challenge_difficulty": rule_obj["challenge_difficulty"],
                        "rate_limit_requests": rule_obj["rate_limit_requests"],
                        "rate_limit_window_sec": rule_obj["rate_limit_window_sec"],
                        "expires_at": rule_obj["expires_at"],
                        "dry_run": rule_obj["dry_run"],
                    }
                )

        def _compile_networks(raw_list: list[str]) -> tuple:
            nets = []
            for raw in raw_list:
                try:
                    nets.append(ipaddress.ip_network(str(raw).strip(), strict=False))
                except ValueError:
                    continue
            return tuple(nets)

        def _compile_regex(pat: str) -> re.Pattern | None:
            p = (pat or "").strip()
            if not p:
                return None
            try:
                return re.compile(p)
            except re.error:
                return None

        scenarios: list[dict] = []
        for r in sc_rows:
            match_cfg = json.loads(getattr(r, "match_json", "{}") or "{}")
            if not isinstance(match_cfg, dict):
                match_cfg = {}
            raw_metric = str(getattr(r, "metric", "count") or "count").strip().lower()
            dist_paths = bool(r.distinct_paths)
            if dist_paths and raw_metric == "count":
                raw_metric = "distinct_paths"
            elif raw_metric == "distinct_paths":
                dist_paths = True

            top_methods = [str(m).strip().upper() for m in json.loads(getattr(r, "methods_json", "[]") or "[]") if str(m).strip()]
            match_methods = [str(m).strip().upper() for m in (match_cfg.get("methods") or []) if str(m).strip()]
            eff_methods = match_methods if (top_methods and match_methods and set(top_methods) & set(match_methods)) else (top_methods or match_methods)

            inc_paths = [str(p).strip() for p in json.loads(getattr(r, "include_paths_json", "[]") or "[]") if str(p).strip()]
            exc_paths = [str(p).strip() for p in json.loads(r.exclude_paths_json or "[]") if str(p).strip()]
            inc_cc = [str(c).strip().upper() for c in json.loads(getattr(r, "include_countries_json", "[]") or "[]") if str(c).strip()]
            exc_cc = [str(c).strip().upper() for c in json.loads(getattr(r, "exclude_countries_json", "[]") or "[]") if str(c).strip()]
            inc_asns = [str(a).strip().upper() for a in json.loads(getattr(r, "include_asns_json", "[]") or "[]") if str(a).strip()]
            exc_asns = [str(a).strip().upper() for a in json.loads(getattr(r, "exclude_asns_json", "[]") or "[]") if str(a).strip()]
            inc_cidrs = [str(c).strip() for c in json.loads(getattr(r, "include_cidrs_json", "[]") or "[]") if str(c).strip()]
            exc_cidrs = [str(c).strip() for c in json.loads(getattr(r, "exclude_cidrs_json", "[]") or "[]") if str(c).strip()]

            num_cfg = match_cfg.get("numerator") if isinstance(match_cfg.get("numerator"), dict) else {}

            scenarios.append(
                {
                    "id": r.id,
                    "name": r.name,
                    "category": str(getattr(r, "category", "behavioral") or "behavioral"),
                    "kind": r.kind,
                    "group_by": str(getattr(r, "group_by", "ip") or "ip").strip().lower(),
                    "metric": raw_metric,
                    "match": match_cfg,
                    "threshold": int(r.threshold),
                    "window_sec": int(r.window_sec),
                    "distinct_paths": dist_paths,
                    "ignore_static_assets": bool(r.ignore_static_assets),
                    "methods": top_methods,
                    "include_hosts": json.loads(r.include_hosts_json or "[]"),
                    "exclude_hosts": json.loads(r.exclude_hosts_json or "[]"),
                    "include_paths": inc_paths,
                    "exclude_paths": exc_paths,
                    "include_countries": inc_cc,
                    "exclude_countries": exc_cc,
                    "include_asns": inc_asns,
                    "exclude_asns": exc_asns,
                    "include_cidrs": inc_cidrs,
                    "exclude_cidrs": exc_cidrs,
                    "action": (r.action or "ban"),
                    "challenge_difficulty": int(r.challenge_difficulty or 0),
                    "ban_duration_sec": int(r.ban_duration_sec),
                    "cooldown_sec": int(getattr(r, "cooldown_sec", 0) or 0),
                    "expires_at": int(getattr(r, "expires_at", 0) or 0),
                    "enabled": bool(r.enabled),
                    "dry_run": bool(r.dry_run),
                    "_methods_set": frozenset(eff_methods),
                    "_inc_countries_set": frozenset(inc_cc),
                    "_exc_countries_set": frozenset(exc_cc),
                    "_inc_asns_set": frozenset(inc_asns),
                    "_exc_asns_set": frozenset(exc_asns),
                    "_inc_cidr_nets": _compile_networks(inc_cidrs),
                    "_exc_cidr_nets": _compile_networks(exc_cidrs),
                    "_path_regex": _compile_regex(str(match_cfg.get("path_regex") or "")),
                    "_query_regex": _compile_regex(str(match_cfg.get("query_regex") or "")),
                    "_num_path_regex": _compile_regex(str(num_cfg.get("path_regex") or "")),
                    "_num_query_regex": _compile_regex(str(num_cfg.get("query_regex") or "")),
                }
            )

        with self._state_lock:
            self._url_rules_by_id = url_rules_by_id
            self._sync_url_rules = sync_url_rules
            self._scenarios = scenarios
            self._local_rules_gen = gen

    def _ensure_pow_fresh(self, remote_gen: int | None = None) -> None:
        gen = self._read_gen("pow") if remote_gen is None else remote_gen
        with self._state_lock:
            if self._local_pow_gen == gen:
                return

        settings = self._db.get_all_settings()

        def _int_s(key: str, default: int, lo: int, hi: int) -> int:
            try:
                v = int(str(settings.get(key, default)).strip())
            except (TypeError, ValueError):
                v = default
            return max(lo, min(hi, v))

        with self._db.fairway_session() as session:
            pol_rows = session.scalars(
                select(PowPolicy).where(PowPolicy.enabled == 1).order_by(PowPolicy.id)
            ).all()
        policies: list[dict] = []
        for r in pol_rows:
            pol_mode = str(r.mode or "auto").strip().lower()
            if pol_mode not in ("auto", "interactive"):
                pol_mode = "auto"
            policies.append(
                {
                    "id": r.id,
                    "name": r.name,
                    "difficulty": max(1, min(8, int(r.difficulty or 4))),
                    "mode": pol_mode,
                    "include_hosts": json.loads(r.include_hosts_json or "[]"),
                    "exclude_hosts": json.loads(r.exclude_hosts_json or "[]"),
                    "exempt_paths": json.loads(r.exempt_paths_json or "[]"),
                    "exempt_user_agents": json.loads(r.exempt_user_agents_json or "[]"),
                    "exempt_static_assets": bool(r.exempt_static_assets),
                    "dry_run": bool(r.dry_run),
                }
            )

        default_mode = str(settings.get("pow_default_mode", "auto") or "auto").strip().lower()
        if default_mode not in ("auto", "interactive"):
            default_mode = "auto"

        sync_pow = {
            "secret": str(settings.get("pow_secret", "") or ""),
            "default_difficulty": _int_s("pow_default_difficulty", 4, 1, 8),
            "default_mode": default_mode,
            "cookie_ttl_sec": _int_s("pow_cookie_ttl_sec", 86400, 60, 30 * 86400),
            "challenge_ttl_sec": _int_s("pow_challenge_ttl_sec", 300, 30, 3600),
            "page_title": str(
                settings.get("pow_page_title", "Verifying your browser")
                or "Verifying your browser"
            )[:120],
            "page_subtitle": str(
                settings.get(
                    "pow_page_subtitle",
                    "Please wait while we verify your browser.",
                )
                or "Please wait while we verify your browser."
            )[:240],
            "policies": policies,
        }

        with self._state_lock:
            self._sync_pow = sync_pow
            self._local_pow_gen = gen

    def _load_collapsed_blocklists(
        self,
    ) -> tuple[
        list[tuple[int, int]],
        list[tuple[int, int]],
        list[tuple[int, int]],
        list[tuple[int, int]],
    ]:
        with self._db.fairway_session() as session:
            bl_rows = session.execute(
                select(BlocklistEntry.target, Blocklist.action)
                .join(Blocklist, Blocklist.id == BlocklistEntry.blocklist_id)
                .where(Blocklist.enabled == 1)
            ).all()

        bl_v4: list[tuple[int, int]] = []
        bl_v6: list[tuple[int, int]] = []
        chal_v4: list[tuple[int, int]] = []
        chal_v6: list[tuple[int, int]] = []
        for target, raw_action in bl_rows:
            parsed = _parse_cidr_interval(target)
            if parsed is None:
                continue
            ver, start, end = parsed
            is_challenge = (raw_action or "ban") == "challenge"
            if ver == 4:
                (chal_v4 if is_challenge else bl_v4).append((start, end))
            else:
                (chal_v6 if is_challenge else bl_v6).append((start, end))

        return (
            _merge_intervals(bl_v4),
            _merge_intervals(bl_v6),
            _merge_intervals(chal_v4),
            _merge_intervals(chal_v6),
        )

    def _ensure_blocklists_fresh(self, remote_gen: int | None = None) -> None:
        gen = self._read_gen("blocklists") if remote_gen is None else remote_gen
        with self._state_lock:
            if self._local_blocklists_gen == gen:
                return
        bl_v4, bl_v6, chal_v4, chal_v6 = self._load_collapsed_blocklists()
        with self._state_lock:
            self._bl_v4_iv = bl_v4
            self._bl_v6_iv = bl_v6
            self._bl_chal_v4_iv = chal_v4
            self._bl_chal_v6_iv = chal_v6
            self._local_blocklists_gen = gen

    def _load_shared_snapshot(self, expected_snapshot_gen: int) -> SyncSnapshot | None:
        """Read compiled snapshot from Redis if it matches expected_snapshot_gen."""
        etag_b, _digest_b, gz_b, meta_b = self._redis.client.mget(
            self._k_etag, self._k_digest, self._k_payload_gz, self._k_meta
        )
        if not etag_b or not gz_b or not meta_b:
            return None
        try:
            meta = json.loads(meta_b.decode("utf-8"))
        except Exception:
            return None
        if int(meta.get("snapshot_gen", -1)) != expected_snapshot_gen:
            return None
        try:
            json_bytes = gzip.decompress(gz_b)
        except Exception:
            return None
        return SyncSnapshot(
            etag=etag_b.decode("utf-8"),
            json_bytes=json_bytes,
            gzip_bytes=bytes(gz_b),
            decision_ip_count=int(meta.get("decision_ip_count", 0)),
            decision_cidr_count=int(meta.get("decision_cidr_count", 0)),
            url_rule_count=int(meta.get("url_rule_count", 0)),
            decision_challenge_ip_count=int(meta.get("decision_challenge_ip_count", 0)),
            decision_challenge_cidr_count=int(meta.get("decision_challenge_cidr_count", 0)),
            pow_policy_count=int(meta.get("pow_policy_count", 0)),
        )

    def _build_snapshot_locked(self) -> SyncSnapshot:
        """Rebuild or load the compiled snapshot under local + Redis distributed lock."""
        for _attempt in range(4):
            gens = self._read_all_gens()
            target_gen = gens["snapshot"]

            with self._state_lock:
                if self._snapshot is not None and self._local_snapshot_gen == target_gen:
                    return self._snapshot

            shared = self._load_shared_snapshot(target_gen)
            if shared is not None:
                with self._state_lock:
                    self._snapshot = shared
                    self._local_snapshot_gen = target_gen
                return shared

            with self._redis.distributed_lock(
                self._build_lock_name, ttl_sec=30, wait_sec=10.0
            ) as acquired:
                if not acquired:
                    gens = self._read_all_gens()
                    shared = self._load_shared_snapshot(gens["snapshot"])
                    if shared is not None:
                        with self._state_lock:
                            self._snapshot = shared
                            self._local_snapshot_gen = gens["snapshot"]
                        return shared
                    logger.warning(
                        "Timed out acquiring sync snapshot build lock (%s); retrying",
                        self._build_lock_name,
                    )
                    continue

                # Re-check inside distributed lock in case another replica just built it
                gens = self._read_all_gens()
                target_gen = gens["snapshot"]
                shared = self._load_shared_snapshot(target_gen)
                if shared is not None:
                    with self._state_lock:
                        self._snapshot = shared
                        self._local_snapshot_gen = target_gen
                    return shared

                self._ensure_allowlists_fresh(gens["allowlists"])
                self._ensure_rules_fresh(gens["rules"])
                self._ensure_pow_fresh(gens["pow"])
                self._ensure_blocklists_fresh(gens["blocklists"])

                with self._state_lock:
                    allow_v4_iv = list(self._allow_v4_iv)
                    allow_v6_iv = list(self._allow_v6_iv)
                    allowlist_strs = list(self._allowlist_strs)
                    trusted_proxies = list(self._trusted_proxies)
                    cloudflare_proxies = list(self._cloudflare_proxies)
                    sync_url_rules = list(self._sync_url_rules)
                    sync_pow = dict(self._sync_pow)
                    cand_v4_iv = list(self._bl_v4_iv)
                    cand_v6_iv = list(self._bl_v6_iv)
                    cand_chal_v4_iv = list(self._bl_chal_v4_iv)
                    cand_chal_v6_iv = list(self._bl_chal_v6_iv)

                now = int(time.time())
                with self._db.fairway_session() as session:
                    dec_rows = session.execute(
                        select(
                            Decision.target,
                            Decision.action,
                            Decision.challenge_difficulty,
                        ).where(
                            Decision.action.in_(("ban", "challenge")),
                            or_(Decision.expires_at == 0, Decision.expires_at > now),
                        )
                    ).all()

                has_dec_v4 = has_dec_v6 = has_dec_chal_v4 = has_dec_chal_v6 = False
                challenge_difficulties: dict[str, int] = {}
                for target, dec_action, dec_chal_diff in dec_rows:
                    parsed = _parse_cidr_interval(target)
                    if parsed is None:
                        continue
                    ver, start, end = parsed
                    is_challenge = dec_action == "challenge"
                    if is_challenge and int(dec_chal_diff or 0) > 0:
                        norm_diff = max(1, min(8, int(dec_chal_diff)))
                        prev_d = challenge_difficulties.get(target, 0)
                        if norm_diff > prev_d:
                            challenge_difficulties[target] = norm_diff
                    if ver == 4:
                        if is_challenge:
                            cand_chal_v4_iv.append((start, end))
                            has_dec_chal_v4 = True
                        else:
                            cand_v4_iv.append((start, end))
                            has_dec_v4 = True
                    else:
                        if is_challenge:
                            cand_chal_v6_iv.append((start, end))
                            has_dec_chal_v6 = True
                        else:
                            cand_v6_iv.append((start, end))
                            has_dec_v6 = True

                if cand_v4_iv:
                    if has_dec_v4:
                        cand_v4_iv = _merge_intervals(cand_v4_iv)
                    cand_v4_iv = _subtract_intervals(cand_v4_iv, allow_v4_iv)
                if cand_v6_iv:
                    if has_dec_v6:
                        cand_v6_iv = _merge_intervals(cand_v6_iv)
                    cand_v6_iv = _subtract_intervals(cand_v6_iv, allow_v6_iv)

                if cand_chal_v4_iv:
                    if has_dec_chal_v4:
                        cand_chal_v4_iv = _merge_intervals(cand_chal_v4_iv)
                    cand_chal_v4_iv = _subtract_intervals(cand_chal_v4_iv, allow_v4_iv)
                    if cand_chal_v4_iv and cand_v4_iv:
                        cand_chal_v4_iv = _subtract_intervals(cand_chal_v4_iv, cand_v4_iv)
                if cand_chal_v6_iv:
                    if has_dec_chal_v6:
                        cand_chal_v6_iv = _merge_intervals(cand_chal_v6_iv)
                    cand_chal_v6_iv = _subtract_intervals(cand_chal_v6_iv, allow_v6_iv)
                    if cand_chal_v6_iv and cand_v6_iv:
                        cand_chal_v6_iv = _subtract_intervals(cand_chal_v6_iv, cand_v6_iv)

                ips: list[str] = []
                cidrs: list[str] = []
                _intervals_to_ips_and_cidrs(cand_v4_iv, 4, ips, cidrs)
                _intervals_to_ips_and_cidrs(cand_v6_iv, 6, ips, cidrs)

                challenge_ips: list[str] = []
                challenge_cidrs: list[str] = []
                _intervals_to_ips_and_cidrs(cand_chal_v4_iv, 4, challenge_ips, challenge_cidrs)
                _intervals_to_ips_and_cidrs(cand_chal_v6_iv, 6, challenge_ips, challenge_cidrs)

                active_sync_rules = [
                    r
                    for r in sync_url_rules
                    if not (r.get("expires_at", 0) > 0 and r["expires_at"] <= now)
                ]
                used_countries: set[str] = set()
                used_asns: set[str] = set()
                for r in active_sync_rules:
                    for cc in r.get("include_countries") or []:
                        if cc:
                            used_countries.add(str(cc).strip().upper())
                    for cc in r.get("exclude_countries") or []:
                        if cc:
                            used_countries.add(str(cc).strip().upper())
                    for asn in r.get("include_asns") or []:
                        if asn:
                            used_asns.add(str(asn).strip().upper())
                    for asn in r.get("exclude_asns") or []:
                        if asn:
                            used_asns.add(str(asn).strip().upper())

                geo_cidrs: dict[str, list[str]] = {}
                asn_cidrs: dict[str, list[str]] = {}
                if self._geoip is not None and (used_countries or used_asns):
                    for cc in sorted(used_countries):
                        geo_cidrs[cc] = [
                            cidr for cidr, _ in self._geoip.cidrs_for_countries([cc])
                        ]
                    for asn in sorted(used_asns):
                        asn_cidrs[asn] = [
                            cidr for cidr, _ in self._geoip.cidrs_for_asns([asn])
                        ]

                decisions_payload: dict[str, Any] = {
                    "ips": ips,
                    "cidrs": cidrs,
                    "challenge_ips": challenge_ips,
                    "challenge_cidrs": challenge_cidrs,
                }
                if challenge_difficulties:
                    decisions_payload["challenge_difficulties"] = dict(
                        sorted(challenge_difficulties.items())
                    )

                body_core = {
                    "trusted_proxies": trusted_proxies,
                    "cloudflare_proxies": cloudflare_proxies,
                    "allowlist": allowlist_strs,
                    "decisions": decisions_payload,
                    "url_rules": active_sync_rules,
                    "geo_cidrs": geo_cidrs,
                    "asn_cidrs": asn_cidrs,
                    "pow": sync_pow,
                }
                core_bytes = json.dumps(
                    body_core, separators=(",", ":"), sort_keys=True
                ).encode("utf-8")
                digest = hashlib.sha256(core_bytes).hexdigest()[:8]

                meta_dict = {
                    "snapshot_gen": target_gen,
                    "decision_ip_count": len(ips),
                    "decision_cidr_count": len(cidrs),
                    "url_rule_count": len(active_sync_rules),
                    "decision_challenge_ip_count": len(challenge_ips),
                    "decision_challenge_cidr_count": len(challenge_cidrs),
                    "pow_policy_count": len(sync_pow.get("policies", [])),
                }
                meta_bytes = json.dumps(meta_dict, separators=(",", ":")).encode("utf-8")

                prev_etag_b, prev_digest_b, prev_gz_b = self._redis.client.mget(
                    self._k_etag, self._k_digest, self._k_payload_gz
                )
                prev_digest = prev_digest_b.decode("utf-8") if prev_digest_b else ""

                if prev_digest == digest and prev_etag_b and prev_gz_b:
                    etag = prev_etag_b.decode("utf-8")
                    gzip_bytes = bytes(prev_gz_b)
                    json_bytes = gzip.decompress(gzip_bytes)
                    self._redis.client.set(self._k_meta, meta_bytes)
                else:
                    next_version = int(self._redis.client.incr(self._k_version))
                    etag = f"v{next_version}-{digest}"
                    full_payload = {"etag": etag, **body_core}
                    json_bytes = json.dumps(full_payload, separators=(",", ":")).encode("utf-8")
                    gzip_bytes = gzip.compress(json_bytes, compresslevel=6)
                    pipe = self._redis.client.pipeline(transaction=True)
                    pipe.set(self._k_etag, etag.encode("utf-8"))
                    pipe.set(self._k_digest, digest.encode("utf-8"))
                    pipe.set(self._k_payload_gz, gzip_bytes)
                    pipe.set(self._k_meta, meta_bytes)
                    pipe.execute()

                new_snapshot = SyncSnapshot(
                    etag=etag,
                    json_bytes=json_bytes,
                    gzip_bytes=gzip_bytes,
                    decision_ip_count=len(ips),
                    decision_cidr_count=len(cidrs),
                    url_rule_count=len(active_sync_rules),
                    decision_challenge_ip_count=len(challenge_ips),
                    decision_challenge_cidr_count=len(challenge_cidrs),
                    pow_policy_count=len(sync_pow.get("policies", [])),
                )
                with self._state_lock:
                    self._snapshot = new_snapshot
                    self._local_snapshot_gen = target_gen

                if self._read_gen("snapshot") == target_gen:
                    return new_snapshot

        shared = self._load_shared_snapshot(self._read_gen("snapshot"))
        if shared is not None:
            with self._state_lock:
                self._snapshot = shared
            return shared
        with self._state_lock:
            if self._snapshot is not None:
                return self._snapshot
        raise RuntimeError("Timed out acquiring sync snapshot build lock")

    def get_snapshot(self) -> SyncSnapshot:
        remote_gen = self._read_gen("snapshot")
        with self._state_lock:
            if self._snapshot is not None and self._local_snapshot_gen == remote_gen:
                return self._snapshot
        shared = self._load_shared_snapshot(remote_gen)
        if shared is not None:
            with self._state_lock:
                self._snapshot = shared
                self._local_snapshot_gen = remote_gen
            return shared
        with self._build_lock:
            return self._build_snapshot_locked()

    def get_etag(self, *, rebuild: bool = True) -> str:
        if not rebuild:
            raw_etag = self._redis.client.get(self._k_etag)
            if raw_etag:
                return raw_etag.decode("utf-8")
            with self._state_lock:
                if self._snapshot is not None:
                    return self._snapshot.etag
        return self.get_snapshot().etag

    def is_allowlisted(self, ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        self._ensure_allowlists_fresh()
        with self._state_lock:
            nets = self._allow_v4 if addr.version == 4 else self._allow_v6
        return any(addr in net for net in nets)

    def subnet_overlaps_allowlist(self, subnet: IPNet) -> bool:
        self._ensure_allowlists_fresh()
        with self._state_lock:
            nets = self._allow_v4 if subnet.version == 4 else self._allow_v6
        return any(subnet.overlaps(net) for net in nets)

    def get_blocklist_gen(self) -> int:
        return self._read_gen("blocklists")

    def get_blocklist_cidr_index(self) -> BlocklistCIDRIndex:
        """Return a cached O(P log N) bisect CIDR index over blocklist_entries, keyed by Redis blocklists gen."""
        gen = self.get_blocklist_gen()
        with self._state_lock:
            if self._bl_cidr_index is not None and self._bl_cidr_index_gen == gen:
                return self._bl_cidr_index

        with self._db.fairway_session() as session:
            rows = session.execute(
                select(BlocklistEntry.blocklist_id, BlocklistEntry.target, BlocklistEntry.scope)
            ).mappings().all()
        index = BlocklistCIDRIndex.from_rows(rows)
        with self._state_lock:
            self._bl_cidr_index = index
            self._bl_cidr_index_gen = gen
        return index

    def get_cached_feed_hits(self, bucket: int) -> dict[str, int] | None:
        gen = self.get_blocklist_gen()
        with self._state_lock:
            key = (gen, bucket)
            if self._feed_hits_cache_key == key:
                return dict(self._feed_hits_cache_val)
            return None

    def set_cached_feed_hits(self, gen: int, bucket: int, hits: dict[str, int]) -> None:
        with self._state_lock:
            self._feed_hits_cache_key = (gen, bucket)
            self._feed_hits_cache_val = dict(hits)

    def get_url_rule(self, rule_id: str) -> dict | None:
        self._ensure_rules_fresh()
        with self._state_lock:
            return self._url_rules_by_id.get(rule_id)

    def get_scenarios(self) -> list[dict]:
        self._ensure_rules_fresh()
        with self._state_lock:
            return list(self._scenarios)
