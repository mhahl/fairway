"""Thread-safe pre-gzipped /api/v1/sync RAM snapshot, CIDR collapser, and ETag cache."""

from bisect import bisect_right
from dataclasses import dataclass
import gzip
import hashlib
import ipaddress
import json
import threading
import time
from typing import Union

from sqlalchemy import or_, select

from .models import Allowlist, Blocklist, BlocklistEntry, Decision, PowPolicy, Scenario, URLRule

IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
CF_AUTO_NOTE = "Cloudflare Edge (auto-synced)"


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


def _subtract_allowlist(nets: list[IPNet], allows: list[IPNet]) -> list[IPNet]:
    """Subtract all allowlist networks from candidate block networks."""
    if not nets or not allows:
        return nets

    remaining = nets
    for allow in allows:
        next_remaining: list[IPNet] = []
        for net in remaining:
            if net.version != allow.version:
                next_remaining.append(net)
                continue
            if allow.supernet_of(net):
                # Entire blocked network is covered by allowlist; drop it.
                continue
            if allow.subnet_of(net):
                next_remaining.extend(net.address_exclude(allow))
            else:
                next_remaining.append(net)
        remaining = next_remaining
        if not remaining:
            break
    return remaining


class SyncCache:
    """Thread-safe cache holding the compiled /api/v1/sync payload and rule lookups."""

    def __init__(self, db) -> None:
        self._db = db
        self._state_lock = threading.RLock()
        self._build_lock = threading.Lock()

        self._allowlist_dirty = True
        self._rules_dirty = True
        self._blocklists_dirty = True
        self._pow_dirty = True
        self._snapshot_dirty = True

        self._allowlist_gen = 0
        self._rules_gen = 0
        self._blocklists_gen = 0
        self._pow_gen = 0
        self._snapshot_gen = 0

        self._version = 0
        self._last_digest = ""
        self._snapshot: SyncSnapshot | None = None

        self._allow_v4: list[ipaddress.IPv4Network] = []
        self._allow_v6: list[ipaddress.IPv6Network] = []
        self._allowlist_strs: list[str] = []
        self._trusted_proxies: list[str] = []
        self._cloudflare_proxies: list[str] = []

        self._bl_v4: list[ipaddress.IPv4Network] = []
        self._bl_v6: list[ipaddress.IPv6Network] = []
        self._bl_chal_v4: list[ipaddress.IPv4Network] = []
        self._bl_chal_v6: list[ipaddress.IPv6Network] = []
        self._bl_cidr_index: BlocklistCIDRIndex | None = None
        self._bl_cidr_index_gen: int = -1
        self._feed_hits_cache_key: tuple[int, int] | None = None
        self._feed_hits_cache_val: dict[str, int] = {}

        self._url_rules_by_id: dict[str, dict] = {}
        self._sync_url_rules: list[dict] = []
        self._scenarios: list[dict] = []
        self._sync_pow: dict = {}

    def mark_dirty(self) -> None:
        """Invalidate all cached layers (allowlists, rules, blocklists, pow, and sync snapshot)."""
        with self._state_lock:
            self._allowlist_dirty = True
            self._rules_dirty = True
            self._blocklists_dirty = True
            self._pow_dirty = True
            self._snapshot_dirty = True
            self._allowlist_gen += 1
            self._rules_gen += 1
            self._blocklists_gen += 1
            self._pow_gen += 1
            self._snapshot_gen += 1

    def mark_decisions_dirty(self) -> None:
        """Invalidate only the compiled sync snapshot (decisions changed; rules/allowlists/blocklists unchanged)."""
        with self._state_lock:
            self._snapshot_dirty = True
            self._snapshot_gen += 1

    def mark_pow_dirty(self) -> None:
        """Invalidate PoW settings/policies and the compiled sync snapshot."""
        with self._state_lock:
            self._pow_dirty = True
            self._snapshot_dirty = True
            self._pow_gen += 1
            self._snapshot_gen += 1

    def mark_rules_dirty(self) -> None:
        """Invalidate URL rules, scenarios, and the compiled sync snapshot."""
        with self._state_lock:
            self._rules_dirty = True
            self._snapshot_dirty = True
            self._rules_gen += 1
            self._snapshot_gen += 1

    def mark_allowlists_dirty(self) -> None:
        """Invalidate allowlists/trusted proxies and the compiled sync snapshot."""
        with self._state_lock:
            self._allowlist_dirty = True
            self._snapshot_dirty = True
            self._allowlist_gen += 1
            self._snapshot_gen += 1

    def mark_blocklists_dirty(self) -> None:
        """Invalidate pre-collapsed blocklist CIDRs and the compiled sync snapshot."""
        with self._state_lock:
            self._blocklists_dirty = True
            self._snapshot_dirty = True
            self._blocklists_gen += 1
            self._snapshot_gen += 1

    def _ensure_allowlists_fresh(self) -> None:
        with self._state_lock:
            if not self._allowlist_dirty:
                return
            gen = self._allowlist_gen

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

        with self._state_lock:
            self._allow_v4 = allow_v4
            self._allow_v6 = allow_v6
            self._allowlist_strs = sorted(set(allowlist_strs))
            self._trusted_proxies = sorted(set(trusted_proxies))
            self._cloudflare_proxies = sorted(set(cloudflare_proxies))
            if self._allowlist_gen == gen:
                self._allowlist_dirty = False

    def _ensure_rules_fresh(self) -> None:
        with self._state_lock:
            if not self._rules_dirty:
                return
            gen = self._rules_gen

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
                "patterns": json.loads(r.patterns_json),
                "methods": json.loads(r.methods_json or "[]"),
                "include_hosts": json.loads(r.include_hosts_json or "[]"),
                "exclude_hosts": json.loads(r.exclude_hosts_json or "[]"),
                "action": r.action,
                "challenge_difficulty": int(r.challenge_difficulty or 0),
                "count_threshold": int(r.count_threshold),
                "count_window_sec": int(r.count_window_sec),
                "ban_duration_sec": int(r.ban_duration_sec),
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
                        "patterns": rule_obj["patterns"],
                        "methods": rule_obj["methods"],
                        "include_hosts": rule_obj["include_hosts"],
                        "exclude_hosts": rule_obj["exclude_hosts"],
                        "action": rule_obj["action"],
                        "challenge_difficulty": rule_obj["challenge_difficulty"],
                        "dry_run": rule_obj["dry_run"],
                    }
                )

        scenarios = [
            {
                "id": r.id,
                "name": r.name,
                "kind": r.kind,
                "threshold": int(r.threshold),
                "window_sec": int(r.window_sec),
                "distinct_paths": bool(r.distinct_paths),
                "ignore_static_assets": bool(r.ignore_static_assets),
                "include_hosts": json.loads(r.include_hosts_json or "[]"),
                "exclude_hosts": json.loads(r.exclude_hosts_json or "[]"),
                "exclude_paths": json.loads(r.exclude_paths_json or "[]"),
                "action": (r.action or "ban"),
                "challenge_difficulty": int(r.challenge_difficulty or 0),
                "ban_duration_sec": int(r.ban_duration_sec),
                "enabled": bool(r.enabled),
                "dry_run": bool(r.dry_run),
            }
            for r in sc_rows
        ]

        with self._state_lock:
            self._url_rules_by_id = url_rules_by_id
            self._sync_url_rules = sync_url_rules
            self._scenarios = scenarios
            if self._rules_gen == gen:
                self._rules_dirty = False

    def _ensure_pow_fresh(self) -> None:
        with self._state_lock:
            if not self._pow_dirty:
                return
            gen = self._pow_gen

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
            policies.append(
                {
                    "id": r.id,
                    "name": r.name,
                    "difficulty": max(1, min(8, int(r.difficulty or 4))),
                    "include_hosts": json.loads(r.include_hosts_json or "[]"),
                    "exclude_hosts": json.loads(r.exclude_hosts_json or "[]"),
                    "exempt_paths": json.loads(r.exempt_paths_json or "[]"),
                    "exempt_user_agents": json.loads(r.exempt_user_agents_json or "[]"),
                    "exempt_static_assets": bool(r.exempt_static_assets),
                    "dry_run": bool(r.dry_run),
                }
            )

        sync_pow = {
            "secret": str(settings.get("pow_secret", "") or ""),
            "default_difficulty": _int_s("pow_default_difficulty", 4, 1, 8),
            "cookie_ttl_sec": _int_s("pow_cookie_ttl_sec", 86400, 60, 30 * 86400),
            "challenge_ttl_sec": _int_s("pow_challenge_ttl_sec", 300, 30, 3600),
            "page_title": str(settings.get("pow_page_title", "Verifying your browser") or "Verifying your browser")[:120],
            "page_subtitle": str(
                settings.get("pow_page_subtitle", "Automated anti-scraper check powered by Fairway.")
                or "Automated anti-scraper check powered by Fairway."
            )[:240],
            "policies": policies,
        }

        with self._state_lock:
            self._sync_pow = sync_pow
            if self._pow_gen == gen:
                self._pow_dirty = False

    def _load_collapsed_blocklists(
        self,
    ) -> tuple[
        list[ipaddress.IPv4Network],
        list[ipaddress.IPv6Network],
        list[ipaddress.IPv4Network],
        list[ipaddress.IPv6Network],
    ]:
        with self._db.fairway_session() as session:
            bl_rows = session.execute(
                select(BlocklistEntry.target, Blocklist.action)
                .join(Blocklist, Blocklist.id == BlocklistEntry.blocklist_id)
                .where(Blocklist.enabled == 1)
            ).mappings().all()

        bl_v4: list[ipaddress.IPv4Network] = []
        bl_v6: list[ipaddress.IPv6Network] = []
        chal_v4: list[ipaddress.IPv4Network] = []
        chal_v6: list[ipaddress.IPv6Network] = []
        for row in bl_rows:
            try:
                net = ipaddress.ip_network(row["target"], strict=False)
            except ValueError:
                continue
            is_challenge = (row["action"] or "ban") == "challenge"
            if net.version == 4:
                (chal_v4 if is_challenge else bl_v4).append(net)
            else:
                (chal_v6 if is_challenge else bl_v6).append(net)

        if bl_v4:
            bl_v4 = list(ipaddress.collapse_addresses(bl_v4))
        if bl_v6:
            bl_v6 = list(ipaddress.collapse_addresses(bl_v6))
        if chal_v4:
            chal_v4 = list(ipaddress.collapse_addresses(chal_v4))
        if chal_v6:
            chal_v6 = list(ipaddress.collapse_addresses(chal_v6))
        return bl_v4, bl_v6, chal_v4, chal_v6

    def _build_snapshot_locked(self) -> SyncSnapshot:
        """Rebuild the pre-gzipped sync snapshot under _build_lock without blocking hot lookups."""
        while True:
            with self._state_lock:
                if not self._snapshot_dirty and self._snapshot is not None:
                    return self._snapshot
                target_gen = self._snapshot_gen
                need_bl = self._blocklists_dirty
                bl_gen = self._blocklists_gen

            self._ensure_allowlists_fresh()
            self._ensure_rules_fresh()
            self._ensure_pow_fresh()

            if need_bl:
                bl_v4, bl_v6, chal_v4, chal_v6 = self._load_collapsed_blocklists()
                with self._state_lock:
                    self._bl_v4 = bl_v4
                    self._bl_v6 = bl_v6
                    self._bl_chal_v4 = chal_v4
                    self._bl_chal_v6 = chal_v6
                    if self._blocklists_gen == bl_gen:
                        self._blocklists_dirty = False

            with self._state_lock:
                allow_v4 = list(self._allow_v4)
                allow_v6 = list(self._allow_v6)
                allowlist_strs = list(self._allowlist_strs)
                trusted_proxies = list(self._trusted_proxies)
                cloudflare_proxies = list(self._cloudflare_proxies)
                sync_url_rules = list(self._sync_url_rules)
                sync_pow = dict(self._sync_pow)
                cand_v4 = list(self._bl_v4)
                cand_v6 = list(self._bl_v6)
                cand_chal_v4 = list(self._bl_chal_v4)
                cand_chal_v6 = list(self._bl_chal_v6)

            now = int(time.time())
            with self._db.fairway_session() as session:
                dec_rows = session.execute(
                    select(Decision.target, Decision.action).where(
                        Decision.action.in_(("ban", "challenge")),
                        or_(Decision.expires_at == 0, Decision.expires_at > now),
                    )
                ).mappings().all()

            for row in dec_rows:
                try:
                    net = ipaddress.ip_network(row["target"], strict=False)
                except ValueError:
                    continue
                is_challenge = row["action"] == "challenge"
                if net.version == 4:
                    (cand_chal_v4 if is_challenge else cand_v4).append(net)
                else:
                    (cand_chal_v6 if is_challenge else cand_v6).append(net)

            if cand_v4:
                cand_v4 = list(ipaddress.collapse_addresses(cand_v4))
                cand_v4 = _subtract_allowlist(cand_v4, allow_v4)
                cand_v4 = list(ipaddress.collapse_addresses(cand_v4)) if cand_v4 else []
            if cand_v6:
                cand_v6 = list(ipaddress.collapse_addresses(cand_v6))
                cand_v6 = _subtract_allowlist(cand_v6, allow_v6)
                cand_v6 = list(ipaddress.collapse_addresses(cand_v6)) if cand_v6 else []

            # Subtract allowlists AND active hard bans from challenge ranges (ban supersedes challenge).
            if cand_chal_v4:
                cand_chal_v4 = list(ipaddress.collapse_addresses(cand_chal_v4))
                cand_chal_v4 = _subtract_allowlist(cand_chal_v4, allow_v4)
                if cand_chal_v4 and cand_v4:
                    cand_chal_v4 = _subtract_allowlist(cand_chal_v4, cand_v4)
                cand_chal_v4 = list(ipaddress.collapse_addresses(cand_chal_v4)) if cand_chal_v4 else []
            if cand_chal_v6:
                cand_chal_v6 = list(ipaddress.collapse_addresses(cand_chal_v6))
                cand_chal_v6 = _subtract_allowlist(cand_chal_v6, allow_v6)
                if cand_chal_v6 and cand_v6:
                    cand_chal_v6 = _subtract_allowlist(cand_chal_v6, cand_v6)
                cand_chal_v6 = list(ipaddress.collapse_addresses(cand_chal_v6)) if cand_chal_v6 else []

            ips: list[str] = []
            cidrs: list[str] = []
            for net in cand_v4:
                if net.prefixlen == 32:
                    ips.append(str(net.network_address))
                else:
                    cidrs.append(str(net))
            for net in cand_v6:
                if net.prefixlen == 128:
                    ips.append(str(net.network_address))
                else:
                    cidrs.append(str(net))

            challenge_ips: list[str] = []
            challenge_cidrs: list[str] = []
            for net in cand_chal_v4:
                if net.prefixlen == 32:
                    challenge_ips.append(str(net.network_address))
                else:
                    challenge_cidrs.append(str(net))
            for net in cand_chal_v6:
                if net.prefixlen == 128:
                    challenge_ips.append(str(net.network_address))
                else:
                    challenge_cidrs.append(str(net))

            body_core = {
                "trusted_proxies": trusted_proxies,
                "cloudflare_proxies": cloudflare_proxies,
                "allowlist": allowlist_strs,
                "decisions": {
                    "ips": ips,
                    "cidrs": cidrs,
                    "challenge_ips": challenge_ips,
                    "challenge_cidrs": challenge_cidrs,
                },
                "url_rules": sync_url_rules,
                "pow": sync_pow,
            }
            core_bytes = json.dumps(body_core, separators=(",", ":"), sort_keys=True).encode("utf-8")
            digest = hashlib.sha256(core_bytes).hexdigest()[:8]

            with self._state_lock:
                need_new_snapshot = (digest != self._last_digest) or (self._snapshot is None)
                next_version = self._version + 1

            new_snapshot: SyncSnapshot | None = None
            if need_new_snapshot:
                etag = f"v{next_version}-{digest}"
                full_payload = {"etag": etag, **body_core}
                json_bytes = json.dumps(full_payload, separators=(",", ":")).encode("utf-8")
                gzip_bytes = gzip.compress(json_bytes, compresslevel=6)
                new_snapshot = SyncSnapshot(
                    etag=etag,
                    json_bytes=json_bytes,
                    gzip_bytes=gzip_bytes,
                    decision_ip_count=len(ips),
                    decision_cidr_count=len(cidrs),
                    url_rule_count=len(sync_url_rules),
                    decision_challenge_ip_count=len(challenge_ips),
                    decision_challenge_cidr_count=len(challenge_cidrs),
                    pow_policy_count=len(sync_pow.get("policies", [])),
                )

            with self._state_lock:
                if new_snapshot is not None:
                    self._version = next_version
                    self._last_digest = digest
                    self._snapshot = new_snapshot
                if self._snapshot_gen == target_gen:
                    self._snapshot_dirty = False
                    return self._snapshot

    def get_snapshot(self) -> SyncSnapshot:
        with self._state_lock:
            if not self._snapshot_dirty and self._snapshot is not None:
                return self._snapshot
        with self._build_lock:
            return self._build_snapshot_locked()

    def get_etag(self, *, rebuild: bool = True) -> str:
        if not rebuild:
            with self._state_lock:
                if self._snapshot is not None:
                    return self._snapshot.etag
        return self.get_snapshot().etag

    def is_allowlisted(self, ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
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
        with self._state_lock:
            return self._blocklists_gen

    def get_blocklist_cidr_index(self) -> BlocklistCIDRIndex:
        """Return a cached O(P log N) bisect CIDR index over blocklist_entries, keyed by blocklists_gen."""
        with self._state_lock:
            if (
                self._bl_cidr_index is not None
                and self._bl_cidr_index_gen == self._blocklists_gen
            ):
                return self._bl_cidr_index
            gen = self._blocklists_gen

        with self._db.fairway_session() as session:
            rows = session.execute(
                select(BlocklistEntry.blocklist_id, BlocklistEntry.target, BlocklistEntry.scope)
            ).mappings().all()
        index = BlocklistCIDRIndex.from_rows(rows)
        with self._state_lock:
            if self._blocklists_gen == gen:
                self._bl_cidr_index = index
                self._bl_cidr_index_gen = gen
        return index

    def get_cached_feed_hits(self, bucket: int) -> dict[str, int] | None:
        with self._state_lock:
            key = (self._blocklists_gen, bucket)
            if self._feed_hits_cache_key == key:
                return dict(self._feed_hits_cache_val)
            return None

    def set_cached_feed_hits(self, gen: int, bucket: int, hits: dict[str, int]) -> None:
        with self._state_lock:
            if self._blocklists_gen == gen:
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
