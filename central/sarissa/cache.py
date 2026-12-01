"""Thread-safe pre-gzipped /api/v1/sync RAM snapshot, CIDR collapser, and ETag cache."""

from dataclasses import dataclass
import gzip
import hashlib
import ipaddress
import json
import threading
import time
from typing import Union

IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


@dataclass(frozen=True)
class SyncSnapshot:
    etag: str
    json_bytes: bytes
    gzip_bytes: bytes
    decision_ip_count: int
    decision_cidr_count: int
    url_rule_count: int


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
        self._lock = threading.RLock()
        self._dirty = True
        self._version = 0
        self._last_digest = ""
        self._snapshot: SyncSnapshot | None = None
        self._allow_v4: list[ipaddress.IPv4Network] = []
        self._allow_v6: list[ipaddress.IPv6Network] = []
        self._url_rules_by_id: dict[str, dict] = {}
        self._scenarios: list[dict] = []

    def mark_dirty(self) -> None:
        with self._lock:
            self._dirty = True

    def _rebuild_locked(self) -> None:
        conn = self._db.get_sarissa_conn()
        now = int(time.time())

        allow_rows = conn.execute(
            "SELECT cidr, kind FROM allowlists ORDER BY id"
        ).fetchall()
        trusted_proxies: list[str] = []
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
            if net.version == 4:
                allow_v4.append(net)
            else:
                allow_v6.append(net)

        allow_v4 = list(ipaddress.collapse_addresses(allow_v4)) if allow_v4 else []
        allow_v6 = list(ipaddress.collapse_addresses(allow_v6)) if allow_v6 else []

        # Collect active ban decisions + enabled blocklist entries
        cand_v4: list[ipaddress.IPv4Network] = []
        cand_v6: list[ipaddress.IPv6Network] = []

        dec_rows = conn.execute(
            """
            SELECT target FROM decisions
            WHERE action = 'ban' AND (expires_at = 0 OR expires_at > ?)
            """,
            (now,),
        ).fetchall()
        bl_rows = conn.execute(
            """
            SELECT be.target FROM blocklist_entries be
            JOIN blocklists b ON b.id = be.blocklist_id
            WHERE b.enabled = 1
            """
        ).fetchall()

        for row in (*dec_rows, *bl_rows):
            try:
                net = ipaddress.ip_network(row["target"], strict=False)
            except ValueError:
                continue
            if net.version == 4:
                cand_v4.append(net)
            else:
                cand_v6.append(net)

        # Collapse first so subtraction operates on minimal disjoint set
        if cand_v4:
            cand_v4 = list(ipaddress.collapse_addresses(cand_v4))
            cand_v4 = _subtract_allowlist(cand_v4, allow_v4)
            cand_v4 = list(ipaddress.collapse_addresses(cand_v4)) if cand_v4 else []
        if cand_v6:
            cand_v6 = list(ipaddress.collapse_addresses(cand_v6))
            cand_v6 = _subtract_allowlist(cand_v6, allow_v6)
            cand_v6 = list(ipaddress.collapse_addresses(cand_v6)) if cand_v6 else []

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

        # URL rules (all rules cached for engine; only enabled sent to Caddy)
        all_rule_rows = conn.execute("SELECT * FROM url_rules ORDER BY id").fetchall()
        url_rules_by_id: dict[str, dict] = {}
        sync_url_rules: list[dict] = []
        for r in all_rule_rows:
            rule_obj = {
                "id": r["id"],
                "name": r["name"],
                "category": r["category"],
                "target": r["target"],
                "match_type": r["match_type"],
                "patterns": json.loads(r["patterns_json"]),
                "exclude_hosts": json.loads(r["exclude_hosts_json"]),
                "action": r["action"],
                "count_threshold": int(r["count_threshold"]),
                "count_window_sec": int(r["count_window_sec"]),
                "ban_duration_sec": int(r["ban_duration_sec"]),
                "enabled": bool(r["enabled"]),
                "dry_run": bool(r["dry_run"]),
            }
            url_rules_by_id[r["id"]] = rule_obj
            if rule_obj["enabled"]:
                sync_url_rules.append(
                    {
                        "id": rule_obj["id"],
                        "name": rule_obj["name"],
                        "target": rule_obj["target"],
                        "match_type": rule_obj["match_type"],
                        "patterns": rule_obj["patterns"],
                        "exclude_hosts": rule_obj["exclude_hosts"],
                        "action": rule_obj["action"],
                        "dry_run": rule_obj["dry_run"],
                    }
                )

        sc_rows = conn.execute("SELECT * FROM scenarios ORDER BY id").fetchall()
        scenarios = [
            {
                "id": r["id"],
                "name": r["name"],
                "kind": r["kind"],
                "threshold": int(r["threshold"]),
                "window_sec": int(r["window_sec"]),
                "distinct_paths": bool(r["distinct_paths"]),
                "ignore_static_assets": bool(r["ignore_static_assets"]),
                "ban_duration_sec": int(r["ban_duration_sec"]),
                "enabled": bool(r["enabled"]),
                "dry_run": bool(r["dry_run"]),
            }
            for r in sc_rows
        ]

        # Canonical payload body (excluding etag) for content hash
        body_core = {
            "trusted_proxies": sorted(set(trusted_proxies)),
            "allowlist": sorted(set(allowlist_strs)),
            "decisions": {
                "ips": ips,
                "cidrs": cidrs,
            },
            "url_rules": sync_url_rules,
        }
        core_bytes = json.dumps(body_core, separators=(",", ":"), sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(core_bytes).hexdigest()[:8]

        if digest != self._last_digest or self._snapshot is None:
            self._version += 1
            self._last_digest = digest
            etag = f"v{self._version}-{digest}"
            full_payload = {"etag": etag, **body_core}
            json_bytes = json.dumps(full_payload, separators=(",", ":")).encode("utf-8")
            gzip_bytes = gzip.compress(json_bytes, compresslevel=6)
            self._snapshot = SyncSnapshot(
                etag=etag,
                json_bytes=json_bytes,
                gzip_bytes=gzip_bytes,
                decision_ip_count=len(ips),
                decision_cidr_count=len(cidrs),
                url_rule_count=len(sync_url_rules),
            )

        self._allow_v4 = allow_v4
        self._allow_v6 = allow_v6
        self._url_rules_by_id = url_rules_by_id
        self._scenarios = scenarios
        self._dirty = False

    def _ensure_fresh(self) -> None:
        with self._lock:
            if self._dirty or self._snapshot is None:
                self._rebuild_locked()

    def get_snapshot(self) -> SyncSnapshot:
        with self._lock:
            self._ensure_fresh()
            assert self._snapshot is not None
            return self._snapshot

    def get_etag(self) -> str:
        return self.get_snapshot().etag

    def is_allowlisted(self, ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        with self._lock:
            self._ensure_fresh()
            nets = self._allow_v4 if addr.version == 4 else self._allow_v6
            return any(addr in net for net in nets)

    def subnet_overlaps_allowlist(self, subnet: IPNet) -> bool:
        with self._lock:
            self._ensure_fresh()
            nets = self._allow_v4 if subnet.version == 4 else self._allow_v6
            return any(subnet.overlaps(net) for net in nets)

    def get_url_rule(self, rule_id: str) -> dict | None:
        with self._lock:
            self._ensure_fresh()
            return self._url_rules_by_id.get(rule_id)

    def get_scenarios(self) -> list[dict]:
        with self._lock:
            self._ensure_fresh()
            return list(self._scenarios)
