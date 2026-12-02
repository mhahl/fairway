"""IPtoASN GeoIP & ASN enrichment with O(log N) bisect lookup."""

from bisect import bisect_right
import gzip
import ipaddress
import logging
import os
import threading
import time
import urllib.request

logger = logging.getLogger(__name__)

IPTOASN_URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
REFRESH_AGE_SEC = 7 * 86400


class GeoIPIndex:
    """In-memory sorted integer-range index built from IPtoASN TSV gzip data."""

    def __init__(self, data_dir: str, url: str = IPTOASN_URL) -> None:
        self.data_dir = data_dir
        self.tsv_gz_path = os.path.join(data_dir, "ip2asn-combined.tsv.gz")
        self.url = url
        self._lock = threading.RLock()
        self._v4_starts: list[int] = []
        self._v4_ends: list[int] = []
        self._v4_vals: list[tuple[str, str]] = []
        self._v4_asns: list[int] = []
        self._v6_starts: list[int] = []
        self._v6_ends: list[int] = []
        self._v6_vals: list[tuple[str, str]] = []
        self._v6_asns: list[int] = []

    def load_cached(self) -> bool:
        """Load local cached TSV.gz if present."""
        if not os.path.exists(self.tsv_gz_path):
            return False
        try:
            with gzip.open(self.tsv_gz_path, "rt", encoding="utf-8", errors="replace") as fh:
                self.load_from_lines(fh)
            return True
        except Exception as exc:
            logger.warning("Failed to load cached GeoIP database %s: %s", self.tsv_gz_path, exc)
            return False

    def needs_refresh(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        if not os.path.exists(self.tsv_gz_path):
            return True
        try:
            mtime = os.path.getmtime(self.tsv_gz_path)
            return (now - mtime) >= REFRESH_AGE_SEC
        except OSError:
            return True

    def refresh(self, timeout: int = 30) -> bool:
        """Download ip2asn-combined.tsv.gz atomically and rebuild RAM index."""
        os.makedirs(self.data_dir, exist_ok=True)
        tmp_path = self.tsv_gz_path + ".tmp"
        try:
            req = urllib.request.Request(
                self.url, headers={"User-Agent": "fairway-central/0.1"}
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                with open(tmp_path, "wb") as out:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        out.write(chunk)
            os.replace(tmp_path, self.tsv_gz_path)
            return self.load_cached()
        except Exception as exc:
            logger.warning("Failed to refresh GeoIP database from %s: %s", self.url, exc)
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            return False

    def load_from_lines(self, lines) -> int:
        """Parse TSV lines (`start_ip\\tend_ip\\tasn\\tcc\\torg`) into sorted IPv4/IPv6 arrays."""
        v4_rows: list[tuple[int, int, tuple[str, str], int]] = []
        v6_rows: list[tuple[int, int, tuple[str, str], int]] = []

        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 5:
                continue
            start_s, end_s, asn_s, cc_s, org_s = parts[0], parts[1], parts[2], parts[3], parts[4]
            try:
                start_ip = ipaddress.ip_address(start_s)
                end_ip = ipaddress.ip_address(end_s)
            except ValueError:
                continue
            if start_ip.version != end_ip.version:
                continue

            cc = "" if cc_s in ("None", "ZZ", "-") else cc_s.upper()[:8]
            asn_num = 0
            try:
                asn_num = int(asn_s)
            except ValueError:
                asn_num = 0
            asn_org = ""
            if asn_num > 0:
                org_clean = "" if org_s in ("None", "Not routed") else org_s.strip()
                asn_org = f"AS{asn_num} {org_clean}".strip()

            entry = (int(start_ip), int(end_ip), (cc, asn_org), asn_num)
            if start_ip.version == 4:
                v4_rows.append(entry)
            else:
                v6_rows.append(entry)

        v4_rows.sort(key=lambda r: r[0])
        v6_rows.sort(key=lambda r: r[0])

        with self._lock:
            self._v4_starts = [r[0] for r in v4_rows]
            self._v4_ends = [r[1] for r in v4_rows]
            self._v4_vals = [r[2] for r in v4_rows]
            self._v4_asns = [r[3] for r in v4_rows]
            self._v6_starts = [r[0] for r in v6_rows]
            self._v6_ends = [r[1] for r in v6_rows]
            self._v6_vals = [r[2] for r in v6_rows]
            self._v6_asns = [r[3] for r in v6_rows]

        return len(v4_rows) + len(v6_rows)

    def is_loaded(self) -> bool:
        with self._lock:
            return bool(self._v4_starts or self._v6_starts)

    def cidrs_for_countries(self, codes: list[str]) -> list[tuple[str, str]]:
        """Compile IPv4/IPv6 CIDR entries for a set of ISO country codes."""
        want = {c.strip().upper() for c in codes if c.strip()}
        if not want:
            return []
        with self._lock:
            v4_starts, v4_ends, v4_vals = self._v4_starts, self._v4_ends, self._v4_vals
            v6_starts, v6_ends, v6_vals = self._v6_starts, self._v6_ends, self._v6_vals

        v4_nets: list[ipaddress.IPv4Network] = []
        v6_nets: list[ipaddress.IPv6Network] = []
        for start, end, (cc, _) in zip(v4_starts, v4_ends, v4_vals):
            if cc in want:
                for net in ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(start), ipaddress.IPv4Address(end)
                ):
                    if net.prefixlen >= 8:
                        v4_nets.append(net)
        for start, end, (cc, _) in zip(v6_starts, v6_ends, v6_vals):
            if cc in want:
                for net in ipaddress.summarize_address_range(
                    ipaddress.IPv6Address(start), ipaddress.IPv6Address(end)
                ):
                    if net.prefixlen >= 24:
                        v6_nets.append(net)
        return _collapse_geo_nets(v4_nets, v6_nets)

    def cidrs_for_asns(self, asns: list[str]) -> list[tuple[str, str]]:
        """Compile IPv4/IPv6 CIDR entries for a set of ASN numbers (e.g. 'AS14061' or '14061')."""
        want: set[int] = set()
        for raw in asns:
            tok = raw.strip().upper()
            if tok.startswith("AS"):
                tok = tok[2:]
            try:
                num = int(tok)
                if num > 0:
                    want.add(num)
            except ValueError:
                continue
        if not want:
            return []
        with self._lock:
            v4_starts, v4_ends, v4_asns = self._v4_starts, self._v4_ends, self._v4_asns
            v6_starts, v6_ends, v6_asns = self._v6_starts, self._v6_ends, self._v6_asns

        v4_nets: list[ipaddress.IPv4Network] = []
        v6_nets: list[ipaddress.IPv6Network] = []
        for start, end, asn_num in zip(v4_starts, v4_ends, v4_asns):
            if asn_num in want:
                for net in ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(start), ipaddress.IPv4Address(end)
                ):
                    if net.prefixlen >= 8:
                        v4_nets.append(net)
        for start, end, asn_num in zip(v6_starts, v6_ends, v6_asns):
            if asn_num in want:
                for net in ipaddress.summarize_address_range(
                    ipaddress.IPv6Address(start), ipaddress.IPv6Address(end)
                ):
                    if net.prefixlen >= 24:
                        v6_nets.append(net)
        return _collapse_geo_nets(v4_nets, v6_nets)

    def lookup(self, ip_str: str) -> tuple[str, str]:
        """Return (country_code, asn_org) for an IP address, or ('', '') if unknown."""
        try:
            addr = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return ("", "")

        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped

        target = int(addr)
        with self._lock:
            if addr.version == 4:
                starts, ends, vals = self._v4_starts, self._v4_ends, self._v4_vals
            else:
                starts, ends, vals = self._v6_starts, self._v6_ends, self._v6_vals

        if not starts:
            return ("", "")
        idx = bisect_right(starts, target) - 1
        if idx >= 0 and starts[idx] <= target <= ends[idx]:
            return vals[idx]
        return ("", "")


def _collapse_geo_nets(
    v4_nets: list[ipaddress.IPv4Network],
    v6_nets: list[ipaddress.IPv6Network],
) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if v4_nets:
        for net in ipaddress.collapse_addresses(v4_nets):
            out.append((str(net), "ip" if net.prefixlen == 32 else "cidr"))
    if v6_nets:
        for net in ipaddress.collapse_addresses(v6_nets):
            out.append((str(net), "ip" if net.prefixlen == 128 else "cidr"))
    return out
