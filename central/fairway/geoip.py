"""IPtoASN GeoIP & ASN enrichment backed by PostgreSQL system_blobs + Redis hot-reload."""

from bisect import bisect_right
import gzip
import hashlib
import io
import ipaddress
import logging
import threading
import time
import urllib.request

from sqlalchemy import select

from .models import SystemBlob

logger = logging.getLogger(__name__)

IPTOASN_URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
GEOIP_BLOB_KEY = "ip2asn_tsv_gz"
REFRESH_AGE_SEC = 7 * 86400
HOT_RELOAD_CHECK_INTERVAL_SEC = 30.0
MAX_GEOIP_BLOB_BYTES = 50 * 1024 * 1024  # 50 MB safety cap


class GeoIPIndex:
    """In-memory sorted integer-range index loaded from PostgreSQL system_blobs with Redis hot-reload."""

    def __init__(
        self,
        db=None,
        redis_store=None,
        *,
        url: str = IPTOASN_URL,
        reload_check_interval_sec: float = HOT_RELOAD_CHECK_INTERVAL_SEC,
    ) -> None:
        self._db = db
        self._redis = redis_store
        self.url = url
        self._reload_check_interval_sec = max(0.0, float(reload_check_interval_sec))
        self._k_sha256 = (
            self._redis.key("geoip", "sha256") if self._redis is not None else ""
        )

        self._lock = threading.RLock()
        self._reload_lock = threading.Lock()
        self._loaded_sha256: str = ""
        self._last_reload_check: float = 0.0

        self._v4_starts: list[int] = []
        self._v4_ends: list[int] = []
        self._v4_vals: list[tuple[str, str]] = []
        self._v4_asns: list[int] = []
        self._v6_starts: list[int] = []
        self._v6_ends: list[int] = []
        self._v6_vals: list[tuple[str, str]] = []
        self._v6_asns: list[int] = []

    @property
    def loaded_sha256(self) -> str:
        with self._lock:
            return self._loaded_sha256

    def load_from_gzip_bytes(self, raw_gz: bytes, *, sha256: str = "") -> bool:
        """Decompress gzipped IPtoASN TSV bytes in memory and populate lookup arrays."""
        if not raw_gz:
            return False
        digest = sha256 or hashlib.sha256(raw_gz).hexdigest()
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw_gz), mode="rb") as gz:
                with io.TextIOWrapper(gz, encoding="utf-8", errors="replace") as fh:
                    self.load_from_lines(fh)
            with self._lock:
                self._loaded_sha256 = digest
            return True
        except Exception as exc:
            logger.warning("Failed to load cached GeoIP database: %s", exc)
            return False

    def store_blob(self, raw_gz: bytes, *, now: int | None = None) -> str:
        """Validate, load into RAM, persist to PostgreSQL system_blobs, and publish sha256 to Redis."""
        digest = hashlib.sha256(raw_gz).hexdigest()
        if not self.load_from_gzip_bytes(raw_gz, sha256=digest):
            raise ValueError("Invalid gzipped IPtoASN GeoIP payload")
        ts = int(time.time()) if now is None else int(now)
        if self._db is not None:
            with self._db.fairway_tx() as session:
                stmt = self._db.upsert(SystemBlob).values(
                    key=GEOIP_BLOB_KEY,
                    sha256=digest,
                    updated_at=ts,
                    data=raw_gz,
                )
                session.execute(
                    stmt.on_conflict_do_update(
                        index_elements=[SystemBlob.key],
                        set_={
                            "sha256": stmt.excluded.sha256,
                            "updated_at": stmt.excluded.updated_at,
                            "data": stmt.excluded.data,
                        },
                    )
                )
        if self._redis is not None:
            self._redis.client.set(self._k_sha256, digest.encode("utf-8"))
        self._last_reload_check = time.monotonic()
        return digest

    def load_cached(self) -> bool:
        """Load cached IPtoASN gzip blob from PostgreSQL system_blobs (zero disk I/O)."""
        if self._db is None:
            return False
        try:
            with self._db.fairway_session() as session:
                blob = session.get(SystemBlob, GEOIP_BLOB_KEY)
        except Exception as exc:
            logger.warning("Failed to query GeoIP blob from PostgreSQL: %s", exc)
            return False
        if blob is None or not blob.data:
            return False
        ok = self.load_from_gzip_bytes(bytes(blob.data), sha256=blob.sha256 or "")
        if ok:
            if self._redis is not None and self._loaded_sha256:
                try:
                    self._redis.client.set(
                        self._k_sha256,
                        self._loaded_sha256.encode("utf-8"),
                        nx=True,
                    )
                except Exception as exc:
                    logger.warning("Failed to publish GeoIP sha256 to Redis: %s", exc)
            self._last_reload_check = time.monotonic()
        return ok

    def ensure_fresh(self, *, force_check: bool = False) -> bool:
        """Check Redis geoip:sha256 (debounced) and hot-reload from PostgreSQL if updated.

        Returns True if the in-memory index was reloaded, False otherwise.
        """
        if self._db is None:
            return False
        now_mono = time.monotonic()
        if (
            not force_check
            and self._last_reload_check > 0.0
            and (now_mono - self._last_reload_check) < self._reload_check_interval_sec
        ):
            return False

        with self._reload_lock:
            now_mono = time.monotonic()
            if (
                not force_check
                and self._last_reload_check > 0.0
                and (now_mono - self._last_reload_check) < self._reload_check_interval_sec
            ):
                return False
            self._last_reload_check = now_mono

            if self._redis is not None:
                try:
                    raw_sha = self._redis.client.get(self._k_sha256)
                except Exception as exc:
                    logger.warning("Failed to read GeoIP sha256 from Redis: %s", exc)
                    return False
                if raw_sha:
                    remote_sha = raw_sha.decode("utf-8", errors="replace")
                    if remote_sha == self._loaded_sha256 and self._is_loaded_raw():
                        return False
                    return self.load_cached()
                if not self._is_loaded_raw():
                    return self.load_cached()
                return False

            try:
                with self._db.fairway_session() as session:
                    remote_sha = session.scalar(
                        select(SystemBlob.sha256).where(SystemBlob.key == GEOIP_BLOB_KEY)
                    )
            except Exception as exc:
                logger.warning("Failed to check GeoIP sha256 in PostgreSQL: %s", exc)
                return False
            if remote_sha and (remote_sha != self._loaded_sha256 or not self._is_loaded_raw()):
                return self.load_cached()
            return False

    def needs_refresh(self, now: float | None = None) -> bool:
        """Return True if PostgreSQL system_blobs has no GeoIP blob or it is older than 7 days."""
        ts = time.time() if now is None else float(now)
        if self._db is None:
            return not self._is_loaded_raw()
        try:
            with self._db.fairway_session() as session:
                updated_at = session.scalar(
                    select(SystemBlob.updated_at).where(SystemBlob.key == GEOIP_BLOB_KEY)
                )
        except Exception:
            return True
        if updated_at is None:
            return True
        return (ts - int(updated_at)) >= REFRESH_AGE_SEC

    def refresh(self, timeout: int = 30) -> bool:
        """Download ip2asn-combined.tsv.gz in memory, store in PostgreSQL system_blobs, and update Redis."""
        try:
            req = urllib.request.Request(
                self.url, headers={"User-Agent": "fairway-central/0.1"}
            )
            chunks: list[bytes] = []
            total = 0
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_GEOIP_BLOB_BYTES:
                        raise ValueError(
                            f"GeoIP payload exceeded maximum size ({MAX_GEOIP_BLOB_BYTES} bytes)"
                        )
                    chunks.append(chunk)
            raw_gz = b"".join(chunks)
            self.store_blob(raw_gz)
            return True
        except Exception as exc:
            logger.warning("Failed to refresh GeoIP database from %s: %s", self.url, exc)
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
            start_s, end_s, asn_s, cc_s, org_s = (
                parts[0],
                parts[1],
                parts[2],
                parts[3],
                parts[4],
            )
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

    def _is_loaded_raw(self) -> bool:
        with self._lock:
            return bool(self._v4_starts or self._v6_starts)

    def is_loaded(self) -> bool:
        if self._db is not None:
            self.ensure_fresh()
        return self._is_loaded_raw()

    def cidrs_for_countries(self, codes: list[str]) -> list[tuple[str, str]]:
        """Compile IPv4/IPv6 CIDR entries for a set of ISO country codes."""
        if self._db is not None:
            self.ensure_fresh()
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
        if self._db is not None:
            self.ensure_fresh()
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
        if self._db is not None:
            self.ensure_fresh()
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
