# Operations Runbook

## WAL-Safe Backup & Restore

Fairway stores control-plane state in `/data/fairway.db` (SQLite WAL mode) and high-volume access telemetry in `/data/logs.db`. Never copy a live SQLite `.db` file directly with `cp` while `fairway-central` is running, as uncommitted pages in `-wal` can produce a corrupt snapshot.

### Online Backup (Recommended)

1. **From the Web Console:** Open **Settings → Download Database Backup** (`GET /settings/backup/db`). This uses SQLite's online `sqlite3.Connection.backup()` API to create a consistent point-in-time copy of `fairway.db` and automatically scrubs `flask_secret_key` before download.
2. **From the CLI (scheduled cron / off-host backup):**
   ```bash
   docker exec fairway-central python3 -c "
   import sqlite3
   src = sqlite3.connect('/data/fairway.db')
   dst = sqlite3.connect('/tmp/fairway-backup.db')
   src.backup(dst)
   dst.close(); src.close()
   "
   docker cp fairway-central:/tmp/fairway-backup.db ./fairway-$(date +%F).db
   docker exec fairway-central rm -f /tmp/fairway-backup.db
   ```

> **Tip:** `logs.db` is ephemeral access telemetry and does not need to be backed up unless required for audit retention. Keep `/data/.oauth2_cookie_secret` (or `FAIRWAY_OIDC_COOKIE_SECRET`) backed up separately if you want existing OIDC browser sessions to survive a host rebuild.

### Restoring a Backup

1. Stop `fairway-central` cleanly so no process holds `/data/fairway.db` open.
2. Remove any existing WAL/SHM sidecar files before replacing the database:
   ```bash
   rm -f /path/to/data/fairway.db-wal /path/to/data/fairway.db-shm
   cp ./fairway-backup.db /path/to/data/fairway.db
   chown 999:999 /path/to/data/fairway.db   # match container 'fairway' UID/GID
   ```
3. Start `fairway-central`. On startup, a fresh `flask_secret_key` is generated automatically if it was scrubbed during backup (admins simply re-establish their Flask CSRF session transparently via `oauth2-proxy`).

---

## Node Lifecycle & Key Rotation

### Node States

| State | Behavior |
|---|---|
| `active` | Full access to `GET /api/v1/sync` and `POST /api/v1/events`. |
| `pending` | Created when `auto_approve_nodes=false`. Sync/events return `403`; the edge node stays fail-open and polls every 60s until approved in **Nodes**. |
| `revoked` | Sync/events immediately return `403`. **Revoked nodes cannot auto-reactivate via `/api/v1/nodes/enroll`** even if `auto_approve_nodes=true` — an administrator must explicitly re-activate or delete the node in the console. |

### Rotating Node API Keys

- **Single node re-key:** Deleting or rotating a node's credentials causes `GET /api/v1/sync` to return `401`. If the edge node still has a valid `FAIRWAY_ENROLL_TOKEN`, it clears the rejected key from memory and re-enrolls automatically, writing the new key atomically to `/data/fairway/credentials.json` (`0600`).
- **Rotating the fleet `FAIRWAY_ENROLL_TOKEN`:** Rotate the enrollment token in **Settings** whenever a host is decommissioned or compromised. Already-enrolled `active` nodes continue using their individual `sk_node_...` keys unaffected; only newly enrolling nodes need the new `FAIRWAY_ENROLL_TOKEN`.
- **Offline detection:** The background scheduler marks active nodes offline and fires an alert (if SMTP/Telegram notifications are enabled) if `last_seen` exceeds **120 seconds**.

---

## Blocklist Circuit Breakers & Force Sync

To prevent an upstream outage or corrupted feed from causing an outage across your fleet, every blocklist sync enforces strict circuit breakers:

| Guard | Threshold / Behavior |
|---|---|
| **Broad prefix guard** | Rejects IPv4 prefixes broader than `/8` (including `0.0.0.0/0`) and IPv6 prefixes broader than `/24` (including `::/0`). |
| **Empty feed guard** | Rejects a 0-entry response if the feed previously had `> 0` entries. |
| **Spike guard** | Rejects updates that jump **> 3×** when the previous count was `> 1,000` entries. |
| **Size & timeout guard** | Caps downloads at **25 MB** and **30s** per request. |
| **SSRF protection** | Resolves hostnames pre-connect and blocks private/loopback/link-local/reserved IPs. Redirects are validated per hop and never forward `auth_header` across hosts. |

When a circuit breaker trips, existing entries remain intact, `last_error` is recorded on the feed, and an alert notification is sent.

- **Force Sync:** If a legitimate feed growth (>3×) triggered the spike guard, use **Force Sync** on that feed in **Blocklists** to bypass `ETag`/`Last-Modified` caching and the spike guard for that refresh. (The broad-prefix and empty-feed guards still protect against `0.0.0.0/0` and blank payloads.)
- **Internal / Private Feeds:** If you host a blocklist on an internal RFC 1918 or loopback server, set `FAIRWAY_ALLOW_PRIVATE_FEEDS=true` on `fairway-central`.

---

## GeoIP & ASN Blocklists

Fairway downloads and caches the public IPtoASN dataset (`https://iptoasn.com/data/ip2asn-combined.tsv.gz`) in `/data/ip2asn-combined.tsv.gz`, refreshing it automatically every **7 days**.

- **Country blocklists (`geo_country`):** Specify comma- or space-separated 2-letter ISO 3166-1 alpha-2 codes (e.g. `KP, IR`).
- **ASN blocklists (`geo_asn`):** Specify ASN numbers with or without the `AS` prefix (e.g. `AS14061, 4134`).
- Entries are compiled directly from the local in-memory `GeoIPIndex` into collapsed IPv4/IPv6 CIDRs, run through the same allowlist subtraction as HTTP feeds, and pushed to edge nodes in `/api/v1/sync`.
- On a cold start with no cached `ip2asn-combined.tsv.gz`, allow a few seconds for the initial background download to finish before syncing a GeoIP/ASN feed.

---

## Tuning Dropped Events & Log Retention

### Investigating Dropped Events (`X-Fairway-Dropped-Events`)

Each `fairway-caddy` node buffers access events in an **8,192-event** in-memory channel and flushes gzipped batches of up to **250 events** every `FAIRWAY_FLUSH_INTERVAL` (default `5s`). If the channel overflows or `POST /api/v1/events` fails, the node increments `X-Fairway-Dropped-Events` (visible in the **Nodes → Security Engine Inspector** drawer).

To eliminate dropped events on high-traffic edges:

1. **Skip static asset telemetry:** Set `FAIRWAY_LOG_STATIC_ASSETS=false` on `fairway-caddy`. Allowed `<400` responses for `.css`, `.js`, images, fonts, and media are skipped before entering the event queue (blocked requests and `>=400` errors are still logged).
2. **Shorten flush interval:** Lower `FAIRWAY_FLUSH_INTERVAL` (e.g. `2s`) so batches drain faster during traffic bursts.
3. **Check central latency:** Ensure the edge-to-central network path is low-latency and that `fairway-central` storage is on local SSD/NVMe rather than slow networked filesystems (SQLite WAL performs best on local disk).

### Log Retention (`logs.db`)

- Configure **Log Retention (days)** in **Settings** (`log_retention_days`, default `7` days).
- `Scheduler` prunes expired rows from `access_logs` every **hour** in **5,000-row chunks** so cleanup never stalls incoming event ingestion.
- Behavioral repeat-offense history in `fairway.db` is pruned automatically after **7 days** of inactivity.
