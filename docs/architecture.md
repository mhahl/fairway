# Fairway Architecture & Wire API

## System Overview

Fairway separates real-time HTTP enforcement from stateful behavioral analysis across two components:

```text
Internet Traffic
       │
       ▼
┌─────────────────────────────────────────┐
│  fairway-caddy (Edge Nodes, 1..N)       │
│  • Lock-free bart.Lite CIDR trie        │
│  • Compiled RE2 URL/header rules        │
│  • 60s local instant-ban cache          │
│  • /data/fairway/state.json.gz cache    │
│  • Ring-buffered async event flusher    │
└──────────┬───────────────────▲──────────┘
           │ POST /api/v1/events│ GET /api/v1/sync (ETag + gzip)
           │ (5s gzip batches)  │ (15s poll + heartbeat headers)
           ▼                    │
┌─────────────────────────────────────────┐
│  fairway-central (Single Container)     │
│  • oauth2-proxy (:5000) ─► UI auth      │
│  • Gunicorn (-w 1 --threads 8, :5001)   │
│    ├─ SyncCache (pre-gzipped RAM snap)  │
│    ├─ BehavioralEngine (sliding windows)│
│    ├─ HeartbeatTracker & Scheduler      │
│    ├─ GeoIPIndex (IPtoASN bisect RAM)   │
│    └─ Split SQLite WAL:                 │
│        • fairway.db (config/state)      │
│        • logs.db    (access logs)       │
└─────────────────────────────────────────┘
```

### Edge Request Hot Path (`fairway-caddy`)

Every incoming request is evaluated completely in memory with zero synchronous calls to `fairway-central`:

1. **ACME HTTP-01 check:** `GET`/`HEAD` requests matching strict `/.well-known/acme-challenge/<RFC8555-token>` always pass through.
2. **Client IP resolution:** If the immediate TCP peer is in `cloudflare_proxies`, `CF-Connecting-IP` is trusted; otherwise if the peer is in `trusted_proxies`, `X-Forwarded-For` headers are walked right-to-left until the first untrusted (or invalid) IP.
3. **Allowlist check:** Allowlisted IPs/CIDRs bypass all IP bans and URL rules.
4. **IP/CIDR ban check:** Checks the 60-second `localBanCache` and the compiled `bart.Lite` trie + exact IP map from the active `atomic.Pointer[MatcherState]`.
5. **URL/header rule check:** Evaluates compiled rules ordered by enforcement precedence (`instant_ban` > `block_and_count` > `log_only` > `dry_run`). An `instant_ban` match immediately inserts the client IP into `localBanCache` for 60 seconds.
6. **Non-blocking telemetry:** Wraps the response writer to record final status code (including Caddy `HandlerError` statuses) and latency without buffering the body, then pushes an `AccessEvent` into an 8,192-slot channel.

---

## Why Gunicorn Runs with `-w 1 --threads 8`

`fairway-central` intentionally runs a **single Gunicorn worker process with 8 threads** (`gunicorn -w 1 --threads 8`) instead of multiple forked processes. Do **not** increase `-w` above `1`:

1. **Shared in-memory state:** `SyncCache` (pre-collapsed CIDRs, bisect blocklist index, pre-gzipped sync snapshot), `BehavioralEngine` (cross-node sliding-window counters), `HeartbeatTracker` (batched node counters), `EnrollRateLimiter`, and `GeoIPIndex` all live in process memory. Multiple workers would fragment sliding windows, cause inconsistent ETags, and duplicate RAM usage.
2. **Single background scheduler:** `Scheduler` runs one daemon thread (plus a bounded 2-worker network `ThreadPoolExecutor` for feed/GeoIP/Cloudflare refreshes) and `Notifier` runs one delivery worker thread. Multiple Gunicorn workers would spawn duplicate schedulers racing on feed refreshes, log pruning, and alert delivery.
3. **SQLite WAL write serialization:** With one process, `DatabaseManager` serializes transactions cleanly via `threading.RLock` (`fairway_tx` / `logs_tx`) without multi-process `SQLITE_BUSY` contention, while concurrent read threads serve `/api/v1/sync` from RAM without hitting SQLite at all.

---

## Split SQLite WAL Storage

`FAIRWAY_DATA_DIR` (default `/data`) stores two independent SQLite databases in WAL mode:

- **`fairway.db`** — Control-plane state: `nodes`, `decisions`, `alerts`, `blocklists`, `blocklist_entries`, `url_rules`, `scenarios`, `allowlists` (allowlist + trusted/Cloudflare proxies), `settings`, and `offenses`. Small, high-value, and backed up via `/settings/backup/db`.
- **`logs.db`** — High-volume `access_logs` telemetry table, pruned hourly in 5,000-row chunks according to `log_retention_days`. Keeping access logs in a separate database prevents heavy log writes and retention deletes from blocking control-plane transactions or bloating backups.

---

## Wire API Contract (`/api/v1/*`)

All `/api/v1/*` endpoints bypass `oauth2-proxy` (`--skip-auth-regex=^/api/v1/`).

### 1. Node Enrollment — `POST /api/v1/nodes/enroll`

Unauthenticated by API key; authenticates using the shared fleet `enroll_token`. Rate-limited per client IP (10 failures per 300s window → `429`).

**Request JSON:**
```json
{
  "enroll_token": "enr_...",
  "node_name": "edge-eu-01",
  "caddy_version": "v2.9.1",
  "plugin_version": "0.1.0"
}
```

**Response (`200 OK`):**
```json
{
  "node_id": "nd_...",
  "api_key": "sk_node_...",
  "status": "active"
}
```

- `status` is `"active"` when `auto_approve_nodes=true` or `"pending"` otherwise.
- Re-enrolling an existing `revoked` node is rejected (`403`) until an administrator explicitly re-activates it in the console.
- Edge nodes persist credentials atomically to `/data/fairway/credentials.json` (`0600`).

### 2. State Sync & Heartbeat — `GET /api/v1/sync`

Authenticated via `Authorization: Bearer sk_node_...`.

**Request Headers sent by `fairway-caddy`:**

| Header | Description |
|---|---|
| `Authorization` | `Bearer <node_api_key>` |
| `Accept-Encoding` | `gzip` |
| `If-None-Match` | Quoted ETag of the node's currently loaded snapshot (e.g. `"v12-a1b2c3d4"`) |
| `X-Fairway-ETag` | Unquoted ETag currently active on the node (recorded for fleet drift visibility) |
| `X-Fairway-Blocked-Delta` | Requests blocked since last successful sync |
| `X-Fairway-Requests-Delta` | Total requests observed since last successful sync |
| `X-Fairway-Dropped-Events` | Access events dropped due to full ring buffer or failed flushes since last successful sync |

**Responses:**
- `304 Not Modified` (with `ETag` header) when `If-None-Match` matches the current `SyncCache` snapshot.
- `200 OK` (`Content-Type: application/json`, `Content-Encoding: gzip`, `ETag: "<etag>"`) with the compiled snapshot:
  ```json
  {
    "etag": "v12-a1b2c3d4",
    "trusted_proxies": ["10.0.0.0/8", "173.245.48.0/20"],
    "cloudflare_proxies": ["173.245.48.0/20", "2400:cb00::/32"],
    "allowlist": ["192.168.1.0/24"],
    "decisions": {
      "ips": ["203.0.113.10"],
      "cidrs": ["198.51.100.0/24"]
    },
    "url_rules": [
      {
        "id": "env_secrets",
        "target": "path_and_query",
        "header_name": "",
        "match_type": "prefix",
        "patterns": ["/.env"],
        "methods": [],
        "include_hosts": [],
        "exclude_hosts": [],
        "action": "instant_ban",
        "dry_run": false
      }
    ]
  }
  ```
  - `cloudflare_proxies` contains only auto-synced Cloudflare ranges so edge nodes trust `CF-Connecting-IP` strictly from Cloudflare peers, never from generic `trusted_proxies`.
  - `decisions` already has all active blocklists and bans collapsed and allowlisted ranges subtracted.
- `401 Unauthorized`: Unknown/rotated API key (triggers edge re-enrollment if the key matches the request's key).
- `403 Forbidden`: Node is `pending` or `revoked` (edge backs off to 60s poll intervals).

### 3. Event Telemetry Ingestion — `POST /api/v1/events`

Authenticated via `Authorization: Bearer sk_node_...`. Accepts JSON or `Content-Encoding: gzip` JSON (max 2 MB compressed, 16 MB decompressed, max 1,000 events per batch).

**Request JSON:**
```json
{
  "events": [
    {
      "ts": 1735689600,
      "ip": "203.0.113.10",
      "host": "app.example.com",
      "method": "GET",
      "path": "/.env",
      "query": "",
      "status": 403,
      "latency_ms": 1,
      "ua": "curl/8.7.1",
      "rule_id": "env_secrets",
      "action": "block",
      "ref_id": "fw-a1b2c3d4"
    }
  ]
}
```

**Response (`202 Accepted`):** `{"accepted": 1}`

Central validates each event's IP and `ref_id`, enriches with GeoIP country/ASN, writes to `logs.db`, and feeds the batch into `BehavioralEngine` for scenario and rule-counter evaluation.
