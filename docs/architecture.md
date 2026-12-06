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
│  Ingress / OpenShift Route → Service    │
└───────────────────┬─────────────────────┘
                    │
        ┌───────────┴───────────┐
        ▼                       ▼
┌─────────────────────┐ ┌─────────────────────┐
│ fairway-central #1  │ │ fairway-central #2  │  ◄─ ConfigMaps & Secrets
│ • oauth2-proxy:5000 │ │ • oauth2-proxy:5000 │     (/etc/fairway/rules,
│ • Gunicorn    :5001 │ │ • Gunicorn    :5001 │      FAIRWAY_SETTING_*)
│ • Zero local disk   │ │ • Zero local disk   │
└──────────┬──────────┘ └──────────┬──────────┘
           └───────────┬───────────┘
           ┌───────────┴───────────┐
           ▼                       ▼
┌─────────────────────┐ ┌─────────────────────┐
│ Redis (StatefulSet) │ │ PostgreSQL (CNPG)   │
│ • Sliding windows   │ │ • Config, decisions │
│ • SyncCache & ETag  │ │ • Alerts, nodes     │
│ • Heartbeat deltas  │ │ • Access logs       │
│ • Rate limits/locks │ │ • GeoIP SystemBlob  │
└──────────▲──────────┘ └──────────▲──────────┘
           └───────────┬───────────┘
           ┌───────────┴───────────┐
           │ Kubernetes CronJobs   │
           │ (fairway.jobs CLI)    │
           │ • maintenance (1m)    │
           │ • feeds       (5m)    │
           │ • prune       (1h)    │
           │ • cloudflare  (daily) │
           │ • geoip       (weekly)│
           └───────────────────────┘
```

### Edge Request Hot Path (`fairway-caddy`)

Every incoming request is evaluated completely in memory with zero synchronous calls to `fairway-central`:

1. **ACME HTTP-01 check:** `GET`/`HEAD` requests matching strict `/.well-known/acme-challenge/<RFC8555-token>` always pass through.
2. **Client IP resolution:** If the immediate TCP peer is in `cloudflare_proxies`, `CF-Connecting-IP` is trusted; otherwise if the peer is in `trusted_proxies`, `X-Forwarded-For` headers are walked right-to-left until the first untrusted (or invalid) IP.
3. **Allowlist check:** Allowlisted IPs/CIDRs bypass all IP bans, URL rules, and PoW challenges.
4. **Hard IP/CIDR ban check:** Checks the 60-second `localBanCache` and the compiled `bart.Lite` trie + exact IP map from the active `atomic.Pointer[MatcherState]`. Hard bans always supersede PoW challenges (including `/.well-known/fairway/pow/verify`).
5. **Internal PoW Verify endpoint:** `POST /.well-known/fairway/pow/verify` verifies stateless HMAC-signed SHA-256 PoW solutions (`SHA-256(challenge:nonce)` with `N` leading hex zeros), checks the single-use replay cache, sets a host-only `HttpOnly` `SameSite=Lax` `_fairway_pow` cookie bound to `Host + User-Agent + /24 (IPv4) or /64 (IPv6)`, and never forwards to upstream.
6. **URL/header rule & unified PoW challenge gate:** Evaluates compiled rules ordered by enforcement precedence (`instant_ban` > `block_and_count` > `challenge` > `log_only` > `dry_run`), IP/CIDR `challenge` decisions/blocklists, and named Compute Challenge policies (`pow_policies`, most-specific host match wins: exact > wildcard > catch-all, supporting `auto` or `interactive` click-to-verify modes) / Caddyfile `fairway challenge [difficulty] [auto|interactive]`. Missing/invalid pass cookies receive a `200 OK` pure-JS Web Worker HTML interstitial (for browser `GET`s) or a strict `429 Too Many Requests` JSON denial (`{"error":"challenge_required","ref":"fw-..."}`) for non-HTML/non-`GET` clients.
7. **Non-blocking telemetry:** Wraps the response writer to record final status code (including Caddy `HandlerError` statuses) and latency without buffering the body, then pushes an `AccessEvent` into an 8,192-slot channel.

---

## Stateless Multi-Replica Control Plane (PostgreSQL + Redis)

`fairway-central` is designed to run horizontally scaled (`replicas >= 2`, with configurable `FAIRWAY_GUNICORN_WORKERS` and `FAIRWAY_GUNICORN_THREADS` and `--no-control-socket` for `readOnlyRootFilesystem: true`) with **zero local persistent volumes**. All cross-request mutable state is externalized to **Redis** and **PostgreSQL**:

| Component | Shared HA State Design |
|---|---|
| **`SyncCache`** (`cache.py`) | Redis Hash `cache:gens` (`allowlists`, `rules`, `blocklists`, `pow`, `snapshot`) + shared compiled snapshot (`sync:version` monotonic `INCR`, `sync:etag`, `sync:digest`, `sync:payload_gz`, `sync:meta`) guarded by distributed lock `lock:sync_build`. Every replica serves the exact same monotonic ETag (`vN-digest`), preventing ETag ping-pong on edge nodes and propagating UI or CronJob changes instantly across pods. |
| **`BehavioralEngine`** (`engine.py`) | Redis Sorted Sets (`ZSET`) with atomic Lua scripts and automatic `EXPIRE (window_sec + 60)` (`win:rule:{id}:{ip}`, `win:sc:{id}:{group_key}`, `win:scnum:{id}:{group_key}`, `win:subnet:{cidr}`). Evaluates both preset behavioral scenarios (`404_probing`, `auth_bruteforce`, etc.) and Tier-1 declarative custom detectors (`kind: custom` with `group_by` across `ip`/`subnet`/`ip_host`/`subnet_host`/`asn`, `metric` including `count`/`distinct_*`/`ratio`, `match` predicates, and `cooldown_sec`). |
| **`HeartbeatTracker`** (`api.py`) | Redis Hash `hb:node:{id}` + Set `hb:dirty` updated via atomic Lua scripts (`max(last_seen)`, `HINCRBY` counters, `synced_etag`). `get_overlay()` reads live cluster-wide counters from any pod; the `maintenance` CronJob atomically drains deltas to PostgreSQL (re-queuing on DB error). |
| **`EnrollRateLimiter`** (`api.py`) | Redis Sorted Set `rl:enroll:{ip}` with `EXPIRE 360`, enforcing the global 10 failures / 5 minutes limit across all replicas. |
| **`Notifier`** (`notifier.py`) | Redis cooldown `SET notify:cool:{ip}:{sc} 1 NX EX 900`, burst ZSET `notify:burst` + suppression key `notify:burst_suppressed`, and failing-feed deduplication Set `notify:failing_feeds`. Web pods deliver via a non-blocking worker thread; short-lived CronJobs run with `sync=True` so alerts flush before pod exit. |
| **`GeoIPIndex`** (`geoip.py`) | Gzipped IPtoASN TSV stored durably in PostgreSQL `system_blobs` (`key='ip2asn_tsv_gz'`) with Redis version key `geoip:sha256`. Web pods load directly from PostgreSQL on startup (no PVC, no internet call) and hot-reload in memory whenever the `geoip` or `feeds` CronJob updates `geoip:sha256`. |
| **Flask & OIDC Sessions** | `oauth2-proxy` uses encrypted browser cookies signed with a shared `FAIRWAY_OIDC_COOKIE_SECRET` across replicas (or optional Redis sessions via `FAIRWAY_OIDC_SESSION_STORE=redis`). Flask `secret_key` is auto-generated once in PostgreSQL (or overridden via `FAIRWAY_FLASK_SECRET_KEY`). |

### Health & Readiness Probes

- `GET /healthz`: Fast process liveness probe (`200 {"status": "ok"}`).
- `GET /readyz`: Verifies PostgreSQL (`SELECT 1`) and Redis (`PING`), returning `200 {"status": "ready", "postgres": "ok", "redis": "ok"}` or `503` when either dependency is unavailable. Both endpoints bypass UI auth and `oauth2-proxy`.

---

## PostgreSQL Storage, Advisory Locks & ConfigMap/Secret Overrides

PostgreSQL (`psycopg3` + SQLAlchemy 2.0) is the sole relational database (`FAIRWAY_DATABASE_URL`, with optional `FAIRWAY_LOGS_DATABASE_URL` to separate high-volume `access_logs` onto a dedicated instance):

- **Safe multi-replica startup:** Schema creation, idempotent migrations, default settings, and declarative YAML bootstrap execute under a PostgreSQL transaction-scoped advisory lock (`pg_advisory_xact_lock(hashtext('fairway_schema_init'))`) so pods starting concurrently never race.
- **Authoritative Kubernetes setting overrides:** Environment variables (`FAIRWAY_SETTING_<UPPER_KEY>` and dedicated secret vars `FAIRWAY_ENROLL_TOKEN`, `FAIRWAY_FLASK_SECRET_KEY`, `FAIRWAY_POW_SECRET`, `FAIRWAY_SMTP_PASSWORD`, `FAIRWAY_TELEGRAM_BOT_TOKEN`) take authoritative precedence over PostgreSQL `settings` rows. Secrets stay out of the database and are rendered read-only ("Managed via ConfigMap/Secret") in the Settings UI while unset keys remain UI-editable.
- **Declarative ConfigMap + Secret rules (`FAIRWAY_SEED_DIR`):** Accepts colon-separated directory/file paths (e.g. `/etc/fairway/rules:/etc/fairway/secret-rules`), recursively loading Kubernetes CRD YAML (`apiVersion: fairway.io/v1alpha1`: `FairwayURLRule`, `FairwayScenario`, `FairwayRuleSet`, `List`, etc., plus backward-compatible `version: 1` YAML) while skipping Kubernetes ConfigMap/Secret dot-symlinks (`..data`). Controlled by `FAIRWAY_CONFIG_SYNC_MODE`: `seed` (default — bootstrap only when empty), `merge` (upsert), or `reconcile` (replace). Canonical rules live in `deploy/k8s/base/rules/` and are packaged natively by Kustomize (`deploy/k8s/`).

---

## Kubernetes CronJobs (`python3 -m fairway.jobs`)

Scheduled maintenance is decoupled from web pods into stateless, Redis-locked CLI commands orchestrated by Kubernetes `CronJob`s (`concurrencyPolicy: Forbid`):

| Subcommand | Default Schedule | Responsibility |
|---|---|---|
| `maintenance` | `* * * * *` | Atomically flush Redis node heartbeats to PostgreSQL, delete expired decisions + invalidate `SyncCache`, detect active nodes offline `>120s` and send alerts. |
| `feeds` | `*/5 * * * *` | Refresh due enabled HTTP and GeoIP/ASN blocklists (auto-bootstrapping GeoIP into `system_blobs` on first run if empty), invalidate blocklists cache gen, and dispatch feed-error alerts. |
| `prune` | `15 * * * *` | Chunked retention cleanup for `access_logs`, `alerts`, and `offense_history`. |
| `cloudflare` | `0 3 * * *` | Sync Cloudflare IPv4/IPv6 ranges into `trusted_proxies` / `cloudflare_proxies` when `cloudflare_auto_sync=true`. |
| `geoip` | `0 4 * * 0` | Download `ip2asn-combined.tsv.gz`, upsert PostgreSQL `system_blobs`, update Redis `geoip:sha256`, and recompile enabled `geo_country` / `geo_asn` feeds. |
| `sync-config` | *(on-demand / Job)* | Apply YAML files from `FAIRWAY_SEED_DIR` according to `FAIRWAY_CONFIG_SYNC_MODE` (`seed`, `merge`, or `reconcile`). |

---

## Wire API Contract (`/api/v1/*`)

All `/api/v1/*` endpoints (along with `/healthz` and `/readyz`) bypass `oauth2-proxy`.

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
| `X-Fairway-Challenged-Delta` | PoW challenges issued since last successful sync |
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
      "cidrs": ["198.51.100.0/24"],
      "challenge_ips": ["198.51.100.42"],
      "challenge_cidrs": ["203.0.113.0/24"]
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
        "challenge_difficulty": 0,
        "dry_run": false
      }
    ],
    "pow": {
      "secret": "<64-hex-char fleet HMAC signing key>",
      "default_difficulty": 4,
      "default_mode": "auto",
      "cookie_ttl_sec": 86400,
      "challenge_ttl_sec": 300,
      "page_title": "Verifying your browser",
      "page_subtitle": "Automated anti-scraper check powered by Fairway.",
      "policies": [
        {
          "id": "pol_git",
          "name": "Git Compute Challenge",
          "difficulty": 5,
          "mode": "interactive",
          "include_hosts": ["git.example.com"],
          "exclude_hosts": [],
          "exempt_paths": ["/robots.txt", "/favicon.ico", "/.well-known/", "/healthz"],
          "exempt_user_agents": [],
          "exempt_static_assets": true,
          "dry_run": false
        }
      ]
    }
  }
  ```
  - `cloudflare_proxies` contains only auto-synced Cloudflare ranges so edge nodes trust `CF-Connecting-IP` strictly from Cloudflare peers, never from generic `trusted_proxies`.
  - `decisions` already has all active blocklists (`ban` and `challenge`) and decisions collapsed, with allowlisted ranges subtracted (and active hard bans subtracted from `challenge_*`).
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

Central validates each event's IP and `ref_id`, enriches with GeoIP country/ASN, writes to PostgreSQL (`access_logs`), and feeds the batch into the Redis-backed `BehavioralEngine` for cross-replica scenario and rule-counter evaluation.
