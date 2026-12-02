# Fairway — Implementation Plan & Design Specification

> [!NOTE]
> **Archival Document:** This specification captured the initial design and phased build plan for Fairway and is retained for historical context. Several details below (such as Tailwind v3 config, early schema drafts, and initial Caddy/plugin versions) have since evolved in the codebase.
>
> For current, authoritative documentation, see [README.md](README.md), [docs/architecture.md](docs/architecture.md), [docs/deployment-oidc.md](docs/deployment-oidc.md), [docs/operations.md](docs/operations.md), and [SECURITY.md](SECURITY.md).

> **Purpose:** Initial technical design and phased implementation plan for building **Fairway** — an open-source, Caddy-native collaborative WAF & intrusion prevention system.

---

## 1. Product Summary & Non-Negotiable Constraints

**Fairway** lets a fleet of Caddy reverse proxies act as a unified defensive perimeter reporting to and syncing from a single central server.

### Non-Negotiable Invariants
1. **Zero hot-path network calls in Caddy:** All allowlist, IP/CIDR blocklist, and URL/header rule checks MUST execute lock-free against in-memory structures (`atomic.Pointer`). Never call `fairway-central` synchronously while handling an HTTP request.
2. **Fail-open resilience:** If `fairway-central` is unreachable at startup or mid-operation, Caddy MUST keep serving traffic using its last known cached state (or allow all if cold-started) and retry enrollment/sync in the background with exponential backoff.
3. **URL & metadata detection ONLY — NO request body inspection:** Never read, buffer, or parse HTTP request bodies in Caddy. Detection inspects only client IP, host, method, path, query string, User-Agent, headers, and response status/latency.
4. **Always exempt ACME challenges:** `/.well-known/acme-challenge/*` MUST bypass blocking on every Caddy node so Let's Encrypt HTTP-01 renewals can never fail.
5. **Drop-in Caddy ergonomics:** Adding Fairway to an existing Caddy deployment requires only swapping to the `fairway-caddy` container, setting 3 environment variables (`FAIRWAY_URL`, `FAIRWAY_ENROLL_TOKEN`, `FAIRWAY_NODE_NAME`), and adding `fairway` to site blocks in `Caddyfile`. No extra Docker volumes (credentials live inside Caddy's `/data` volume).
6. **Single-container central stack:** `fairway-central` runs **Flask + Gunicorn (`-w 1 --threads 8`) + split SQLite WAL (`fairway.db` + `logs.db`) + bundled `oauth2-proxy` + HTMX + Alpine.js + DaisyUI**. Do NOT introduce Redis, PostgreSQL, Celery, RabbitMQ, or a runtime Node.js server.
7. **Zero external CDN dependencies at runtime:** All Web UI assets (compiled Tailwind + DaisyUI CSS, HTMX, Alpine.js, Chart.js) MUST be vendored inside `central/fairway/static/`.
8. **Single Admin role via `oauth2-proxy` OIDC:** Web UI routes are protected by bundled `oauth2-proxy` (1 role: Admin). `/api/v1/*` routes bypass `oauth2-proxy` (`--skip-auth-regex=^/api/v1/`) and authenticate via Fairway node tokens/keys. Flask MUST reject unauthenticated UI requests that did not arrive via local `oauth2-proxy` (unless `FAIRWAY_DEV_NO_AUTH=true`).

---

## 2. Repository Structure (Monorepo — Apache 2.0 / MIT)

```text
fairway/
├── PLAN.md                        # This specification
├── LICENSE                        # Apache 2.0 (or MIT)
├── README.md                      # Quickstart, architecture, Caddyfile & OIDC docs
├── docker-compose.yml             # Local demo stack (central + sample fairway-caddy + echo upstream)
├── .github/
│   └── workflows/
│       └── images.yml             # CI tests + GHCR matrix (central + caddy base/cloudflare/desec)
├── caddy/                         # Go Caddy v2 module + custom container build
│   ├── go.mod                     # module github.com/<org>/fairway/caddy
│   ├── go.sum
│   ├── plugin.go                  # Caddy App singleton + HTTP middleware + auto directive order
│   ├── config.go                  # Env var & Caddyfile config parsing + public/private URL TLS check
│   ├── enroll.go                  # First-boot enrollment + /data/fairway/credentials.json persistence
│   ├── sync.go                    # 15s ETag/gzip sync loop + heartbeat headers + atomic state swap
│   ├── matcher.go                 # Lock-free netip/bart CIDR trie + URL normalizer + RE2 rule matcher
│   ├── clientip.go                # Real IP resolution (Caddy trusted_proxies + synced trusted_proxies)
│   ├── events.go                  # Zero-copy ResponseWriter status hook + ring buffer + 5s gzip flusher
│   ├── blockpage.go               # 403 HTML/JSON/plain renderer + fw-<8hex> Reference ID generator
│   ├── plugin_test.go             # Unit & race tests (IP, URL normalization, matcher, sync, flusher)
│   └── Dockerfile                 # Multi-stage xcaddy builder (supports EXTRA_PLUGINS build-arg)
└── central/                       # Flask + HTMX + SQLite + bundled oauth2-proxy
    ├── Dockerfile                 # Multi-stage: Tailwind/DaisyUI build + oauth2-proxy + Python app
    ├── entrypoint.sh              # Supervises Gunicorn (127.0.0.1:5001) + oauth2-proxy (:5000)
    ├── requirements.txt           # flask, gunicorn, pyyaml, requests (minimal deps)
    ├── package.json               # Build-time only (Tailwind + DaisyUI CLI to emit static/app.css)
    ├── tailwind.config.js
    ├── seed/
    │   └── defaults.yaml          # Default blocklists, URL rules, and behavioral scenarios
    ├── tests/
    │   ├── conftest.py
    │   ├── test_api.py            # Enrollment, key rotation, /sync ETag, /events batching, auth boundaries
    │   ├── test_engine.py         # Sliding windows, repeat escalation, /24 opt-in, static asset skip
    │   ├── test_feeds.py          # Line parser, CIDR collapsing, allowlist subtraction, circuit breaker
    │   ├── test_geoip.py          # IPtoASN binary search lookups
    │   ├── test_yaml_io.py        # YAML import/export round-trip
    │   └── test_ui.py             # Auth guard + HTMX/page smoke tests
    └── fairway/
        ├── __init__.py
        ├── app.py                 # Flask app factory, OIDC header guard, background thread startup
        ├── config.py              # Env config parsing & defaults
        ├── db.py                  # Split SQLite WAL connection helpers (fairway.db + logs.db) + migrations
        ├── api.py                 # Blueprint: /api/v1/nodes/enroll, /api/v1/sync, /api/v1/events
        ├── ui.py                  # Blueprint: CrowdSec-style console pages + HTMX partials + modals
        ├── engine.py              # RAM sliding windows, URL rule counting, progressive & /24 escalation
        ├── feeds.py               # Plain IP/CIDR parser, CIDR collapser, circuit breaker, Cloudflare sync
        ├── geoip.py               # Weekly IPtoASN downloader + RAM sorted binary-search index
        ├── notifier.py            # Async SMTP + Telegram worker with cooldown/dedupe
        ├── cache.py               # Thread-safe pre-gzipped /api/v1/sync RAM snapshot + ETag manager
        ├── yaml_io.py             # YAML export/import + first-boot seed loader
        ├── scheduler.py           # Single background daemon thread (feeds, expiry, pruning, node health)
        ├── templates/             # Jinja2 layouts, pages, and HTMX partials (DaisyUI + Alpine.js)
        │   ├── base.html          # CrowdSec-style dark sidebar, topbar, theme toggle, Admin badge
        │   ├── overview.html
        │   ├── alerts.html
        │   ├── decisions.html
        │   ├── logs.html
        │   ├── nodes.html
        │   ├── blocklists.html
        │   ├── rules.html
        │   ├── settings.html
        │   └── partials/          # HTMX fragments (kpi_cards, alert_drawer, tables, modals, etc.)
        └── static/
            ├── app.css            # Compiled Tailwind + DaisyUI (offline)
            ├── vendor/
            │   ├── htmx.min.js
            │   ├── alpine.min.js
            │   └── chart.umd.min.js
            └── fairway.svg        # Logo mark
```

---

## 3. Edge Node Specification (`fairway-caddy`)

### 3.1 Configuration & Caddyfile Interface

**Environment Variables:**
| Variable | Required | Default | Description |
|---|---|---|---|
| `FAIRWAY_URL` | Yes | — | Base URL of `fairway-central` (e.g., `https://fairway.example.com` or `http://10.0.0.5:5000`). |
| `FAIRWAY_ENROLL_TOKEN` | Yes | — | Fleet enrollment token from `fairway-central`. |
| `FAIRWAY_NODE_NAME` | Yes | hostname | Unique readable name for this Caddy instance (e.g., `edge-eu-01`). |
| `FAIRWAY_SYNC_INTERVAL` | No | `15s` | Polling interval for `GET /api/v1/sync`. |
| `FAIRWAY_FLUSH_INTERVAL` | No | `5s` | Maximum interval before flushing buffered access logs to `POST /api/v1/events`. |
| `FAIRWAY_BLOCK_MODE` | No | `html` | `html` (minimal page + Ref ID for browsers, JSON for APIs), `plain` (text `403`), or `custom_status`. |
| `FAIRWAY_BLOCK_STATUS` | No | `403` | HTTP status code returned on block. |
| `FAIRWAY_DRY_RUN` | No | `false` | Node-wide dry-run override (log & report matches without blocking). |
| `FAIRWAY_ALLOW_INSECURE_HTTP` | No | `false` | If `false`, plain `http://` is allowed ONLY for loopback, RFC1918 (`10/8`, `172.16/12`, `192.168/16`), ULA IPv6 (`fc00::/7`), and Tailscale CGNAT (`100.64.0.0/10`); public HTTP URLs log a fatal config warning/error unless explicitly enabled. |

**Caddyfile Usage:**
```caddyfile
# Standard protection (uses env vars automatically; zero global config required)
example.com {
    fairway
    reverse_proxy app:8080
}

# Per-site overrides
staging.example.com {
    fairway dry_run
    reverse_proxy staging:8080
}

health.example.com {
    fairway off
    respond "ok" 200
}
```
- **Automatic Directive Order:** In `init()`, call `httpcaddyfile.RegisterDirectiveOrder("fairway", httpcaddyfile.Before, "header")`. This ensures `fairway` runs before `header`, `encode`, `redir`, `rewrite`, `basic_auth`, `reverse_proxy`, and `file_server` without requiring a user-written `order` block.
- **App Singleton (`caddy.App`):** Register module ID `fairway` (App) and `http.handlers.fairway` (MiddlewareHandler). All `fairway` site handlers obtain the shared `fairway` App via `ctx.App("fairway")` so there is only **1** enrollment state, **1** sync goroutine, **1** flusher goroutine, and **1** in-memory `MatcherState` regardless of how many sites are in the `Caddyfile`.

### 3.2 Enrollment & Credential Persistence (`enroll.go`)
- Credentials path: `filepath.Join(caddy.AppDataDir(), "fairway", "credentials.json")` (resolves to `/data/fairway/credentials.json` inside standard Caddy containers).
- Stored JSON:
  ```json
  {
    "central_url": "https://fairway.example.com",
    "node_id": "nd_01JXYZ...",
    "node_name": "edge-eu-01",
    "api_key": "sk_node_..."
  }
  ```
- **Boot logic:**
  1. If `credentials.json` exists AND its `central_url` and `node_name` match current env vars, load `api_key` and start syncing.
  2. Otherwise, call `POST /api/v1/nodes/enroll` with `{enroll_token, node_name, caddy_version, plugin_version}`.
  3. On `200 OK`, write `credentials.json` atomically (`0600`) and start syncing.
  4. If `/sync` returns `401 Unauthorized` (e.g., node key rotated or DB recreated) AND `FAIRWAY_ENROLL_TOKEN` is present, retry enrollment with exponential backoff (capped at `5m`). If central returns `403 Forbidden` (explicitly revoked or pending approval), log clearly and continue fail-open polling at `60s` intervals until approved.

### 3.3 Real Client IP Resolution (`clientip.go`)
1. Start from the direct TCP peer IP (`net.SplitHostPort(r.RemoteAddr)`).
2. Check Caddy's built-in resolved client IP (`caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey)`). If Caddy's `trusted_proxies` already resolved a different valid IP, prefer it.
3. Otherwise, check if the direct peer IP matches Fairway's synced `trusted_proxies` CIDR trie (e.g., Cloudflare IPs synced from central):
   - If matched, check `CF-Connecting-IP` first (validate as single `netip.Addr`).
   - Next, inspect `X-Forwarded-For` right-to-left, skipping any IP inside `trusted_proxies`, and pick the first untrusted `netip.Addr`.
4. If the direct peer is NOT a trusted proxy, **always** ignore `CF-Connecting-IP` / `X-Forwarded-For` to prevent spoofing.

### 3.4 Lock-Free In-Memory Matcher & URL Normalization (`matcher.go`)
- Maintain an immutable `MatcherState` swapped via `atomic.Pointer[MatcherState]`:
  - `trustedProxies *bart.Lite` (from `github.com/gaissmai/bart`)
  - `allowlist *bart.Lite`
  - `bannedIPs map[netip.Addr]struct{}`
  - `bannedCIDRs *bart.Lite`
  - `urlRules []CompiledURLRule` (with pre-compiled Go `regexp.Regexp` — RE2 linear-time, ReDoS-safe — and `excludeHosts map[string]struct{}`)
- **URL Normalization (read-only copy; never mutate `r.URL`):**
  - Extract raw `path := r.URL.Path` and `rawPath := r.URL.RawPath` (if non-empty) + `rawQuery := r.URL.RawQuery`.
  - Iteratively percent-decode up to **2 passes** (catches double-encoding evasion like `%252e%252e%252f`) on both path and query.
  - Evaluate path rules against BOTH raw/decoded path AND `path.Clean`-normalized path (so `/.env`, `/foo/../.env`, and `/%2eenv` all match!).
  - Evaluate `match_type`:
    - `prefix`: case-insensitive prefix match on normalized path.
    - `contains_ci`: case-insensitive substring match on target (`path`, `query`, `path_and_query`, `user_agent`).
    - `exact`: exact match on target.
    - `regex`: compiled Go RE2 match on target.
  - Skip any rule whose `exclude_hosts` contains lowercase request `Host` (stripping optional port).

### 3.5 Zero-Copy Request Pipeline & Full Access Logging (`events.go`, `blockpage.go`)
Per-request sequence in `ServeHTTP`:
1. If `r.URL.Path` starts with `/.well-known/acme-challenge/` → call `next.ServeHTTP(w, r)` immediately.
2. Increment atomic `requestsDelta`.
3. Resolve `clientIP` and grab `state := app.state.Load()`.
4. Check `allowlisted := state != nil && state.IsAllowlisted(clientIP)`.
5. If `!allowlisted && state != nil`:
   - Check `state.IsBanned(clientIP)`:
     - If banned and `!effectiveDryRun`: generate `refID := newRefID()` (`fw-` + 8 lowercase hex chars from `crypto/rand`), write block response (`blockpage.go`), increment atomic `blockedDelta`, enqueue `AccessEvent{action: "blocked", rule_id: "", status: blockStatus, ref_id: refID}`, return `nil`.
     - If banned and `effectiveDryRun`: tag event `action: "dry_run_block"`, continue.
   - Evaluate `state.MatchURLRule(host, method, rawPath, cleanPath, rawQuery, decodedQuery, userAgent)`:
     - If matched:
       - If `rule.Action` is `instant_ban` or `block_and_count` and `!rule.DryRun` and `!effectiveDryRun`: generate `refID`, write block response, increment `blockedDelta`, enqueue `AccessEvent{action: "blocked", rule_id: rule.ID, ref_id: refID}`, return `nil`.
       - Otherwise (`log_only` or dry-run): record `matchedRuleID = rule.ID`, `action = "dry_run_rule"`, continue.
6. Wrap `w` with a minimal `statusRecorder` implementing `http.ResponseWriter`, `http.Flusher`, `http.Hijacker`, and `Unwrap() http.ResponseWriter` (captures `status` default `200`, zero body buffering).
7. Record `start := time.Now()`, call `err := next.ServeHTTP(rec, r)`, compute `latencyMs`.
8. Non-blockingly enqueue `AccessEvent` into bounded channel `eventsCh` (capacity `8192`):
   - If full, increment atomic dropped counter and drop (never block `ServeHTTP`).
9. **Flusher goroutine:** Drains `eventsCh` every `FAIRWAY_FLUSH_INTERVAL` (`5s`) or when batch hits `250` items, gzip-compresses JSON, and POSTs to `/api/v1/events` with a `10s` HTTP timeout.
10. **Block Response (`blockpage.go`):**
    - Inspect `Accept` header: if it prefers `text/html` and `FAIRWAY_BLOCK_MODE == "html"`, serve a clean minimal dark-styled HTML page (`403 Forbidden`, short non-leaking message, `Reference ID: fw-xxxxxxxx`).
    - If API/JSON client (`Accept: application/json` or non-HTML), return `{"error":"forbidden","ref":"fw-xxxxxxxx"}` with `Content-Type: application/json`.
    - Never leak internal rule names or regexes in the block response.

---

## 4. Wire API Contract (`/api/v1/*`)

All `/api/v1/*` routes bypass `oauth2-proxy` and enforce Fairway's own authentication & rate limiting.

### 4.1 `POST /api/v1/nodes/enroll`
- **Rate limit:** Max 10 failed attempts per source IP per 5 minutes (in-memory limiter returning `429 Too Many Requests`).
- **Request:**
  ```json
  {
    "enroll_token": "enr_...",
    "node_name": "edge-eu-01",
    "caddy_version": "v2.9.1",
    "plugin_version": "0.1.0"
  }
  ```
- **Validation:** Constant-time comparison (`hmac.compare_digest`) against stored `enroll_token`. Validate `node_name` (`^[a-zA-Z0-9._-]{1,64}$`).
- **Behavior:**
  - Generate fresh `api_key = "sk_node_" + secrets.token_hex(24)`, store `sha256(api_key)` in `nodes.api_key_hash`.
  - If `node_name` already exists: rotate `api_key_hash`, preserve `node_id` and stats (if previously `revoked`, reset to `active` if `auto_approve_nodes=true`, else `pending`).
  - If new: insert with `status = "active"` if `auto_approve_nodes=true` else `"pending"`.
- **Response (`200 OK`):**
  ```json
  {
    "node_id": "nd_01abc...",
    "api_key": "sk_node_...",
    "status": "active"
  }
  ```

### 4.2 `GET /api/v1/sync`
- **Auth:** `Authorization: Bearer sk_node_...` (matched via `sha256` hash lookup).
  - Unknown key → `401 Unauthorized`.
  - Node status `pending` or `revoked` → `403 Forbidden` with `{"status": "<pending|revoked>"}`.
- **Heartbeat Headers (optional, parsed on every poll including `304`):**
  - `X-Fairway-Blocked-Delta: <int>`
  - `X-Fairway-Requests-Delta: <int>`
  - Updates `nodes.last_seen`, `nodes.total_blocked`, `nodes.total_requests` in RAM (flushed periodically to `fairway.db` every 30s to minimize SQLite writes).
- **Caching:**
  - Compare request `If-None-Match` against `SyncCache.etag`. If equal → return `304 Not Modified` immediately.
  - Otherwise return pre-serialized, pre-gzipped bytes from `SyncCache` (`Content-Encoding: gzip`, `ETag: "<etag>"`, `Content-Type: application/json`).
- **Payload Schema:**
  ```json
  {
    "etag": "v42-7f3a91c0",
    "trusted_proxies": ["173.245.48.0/20"],
    "allowlist": ["127.0.0.1/32", "10.0.0.0/8", "173.245.48.0/20"],
    "decisions": {
      "ips": ["203.0.113.45"],
      "cidrs": ["185.220.101.0/24"]
    },
    "url_rules": [
      {
        "id": "rule_env_probe",
        "name": "Dotenv / Git Exposure Probe",
        "target": "path",
        "match_type": "prefix",
        "patterns": ["/.env", "/.git/", "/.aws/"],
        "exclude_hosts": [],
        "action": "instant_ban",
        "dry_run": false
      }
    ]
  }
  ```

### 4.3 `POST /api/v1/events`
- **Auth:** `Authorization: Bearer sk_node_...` (must be `active`).
- **Body:** Optional `Content-Encoding: gzip`, max compressed body size `2 MB`, max `1,000` events per request.
- **Request Schema:**
  ```json
  {
    "events": [
      {
        "ts": 1764625800,
        "ip": "203.0.113.45",
        "host": "app.example.com",
        "method": "GET",
        "path": "/.env",
        "query": "",
        "status": 403,
        "latency_ms": 1,
        "ua": "python-requests/2.32",
        "rule_id": "rule_env_probe",
        "action": "blocked",
        "ref_id": "fw-9a4f2c1b"
      }
    ]
  }
  ```
- **Processing Order:**
  1. Enrich each event's IP with `country` from in-memory IPtoASN index.
  2. Batch-insert all events into `logs.db` (`access_logs`) in a single transaction via `executemany()`.
  3. Feed events into `BehavioralEngine.process_batch(node_name, events)` (skips allowlisted IPs).
  4. Return `202 Accepted` with `{"accepted": N}`.

---

## 5. Central Server Specification (`fairway-central`)

### 5.1 Single-Container Runtime & `oauth2-proxy` Auth Boundary

**Environment Variables (`fairway-central`):**
| Variable | Default | Description |
|---|---|---|
| `FAIRWAY_DATA_DIR` | `/data` | Directory holding `fairway.db`, `logs.db`, and cached `ip2asn.tsv.gz`. |
| `FAIRWAY_SEED_FILE` | `/app/seed/defaults.yaml` | Optional YAML seed loaded on first boot (empty DB). |
| `FAIRWAY_PUBLIC_URL` | `http://localhost:5000` | Displayed in the UI's "Add Node" copy-paste snippet & used for OIDC redirect URL. |
| `FAIRWAY_OIDC_ISSUER_URL` | — | OIDC provider discovery URL (e.g., `https://auth.example.com/application/o/fairway/`). |
| `FAIRWAY_OIDC_CLIENT_ID` | — | OIDC client ID. |
| `FAIRWAY_OIDC_CLIENT_SECRET` | — | OIDC client secret. |
| `FAIRWAY_OIDC_COOKIE_SECRET` | auto/env | 32-byte base64 secret for `oauth2-proxy` cookies (persist or pass via env). |
| `FAIRWAY_OIDC_ALLOWED_GROUPS` | — | Optional comma-separated OIDC groups allowed Admin access. |
| `FAIRWAY_OIDC_EMAIL_DOMAINS` | `*` | Optional allowed email domains for `oauth2-proxy`. |
| `FAIRWAY_OIDC_ALLOWED_EMAILS` | — | Optional comma-separated explicit allowed admin email addresses. |
| `FAIRWAY_DEV_NO_AUTH` | `false` | Local dev/testing escape hatch: skips `oauth2-proxy` and binds Flask directly to `:5000` as `dev@localhost` Admin. |

**`entrypoint.sh` Process Supervision:**
- If `FAIRWAY_DEV_NO_AUTH=true`: exec `gunicorn -w 1 --threads 8 --bind 0.0.0.0:5000 --access-logfile - "fairway.app:create_app()"`.
- Otherwise (default production mode):
  - Verify `FAIRWAY_OIDC_ISSUER_URL`, `FAIRWAY_OIDC_CLIENT_ID`, `FAIRWAY_OIDC_CLIENT_SECRET` are set (fail fast with clear error if missing).
  - Start `gunicorn -w 1 --threads 8 --bind 127.0.0.1:5001 "fairway.app:create_app()"` in background.
  - Start `oauth2-proxy` on `0.0.0.0:5000` forwarding to `http://127.0.0.1:5001` with:
    - `--provider=oidc`
    - `--oidc-issuer-url="$FAIRWAY_OIDC_ISSUER_URL"`
    - `--client-id="$FAIRWAY_OIDC_CLIENT_ID"`
    - `--client-secret="$FAIRWAY_OIDC_CLIENT_SECRET"`
    - `--redirect-url="${FAIRWAY_PUBLIC_URL}/oauth2/callback"`
    - `--cookie-secret=...`
    - `--skip-auth-regex=^/api/v1/`
    - `--skip-auth-regex=^/healthz$`
    - `--pass-user-headers=true`
    - `--set-xauthrequest=true`
    - `--reverse-proxy=true`
    - `--email-domain="${FAIRWAY_OIDC_EMAIL_DOMAINS:-*}"` (plus `--allowed-group` / `--authenticated-emails-file` if configured).
  - Trap `SIGTERM`/`SIGINT` and wait so if either process exits, the container exits cleanly.

**Flask Request Guard (`app.py`):**
- Routes under `/api/v1/*` and `/healthz`: handled by API Bearer/enroll auth (not OIDC).
- All UI routes (`/*`):
  - If `FAIRWAY_DEV_NO_AUTH=true`: set `g.admin_user = "dev@localhost"`.
  - Else: verify `request.remote_addr in ("127.0.0.1", "::1")` AND read `X-Forwarded-Email` or `X-Forwarded-User`. If missing → return `401 Unauthorized` (prevents header spoofing even if someone misconfigures ports).
  - Enforce CSRF protection on all state-mutating UI POST/DELETE requests (signed CSRF token in session/meta tag + `HX-Request` check).

---

### 5.2 Split SQLite Schemas (`db.py`)

Both databases MUST execute on every connection open:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
```

#### Database 1: `/data/fairway.db`
```sql
CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    api_key_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active', -- 'active' | 'pending' | 'revoked'
    caddy_version TEXT DEFAULT '',
    plugin_version TEXT DEFAULT '',
    last_seen INTEGER NOT NULL DEFAULT 0,
    total_blocked INTEGER NOT NULL DEFAULT 0,
    total_requests INTEGER NOT NULL DEFAULT 0,
    offline_notified INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT UNIQUE NOT NULL,           -- normalized IP or CIDR
    scope TEXT NOT NULL,                   -- 'ip' | 'cidr'
    action TEXT NOT NULL DEFAULT 'ban',    -- 'ban' | 'log'
    reason TEXT NOT NULL DEFAULT '',
    scenario TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL,                  -- 'manual' | 'scenario' | 'url_rule' | 'blocklist:<id>'
    country TEXT NOT NULL DEFAULT '',
    asn_org TEXT NOT NULL DEFAULT '',
    offense_count INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL            -- unix timestamp; 0 = permanent (or feed-managed)
);
CREATE INDEX IF NOT EXISTS idx_decisions_expires ON decisions(expires_at);
CREATE INDEX IF NOT EXISTS idx_decisions_source ON decisions(source);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    asn_org TEXT NOT NULL DEFAULT '',
    scenario TEXT NOT NULL,
    node_name TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    events_count INTEGER NOT NULL DEFAULT 1,
    sample_urls_json TEXT NOT NULL DEFAULT '[]',
    user_agent TEXT NOT NULL DEFAULT '',
    ref_ids_json TEXT NOT NULL DEFAULT '[]',
    decision_id INTEGER REFERENCES decisions(id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(ip);

CREATE TABLE IF NOT EXISTS blocklists (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    url TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    refresh_minutes INTEGER NOT NULL DEFAULT 60,
    min_score INTEGER NOT NULL DEFAULT 0,  -- >0 parses tab/space second column as integer score (e.g. IPsum)
    entry_count INTEGER NOT NULL DEFAULT 0,
    last_fetched INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS url_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'custom',
    target TEXT NOT NULL,                  -- 'path' | 'query' | 'path_and_query' | 'user_agent'
    match_type TEXT NOT NULL,              -- 'prefix' | 'contains_ci' | 'exact' | 'regex'
    patterns_json TEXT NOT NULL,           -- JSON list of strings
    exclude_hosts_json TEXT NOT NULL DEFAULT '[]',
    action TEXT NOT NULL DEFAULT 'instant_ban', -- 'instant_ban' | 'block_and_count' | 'log_only'
    count_threshold INTEGER NOT NULL DEFAULT 3,
    count_window_sec INTEGER NOT NULL DEFAULT 300,
    ban_duration_sec INTEGER NOT NULL DEFAULT 86400,
    enabled INTEGER NOT NULL DEFAULT 1,
    dry_run INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS scenarios (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,                    -- '404_probing' | 'auth_bruteforce' | 'crawl_non_statics' | 'rate_flood' | '5xx_abuse'
    threshold INTEGER NOT NULL,
    window_sec INTEGER NOT NULL,
    distinct_paths INTEGER NOT NULL DEFAULT 0,
    ignore_static_assets INTEGER NOT NULL DEFAULT 1,
    ban_duration_sec INTEGER NOT NULL DEFAULT 14400,
    enabled INTEGER NOT NULL DEFAULT 1,
    dry_run INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS allowlists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cidr TEXT UNIQUE NOT NULL,
    kind TEXT NOT NULL DEFAULT 'allow',    -- 'allow' | 'trusted_proxy'
    note TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS offense_history (
    ip TEXT PRIMARY KEY,
    offense_count INTEGER NOT NULL DEFAULT 1,
    last_ban_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
```

#### Database 2: `/data/logs.db`
```sql
CREATE TABLE IF NOT EXISTS access_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    ip TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL DEFAULT '',
    status INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    ua TEXT NOT NULL DEFAULT '',
    rule_id TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT 'allow',  -- 'allow' | 'blocked' | 'dry_run_block' | 'dry_run_rule'
    ref_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON access_logs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_logs_ip_ts ON access_logs(ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_logs_ref ON access_logs(ref_id) WHERE ref_id != '';
CREATE INDEX IF NOT EXISTS idx_logs_host_ts ON access_logs(host, ts DESC);
```

---

### 5.3 Detection Engine (`engine.py`)
All sliding windows live in RAM guarded by a `threading.Lock`:
- **Static Asset Regex:** `\.(css|js|mjs|map|png|jpg|jpeg|gif|webp|avif|svg|ico|woff|woff2|ttf|eot|otf|mp4|webm|mp3)$` (case-insensitive on `path`).
- **Processing Each Event `(ip, host, path, query, status, ua, rule_id, action, ref_id)`:**
  1. Skip if `ip` is inside active `allowlists` (checked via in-memory `ipaddress` prefix index).
  2. **URL Rule Match (`rule_id != ""`):**
     - Look up rule in cached `url_rules`. If disabled or `dry_run`, skip banning.
     - If `rule.action == "instant_ban"`: immediately trigger ban (`scenario = rule.id`, `base_duration = rule.ban_duration_sec`).
     - If `rule.action == "block_and_count"`: append `(ts, path, ref_id)` to RAM deque `url_rule_windows[(ip, rule.id)]`; prune older than `rule.count_window_sec`; if `len >= rule.count_threshold` → trigger ban and clear deque.
  3. **Behavioral Scenarios (for non-blocked traffic or all status codes as appropriate):**
     - `404_probing`: if `status == 404`, record `(ts, path)` in `scenario_windows[(ip, sc.id)]`. If `distinct_paths=True`, count unique paths within `window_sec`; if `>= threshold` → trigger ban.
     - `auth_bruteforce`: if `status in (401, 403)` and `rule_id == ""` and `action == "allow"`, count hits in `window_sec`; if `>= threshold` → trigger ban.
     - `crawl_non_statics`: if `not is_static_asset(path)`, count requests in `window_sec`; if `>= threshold` → trigger ban.
     - `rate_flood`: count all requests in `window_sec`; if `>= threshold` → trigger ban.
     - `5xx_abuse`: if `500 <= status <= 599`, count hits in `window_sec`; if `>= threshold` → trigger ban.
- **Triggering a Ban (Progressive Escalation + Alert + Optional `/24` Escalation):**
  1. Skip if `ip` already has an active non-expired decision from a higher/equal duration (avoid duplicate spam alerts; append to recent alert if within 60s).
  2. **Repeat-Offender Escalation (enabled by default via setting `progressive_bans=true`):**
     - Check `offense_history` for `ip`: if `last_ban_at` within `86400s` (24h), increment `offense_count`; else reset to `1`.
     - Multipliers: `1 → 1×`, `2 → 4×`, `3+ → 12×`, capped at `604800s` (7 days).
  3. Enrich `country, asn_org` via `GeoIP.lookup(ip)`.
  4. Upsert into `decisions` (`source='scenario'` or `'url_rule'`), insert grouped row into `alerts` (storing up to 10 sample URLs + ref IDs), invalidate `SyncCache` immediately (bumps `ETag`).
  5. Enqueue notification to `Notifier` (if `notify_on_ban=true`).
  6. **Opt-in Subnet Escalation (`subnet_escalation_enabled=false` by default):**
     - Compute IPv4 `/24` (or IPv6 `/48`) for `ip`, record `(ts, ip)` in `subnet_windows[cidr]`.
     - If `>= 5` distinct banned IPs in `cidr` within `600s` (and `cidr` does not overlap any allowlist entry) → insert CIDR ban for `7200s` (`2h`), create alert, invalidate `SyncCache`.

---

### 5.4 Blocklist Ingestor & Default Feeds (`feeds.py`)

**Universal Line-Based Parser:**
- Reads response line-by-line (streamed, max 25 MB, timeout 30s).
- Strips inline comments starting with `#` or `;`, trims whitespace, skips blank lines.
- Extracts token 0 as IP or CIDR (`ipaddress.ip_network(tok, strict=False)`).
- If `feed.min_score > 0` (e.g., IPsum), parses token 1 as integer and skips lines with `score < min_score`.

**Pre-Seeded Feeds (`central/seed/defaults.yaml`):**
| ID | Name | URL | Default Enabled | `min_score` |
|---|---|---|---|---|
| `spamhaus_drop_v4` | Spamhaus DROP (IPv4) | `https://www.spamhaus.org/drop/drop.txt` | `true` | `0` |
| `spamhaus_drop_v6` | Spamhaus DROP (IPv6) | `https://www.spamhaus.org/drop/dropv6.txt` | `true` | `0` |
| `firehol_l1` | FireHOL Level 1 | `https://raw.githubusercontent.com/ktsaou/blocklist-ipsets/master/firehol_level1.netset` | `true` | `0` |
| `ipsum_l3` | IPsum (Score ≥ 3) | `https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt` | `true` | `3` |
| `blocklist_de_apache` | Blocklist.de (Apache) | `https://lists.blocklist.de/lists/apache.txt` | `true` | `0` |
| `blocklist_de_bots` | Blocklist.de (Bots) | `https://lists.blocklist.de/lists/bots.txt` | `true` | `0` |
| `cins_army` | CINS Army | `https://cinsscore.com/list/ci-badguys.txt` | `false` | `0` |
| `et_compromised` | Emerging Threats Compromised | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` | `false` | `0` |

**1-Click Cloudflare Sync:**
- Fetches `https://www.cloudflare.com/ips-v4/` and `https://www.cloudflare.com/ips-v6/`, parses CIDRs, and upserts them into `allowlists` with `kind='trusted_proxy'` and `note='Cloudflare Edge (auto-synced)'` (refreshable daily when enabled).

**Feed Circuit Breaker & CIDR Collapsing:**
1. Reject any parsed feed that contains `0.0.0.0/0`, `::/0`, or any prefix shorter than `/8` (IPv4) or `/24` (IPv6).
2. Reject a feed refresh if `entry_count == 0` when previously `> 0`, OR if `entry_count > prev_count * 3` when `prev_count > 1000` (record error in `blocklists.last_error`, keep previous entries active, notify via `Notifier` if `notify_on_feed_error=true`).
3. When building `SyncCache`:
   - Collect all active decisions + enabled blocklist CIDRs.
   - Separate IPv4 and IPv6 networks, subtract all `allowlists` CIDRs (via `net.address_exclude()`), run `ipaddress.collapse_addresses()` on both families, and split `/32` (IPv4) & `/128` (IPv6) into `decisions.ips` and broader prefixes into `decisions.cidrs`.

---

### 5.5 IPtoASN GeoIP Enrichment (`geoip.py`)
- Downloads `https://iptoasn.com/data/ip2asn-combined.tsv.gz` to `/data/ip2asn-combined.tsv.gz` on startup (if missing or >7 days old) and refreshes weekly via background scheduler.
- Parses TSV (`range_start_ip \t range_end_ip \t asn \t country_code \t as_description`) into two sorted integer-range arrays (IPv4 and IPv6) in RAM for `bisect` `O(log N)` lookups (`lookup(ip) -> (country, "AS<num> <org>")`).
- Fails gracefully to `("", "")` if offline on first boot.

---

### 5.6 Async Notifications (`notifier.py`)
- Single background worker consuming a bounded queue (`maxsize=500`).
- **Channels (configured in Settings):**
  - **SMTP:** `host`, `port`, `username`, `password`, `from_addr`, `to_addrs`, `use_tls` (`smtplib.SMTP` / `SMTP_SSL`).
  - **Telegram:** `bot_token`, `chat_id` (`POST https://api.telegram.org/bot<token>/sendMessage` with `parse_mode=HTML`).
- **Triggers & Dedupe:**
  - `notify_on_ban`: triggered on manual/behavioral/URL-trap bans (NOT bulk blocklist imports). Cooldown: max 1 message per `(ip, scenario)` per 15m, plus global burst cap (e.g., max 10 alerts/minute before summarizing).
  - `notify_on_node_offline`: scheduler marks an active node offline when `now - last_seen > 120s` and `offline_notified == 0` → sends 1 alert and sets `offline_notified = 1` (resets to `0` when node checks back in).
  - `notify_on_feed_error`: sends alert once per failing feed until it recovers.

---

### 5.7 YAML Config Seed / Import / Export (`yaml_io.py`)
Schema for `central/seed/defaults.yaml` and UI Import/Export:
```yaml
version: 1
blocklists:
  - id: spamhaus_drop_v4
    name: Spamhaus DROP (IPv4)
    url: https://www.spamhaus.org/drop/drop.txt
    enabled: true
    refresh_minutes: 60
    min_score: 0
url_rules:
  - id: rule_env_probe
    name: Dotenv / Git Exposure Probe
    category: exploit_trap
    target: path
    match_type: prefix
    patterns: ["/.env", "/.git/", "/.aws/", "/wp-config.php", "/phpmyadmin", "/actuator/env"]
    exclude_hosts: []
    action: instant_ban
    ban_duration_sec: 86400
    enabled: true
    dry_run: false
  - id: rule_path_traversal
    name: Path Traversal Probe
    category: traversal
    target: path_and_query
    match_type: contains_ci
    patterns: ["../", "..\\", "/etc/passwd", "/proc/self/"]
    exclude_hosts: []
    action: instant_ban
    ban_duration_sec: 86400
    enabled: true
    dry_run: false
  - id: rule_bad_scanners
    name: Known Scanner User-Agents
    category: scanner_ua
    target: user_agent
    match_type: contains_ci
    patterns: ["sqlmap", "nikto", "masscan", "zgrab", "gobuster", "dirbuster", "nuclei"]
    exclude_hosts: []
    action: instant_ban
    ban_duration_sec: 86400
    enabled: true
    dry_run: false
  - id: rule_sqli_xss_query
    name: SQLi / XSS / JNDI in Query String
    category: injection
    target: query
    match_type: regex
    patterns:
      - "(?i)(union\\s+(all\\s+)?select|sleep\\(\\d+\\)|benchmark\\(|<script\\b|\\$\\{jndi:)"
    exclude_hosts: []
    action: block_and_count
    count_threshold: 3
    count_window_sec: 300
    ban_duration_sec: 14400
    enabled: true
    dry_run: false
scenarios:
  - id: http_404_probing
    name: HTTP 404 Path Probing
    kind: 404_probing
    threshold: 20
    window_sec: 60
    distinct_paths: true
    ignore_static_assets: true
    ban_duration_sec: 14400
    enabled: true
    dry_run: false
  - id: http_auth_bruteforce
    name: HTTP 401/403 Brute-Force
    kind: auth_bruteforce
    threshold: 10
    window_sec: 60
    distinct_paths: false
    ignore_static_assets: true
    ban_duration_sec: 7200
    enabled: true
    dry_run: false
  - id: http_crawl_non_statics
    name: Aggressive Non-Static Crawler
    kind: crawl_non_statics
    threshold: 120
    window_sec: 60
    distinct_paths: false
    ignore_static_assets: true
    ban_duration_sec: 3600
    enabled: true
    dry_run: false
  - id: http_rate_flood
    name: Global Request Flood
    kind: rate_flood
    threshold: 300
    window_sec: 60
    distinct_paths: false
    ignore_static_assets: false
    ban_duration_sec: 3600
    enabled: true
    dry_run: false
  - id: http_5xx_abuse
    name: Repeated 5xx Error Triggering
    kind: 5xx_abuse
    threshold: 15
    window_sec: 60
    distinct_paths: false
    ignore_static_assets: true
    ban_duration_sec: 3600
    enabled: true
    dry_run: false
allowlists:
  - cidr: 127.0.0.1/32
    kind: allow
    note: Loopback IPv4
  - cidr: "::1/128"
    kind: allow
    note: Loopback IPv6
  - cidr: 10.0.0.0/8
    kind: allow
    note: RFC1918 Private
  - cidr: 172.16.0.0/12
    kind: allow
    note: RFC1918 Private
  - cidr: 192.168.0.0/16
    kind: allow
    note: RFC1918 Private
```

---

## 6. CrowdSec-Style Web Interface (`ui.py` + Templates)

The UI MUST feel like a polished, modern security operations console modeled directly off **CrowdSec Console** — dark-first, information-dense without clutter, razor-sharp hairline borders, subtle indigo accents, monospace technical identifiers, and instant HTMX interactions. Do **not** ship a generic default DaisyUI starter look.

### 6.1 Visual Design System & Custom DaisyUI Themes (`tailwind.config.js`)
Define two custom DaisyUI themes — **`fairway-dark` (default)** and **`fairway-light`** — persisted via `localStorage` with an Alpine.js toggle in the sidebar footer:

| Token | `fairway-dark` (Default) | `fairway-light` | Usage |
|---|---|---|---|
| `base-300` (Canvas) | `#0b0f19` | `#f1f5f9` | Main app background |
| `base-200` (Chrome) | `#101626` | `#f8fafc` | Sidebar, sticky topbar, table headers |
| `base-100` (Surface) | `#151d30` | `#ffffff` | Cards, drawers, modals, inputs |
| `base-content` | `#e2e8f0` | `#0f172a` | Primary text (muted labels: `text-base-content/55`) |
| `primary` | `#6366f1` (`#7c6eff` hover) | `#4f46e5` | CrowdSec-style indigo active nav, primary CTAs, chart highlights |
| `error` | `#f43f5e` | `#e11d48` | Active bans, blocked requests, critical URL traps |
| `warning` | `#f59e0b` | `#d97706` | Dry-run badges, stale nodes, elevated counts |
| `success` | `#10b981` | `#059669` | Online nodes, active feeds, allowlisted items |
| `info` | `#38bdf8` | `#0284c7` | Blocklist metadata, sync status, informational pills |

**Surface & Typography Rules:**
- **Borders over heavy shadows:** Cards and panels use `border border-base-content/10 rounded-xl` with subtle hover elevation (`hover:border-primary/40 transition-colors`) rather than heavy drop shadows.
- **Soft semantic pills:** Badges use tinted translucent fills (`bg-error/15 text-error border border-error/25`, `bg-success/15 text-success border border-success/25`, `bg-primary/15 text-primary border border-primary/25`) instead of harsh solid neon badges.
- **Typography:** Clean geometric sans (`Inter`, vendored `.woff2` or system sans fallback) for prose & headings (`text-[11px] font-semibold uppercase tracking-wider text-base-content/50` for table/section labels). Use **monospace + `tabular-nums`** (`font-mono tabular-nums`) on **all** IPs, CIDRs, ASNs, URLs, HTTP status codes, Reference IDs (`fw-...`), timestamps, durations, and KPI counters so HTMX refreshes never jitter horizontally.
- **Icons:** Consistent inline **Lucide SVG** icons (`w-4 h-4 stroke-[1.75]`) across nav items, scenario categories, status dots, and action buttons (no mixed icon packs or raw ASCII arrows).

### 6.2 Application Shell (CrowdSec Console Layout)
- **Collapsible Left Sidebar (`w-64` desktop, collapsible to `w-16` icon rail, DaisyUI drawer on mobile):**
  - Top header: Fairway spear/shield SVG mark (`fairway.svg`) + wordmark + subtle version badge.
  - Grouped CrowdSec-style navigation sections:
    - **MONITORING:** `Overview`, `Alerts` (live 24h count pill), `Access Logs`
    - **PROTECTION:** `Decisions` (active manual/behavioral count pill), `Blocklists`, `Rules & Scenarios`
    - **INFRASTRUCTURE:** `Security Engines` (`/nodes`, with pulsing green online ratio `3/3`), `Settings`
  - Active link styling: `bg-primary/15 text-primary border-l-2 border-primary font-medium`.
  - Bottom footer: OIDC Admin avatar circle (initials) + email (`X-Forwarded-Email`) + `Admin` pill + Dark/Light toggle + Sign Out button (`/oauth2/sign_out`).
- **Sticky Glassmorphic Topbar (`h-14 backdrop-blur bg-base-200/80 border-b border-base-content/10`):**
  - Left: Current page title & breadcrumb.
  - Center: Global quick-search bar (`/` keyboard shortcut via Alpine.js) that jumps straight to matching IP/CIDR, Host, or `fw-...` Reference ID across Alerts, Decisions, and Access Logs.
  - Right: Segmented time-range switcher (`1h` / `24h` / `7d`) on analytics views + live **Fleet Sync Status** pill (pulsing emerald dot `Fleet Synced · ETag v482`, or amber dot if any node is stale/offline).
- **Global Micro-Interactions:**
  - **Toast notifications:** Fixed bottom-right Alpine.js toast stack driven by Flask response header `HX-Trigger: {"showToast": {"message": "...", "level": "success|warning|error"}}` (e.g., on Ban, Unban, Sync Now, Save Rule, Copy Snippet).
  - **HTMX feedback:** Subtle opacity/spinner `htmx-indicator` transitions on filter changes and button actions; no full-page reloads on filters, toggles, bans, or drawers.
  - **Designed Empty States:** Every table/grid renders a clean centered icon + explanation + primary CTA button (e.g., *"No Caddy nodes enrolled yet"* → `[Enroll Your First Node]`) when empty.

### 6.3 Required Views, CrowdSec Patterns & Routes
1. **`GET /` (Overview Dashboard):**
   - **KPI Stat Row** (5 cards, HTMX auto-refresh `hx-trigger="every 10s"`): Active Bans (with secondary caption showing Blocklist CIDR total), Alerts (24h), Blocked Requests (24h + block rate %), Total Requests (24h), Online Security Engines (`X/Y`). Each card links to its filtered view.
   - **Traffic & Threat Timeline (Chart.js):** Smooth gradient area chart (indigo = Total Requests, rose = Blocked Requests, amber = Alerts) with subtle dashed gridlines (`rgba(148,163,184,0.08)`), dark custom tooltips, and in-place dataset update via JS/HTMX JSON endpoint so the canvas updates smoothly without flickering.
   - **3-Column Intelligence Strip:** Top Attacker IPs (Country flag + monospace IP + ASN Org + hit bar), Top Triggered Scenarios (category icon + count pill), Top Targeted Hosts (host + blocked/total ratio).
2. **`GET /alerts` (CrowdSec-Style Alerts Feed & Slide-Over Inspector):**
   - Filter bar: instant search (IP / host / scenario / ref ID), Node dropdown, Time range (`1h`/`24h`/`7d`/`All`), Active-only toggle.
   - High-density scannable rows displaying:
     - **Scenario pill** with category icon (e.g., trap, traversal, brute-force, 404 probe, flood).
     - **Attacker identity:** Country flag + monospace IP + muted `AS12345 Org Name` subtitle.
     - **Target:** `node_name` pill + targeted `host`.
     - **Hits & Status:** Event count pill + live ban status badge (`Banned · 3h 42m left`, `Expired`, or `Dry-Run`) + relative timestamp (`2m ago`, exact UTC tooltip on hover).
   - **Right-Hand Slide-Over Drawer (`GET /partials/alerts/<id>`, `max-w-xl`, backdrop blur):**
     - Mirrors CrowdSec Console's incident panel: Attacker IP/Country/ASN header card, quick action toolbar (**Ban / Extend**, **Unban**, **Allowlist IP**, **View Logs for IP**), metadata grid (Scenario, Node, Host, First/Last Seen, monospace User-Agent box), and a scrollable list of captured offending URLs + query strings + HTTP status pills + copyable `fw-...` Reference IDs.
3. **`GET /decisions` (Active Decisions):**
   - Segmented CrowdSec-style tabs: **Active Bans (`Manual & Behavioral`)** (default) vs **Blocklist Entries** (searchable, paginated).
   - Quick filter chips (`All`, `Manual`, `URL Rule`, `Scenario`) + instant IP/CIDR search.
   - Rows show Target IP/CIDR (monospace) + Country flag & ASN, Source/Scenario badge, Offense count (`2×`), Remaining TTL pill (`23h 12m` or `Permanent`), and 1-click **Revoke / Unban** button with smooth HTMX row removal + toast.
   - **+ Add Manual Ban** modal (`target IP/CIDR`, preset duration chips `1h / 4h / 24h / 7d / Permanent`, `reason`).
4. **`GET /logs` (Access Logs Explorer):**
   - Queries `logs.db` with instant HTMX filter bar: search `q` (IP, Path, or `fw-...` Reference ID), Host, Node, Status pills (`All`, `2xx`, `4xx`, `5xx`, `403`), Action (`All`, `Blocked`, `Dry-Run`, `Allowed`), plus a **Live Tail (5s)** toggle switch with pulsing indicator.
   - Color-coded HTTP method + status pills, monospace path/query (truncated with full tooltip/expand), latency (`ms`), Country flag + IP, Reference ID copy pill, and hover/inline 1-click **Ban IP** / **Allowlist** buttons.
5. **`GET /nodes` (Security Engines / Caddy Fleet):**
   - Fleet health summary strip + table/cards showing: pulsing status dot + badge (`Online` `<60s`, `Stale` `<120s`, `Offline` `>=120s`, `Pending`, `Revoked`), Node Name, Caddy & Fairway plugin version pills, Last Heartbeat, `Blocked / Total` counters, and **Approve / Revoke / Delete** buttons.
   - **"Enroll New Caddy Node" Modal** modeled on CrowdSec Console's enrollment wizard:
     - Live input for `Node Name` (e.g., `edge-eu-01`) + optional image variant selector (`Base`, `Cloudflare DNS`, `deSEC DNS`).
     - Numbered 3-step guide (`1. Docker Compose / Env Vars`, `2. Add 1 Line to Caddyfile`, `3. Start & Confirm Online`) with syntax-styled dark code blocks pre-filled with `FAIRWAY_URL`, current `FAIRWAY_ENROLL_TOKEN`, and `FAIRWAY_NODE_NAME`, each with an Alpine.js **Copy** (`Copied!`) button.
6. **`GET /blocklists` (CrowdSec Hub-Style Blocklist Grid):**
   - Featured top banner card for **Cloudflare Trusted Proxies** (entry count, last synced, auto-sync toggle, 1-click **Sync Cloudflare IPs** button).
   - Responsive 2–3 column card grid of pre-seeded & custom IP/CIDR feeds: feed name, source host pill, live status dot (emerald synced / rose circuit-breaker error with tooltip), formatted `tabular-nums` entry count, last refreshed time, Enable toggle switch, and spinning **Sync Now** button.
   - **+ Add Custom Blocklist** modal (`name`, `url`, `refresh_minutes`, `min_score`).
7. **`GET /rules` (URL Rules & Behavioral Scenarios):**
   - **Tab 1 — URL & Header Rules:** Clean table/cards with category pills, `instant_ban` / `block_and_count` / `log_only` selector, `exclude_hosts` chips, `dry_run` toggle, and **Import / Export YAML** buttons. Includes a collapsible **Live URL Rule Tester** card (`POST /partials/rules/test`): paste `Host`, `URL + Query`, and `User-Agent` to immediately preview the normalized/double-decoded path, matched rule, and resulting action.
   - **Tab 2 — Behavioral Scenarios:** Structured CrowdSec-style scenario cards with inline editable `threshold`, `window_sec`, `ban_duration`, `ignore_static_assets`, `dry_run`, and Enable toggles, plus top toggles for **Progressive Repeat-Offender Escalation** and **Opt-in `/24` Subnet Escalation**.
8. **`GET /settings` (Allowlists, Notifications & System):**
   - Organized into clean vertical sub-sections (or left sub-tabs):
     - **Allowlists & Trusted Proxies** CRUD table (`allow` vs `trusted_proxy` badges).
     - **Fleet Enrollment:** Masked/copyable `FAIRWAY_ENROLL_TOKEN`, **Rotate Token** (with confirmation modal), **Auto-Approve New Nodes** toggle.
     - **Access Log Retention:** `logs.db` retention days (`1–30`, default `7`) + current `logs.db` file size indicator + **Prune Now** button.
     - **Notifications (SMTP & Telegram):** Two side-by-side configuration cards with trigger toggles (`New Ban`, `Node Offline`, `Feed Error`) and **Send Test** buttons.
     - **Backup & Config:** Download `fairway.db` snapshot + Export/Import full YAML configuration.

---

## 7. Dockerfiles, Demo Compose & CI Matrix

### 7.1 `caddy/Dockerfile`
```dockerfile
ARG CADDY_VERSION=2.9
FROM caddy:${CADDY_VERSION}-builder-alpine AS builder

ARG EXTRA_PLUGINS=""
WORKDIR /src
COPY go.mod go.sum ./
COPY *.go ./

RUN set -eu; \
    EXTRA_ARGS=""; \
    for p in $EXTRA_PLUGINS; do EXTRA_ARGS="$EXTRA_ARGS --with $p"; done; \
    xcaddy build \
      --with github.com/fairway/caddy=/src \
      $EXTRA_ARGS

FROM caddy:${CADDY_VERSION}-alpine
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
```
- **CI Image Matrix (`.github/workflows/images.yml`):**
  - `fairway-caddy:latest` (`EXTRA_PLUGINS=""`)
  - `fairway-caddy:latest-cloudflare` (`EXTRA_PLUGINS="github.com/caddy-dns/cloudflare"`)
  - `fairway-caddy:latest-desec` (`EXTRA_PLUGINS="github.com/caddy-dns/desec"`)
  - `fairway-central:latest` (multi-arch `linux/amd64`, `linux/arm64`)

### 7.2 `central/Dockerfile`
- Stage 1 (CSS): Node alpine runs Tailwind + DaisyUI CLI against `fairway/templates/**/*.html` to produce minified `fairway/static/app.css`.
- Stage 2 (`oauth2-proxy`): Copies official static `oauth2-proxy` binary (matching target arch `amd64`/`arm64`) from `quay.io/oauth2-proxy/oauth2-proxy:v7.x.x`.
- Stage 3 (Runtime): `python:3.12-slim`, installs `requirements.txt`, copies `oauth2-proxy` binary to `/usr/local/bin/oauth2-proxy`, copies compiled `app.css` + vendored JS + Flask app, sets `EXPOSE 5000`, `VOLUME ["/data"]`, `ENTRYPOINT ["/app/entrypoint.sh"]`.

### 7.3 `docker-compose.yml` (Demo & Local Dev)
Includes:
- `fairway-central` (defaulting to `FAIRWAY_DEV_NO_AUTH=true` with commented OIDC env vars ready for prod, `fairway_data:/data`, port `5000:5000`).
- `fairway-caddy` (built from `./caddy`, pointing to `http://fairway-central:5000`, sample `Caddyfile` with `fairway` directive fronting an echo/demo backend on `:8080`).

---

## 8. Phased Implementation Plan & Verification Checklist

Execute in strict phases. Complete all tests for a phase before advancing.

### Phase 1 — Central Core: Split SQLite, Wire API & Sync Cache
- [ ] Initialize monorepo directories, `LICENSE`, `central/requirements.txt`, `central/seed/defaults.yaml`.
- [ ] Implement `db.py` (`fairway.db` + `logs.db` WAL initialization, migrations, thread-safe connection factory).
- [ ] Implement `yaml_io.py` (seed loader on empty DB + full YAML export/import).
- [ ] Implement `cache.py` (CIDR collapsing, allowlist subtraction, pre-gzipped JSON bytes + ETag invalidation).
- [ ] Implement `api.py`:
  - `POST /api/v1/nodes/enroll` (rate-limited, constant-time token check, key rotation, auto-approve toggle).
  - `GET /api/v1/sync` (Bearer auth, pending/revoked `403`, ETag `304`, gzip, heartbeat deltas).
  - `POST /api/v1/events` (gzip decode, `logs.db` batched `executemany()`, hook into engine).
- [ ] **Verify (`pytest central/tests/test_api.py`):** Enroll, re-enroll key rotation, revoked `403`, ETag `304` → state change → `200` with new ETag, gzipped events stored in `logs.db`.

### Phase 2 — Caddy Go Plugin (`fairway-caddy`) & Dockerfile
- [ ] Initialize `caddy/go.mod` (`caddy/v2`, `gaissmai/bart`).
- [ ] Implement `config.go`, `enroll.go`, `sync.go`, `clientip.go`, `matcher.go`, `blockpage.go`, `events.go`, `plugin.go`.
- [ ] Ensure `RegisterDirectiveOrder("fairway", httpcaddyfile.Before, "header")`, ACME exemption, double-URL-decoding normalization, zero-copy `ResponseWriter` (`Flusher`/`Hijacker`/`Unwrap`), and non-blocking bounded event queue.
- [ ] Write `caddy/Dockerfile` supporting `EXTRA_PLUGINS`.
- [ ] **Verify (`cd caddy && go test -race -v ./...`):**
  - Real IP spoofing tests (untrusted peer sending `X-Forwarded-For` vs Cloudflare trusted peer).
  - Double-encoded path traversal (`/%252e%252e/%252eenv`) & `exclude_hosts` tests.
  - Concurrent `atomic.Pointer` swap under parallel HTTP requests (`-race` clean).
  - Fail-open test when central server is unreachable.
  - `docker build` succeeds for base, `--build-arg EXTRA_PLUGINS="github.com/caddy-dns/cloudflare"`, and `--build-arg EXTRA_PLUGINS="github.com/caddy-dns/desec"`.

### Phase 3 — Detection Engine, Blocklists, IPtoASN & Notifications
- [ ] Implement `engine.py` (all 5 behavioral scenarios, URL rule `instant_ban` & `block_and_count`, static-asset skip, progressive repeat-offender multipliers, opt-in `/24` escalation).
- [ ] Implement `feeds.py` (line parser, `min_score`, Cloudflare IP sync, circuit breaker, error tracking).
- [ ] Implement `geoip.py` (IPtoASN download, gzip TSV parser, IPv4/IPv6 binary search).
- [ ] Implement `notifier.py` (async SMTP + Telegram worker with cooldown/dedupe).
- [ ] Implement `scheduler.py` (single background daemon thread: feeds, decision expiry, `logs.db` pruning, node offline check, weekly IPtoASN refresh, buffered node heartbeat flush).
- [ ] **Verify (`pytest central/tests/test_engine.py central/tests/test_feeds.py central/tests/test_geoip.py`):**
  - Cross-node 404 probing (10 hits from Node A + 10 hits from Node B triggers ban).
  - Repeat offender 1st/2nd/3rd ban duration escalation + 7d cap.
  - Opt-in `/24` escalation triggers at 5 distinct IPs and skips allowlisted subnets.
  - Feed circuit breaker rejects `0.0.0.0/0` and sudden empty/spike corruption.

### Phase 4 — CrowdSec-Style Web UI (HTMX + DaisyUI + Alpine.js)
- [ ] Configure custom DaisyUI themes (`fairway-dark` default + `fairway-light`) in `tailwind.config.js` with the exact surface/accent tokens from Section 6.1, vendored `htmx.min.js`, `alpine.min.js`, `chart.umd.min.js`, and optional vendored `Inter` / `JetBrains Mono` fonts.
- [ ] Build `base.html`: collapsible CrowdSec-style grouped sidebar (**Monitoring / Protection / Infrastructure**) with Lucide SVG icons, sticky glassmorphic topbar with `/` global search shortcut & live fleet ETag pill, sidebar OIDC Admin footer + theme toggle, and `HX-Trigger`-driven Alpine.js toast stack.
- [ ] Implement all 8 views + HTMX partials in `ui.py` matching Section 6.3: Overview (5 KPI cards + smooth gradient Chart.js + 3-column intelligence strip), Alerts (+ CrowdSec-style slide-over detail drawer), Decisions (2 tabs + TTL pills + manual ban modal), Access Logs (Ref ID search + live tail), Security Engines/Nodes (step-by-step CrowdSec enroll wizard modal + copy buttons), Blocklists (hub-style card grid + 1-click Cloudflare card), Rules & Scenarios (+ live URL Rule Tester + YAML import/export), Settings (allowlists, token rotation, retention, SMTP/Telegram test, DB download).
- [ ] Ensure every empty state has a designed icon + CTA, all technical values use `font-mono tabular-nums`, and all badges use soft translucent semantic pills.
- [ ] **Verify (`pytest central/tests/test_ui.py` + Visual Check):** Auth guard rejects external spoofed `X-Forwarded-User`, CSRF enforced on mutations, all pages & HTMX partials return `200`, zero external CDN links in rendered HTML, and visually inspect rendered desktop (1440px) & mobile (390px) views in both `fairway-dark` and `fairway-light` themes to verify layout polish and zero horizontal overflow.

### Phase 5 — Bundled `oauth2-proxy`, Docker Compose, CI & End-to-End Tests
- [ ] Write `central/Dockerfile` (multi-stage CSS + `oauth2-proxy` binary + Python runtime) and `central/entrypoint.sh`.
- [ ] Write root `docker-compose.yml`, `README.md`, and `.github/workflows/images.yml`.
- [ ] **End-to-End Integration Verification (Docker Compose):**
  1. Bring up `fairway-central` + 2 `fairway-caddy` nodes (`edge-1`, `edge-2`).
  2. Verify both nodes auto-enroll and appear `Online` in `/nodes`.
  3. Send benign `GET /` → `200 OK`, appears in Access Logs Explorer.
  4. Send `GET /.env` to `edge-1` → immediate `403` with `fw-...` Reference ID; within 15s, `GET /` from the same IP to `edge-2` returns `403` (fleet-wide ban propagated!).
  5. Search the `fw-...` Reference ID in Access Logs and inspect the Alert drawer; click **Unban** → verify access restored on both nodes after next sync.
  6. Stop `fairway-central` → verify `edge-1` continues serving clean traffic (fail-open) while still enforcing cached bans.
  7. Verify `oauth2-proxy` mode redirects `/` to OIDC while allowing `/api/v1/sync` with Bearer token.
