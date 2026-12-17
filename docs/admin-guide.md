# Fairway Admin & Operations Guide

This guide covers deploying, configuring, securing, monitoring, and maintaining **`fairway-caddy`** edge nodes and the **`fairway-central`** control plane. For Linux host engines and firewall enforcers (`fairway-agent`), see the **[Host Agent & Enforcer Guide](agent-guide.md)**.

---

## 1. Deploying `fairway-caddy` Edge Nodes

### Container Images
Prebuilt multi-arch (`linux/amd64`, `linux/arm64`) images ship via GHCR:
- `ghcr.io/mhahl/fairway-caddy:latest`
- `ghcr.io/mhahl/fairway-caddy:latest-cloudflare` (includes `caddy-dns/cloudflare`)
- `ghcr.io/mhahl/fairway-caddy:latest-desec` (includes `caddy-dns/desec`)

To build a custom Caddy binary with additional plugins, pass `EXTRA_PLUGINS` to [caddy/Dockerfile](../caddy/Dockerfile):

```bash
docker build -t my-fairway-caddy \
  --build-arg EXTRA_PLUGINS="--with github.com/caddy-dns/route53" \
  ./caddy
```

### Caddyfile Directives
`fairway` is registered in Caddy's directive order immediately before `header`.

```caddyfile
# 1. Default protection (enforces synced rules, decisions, and pow_policies)
app.example.com {
    fairway
    reverse_proxy app:8080
}

# 2. Per-site Compute Challenge override (difficulty 1..8, auto|interactive) with exempt paths
protected.example.com {
    fairway {
        challenge 5 interactive
        exempt_path /api/webhooks/ /rss.xml
    }
    reverse_proxy app:8080
}

# 3. Single-line challenge form
docs.example.com {
    fairway challenge 4 auto
    reverse_proxy docs:8080
}

# 4. Dry-run mode (logs & reports rule/ban matches without blocking)
staging.example.com {
    fairway dry_run
    reverse_proxy staging:8080
}

# 5. Explicitly disable Fairway on a site block
health.example.com {
    fairway off
    respond "ok" 200
}
```

### Edge Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `FAIRWAY_URL` | Yes | — | Base URL of `fairway-central`. Public hosts require `https://` unless `FAIRWAY_ALLOW_INSECURE_HTTP=true`. |
| `FAIRWAY_ENROLL_TOKEN` | Yes* | — | Fleet enrollment token (*only needed until `/data/fairway/credentials.json` is persisted with mode `0600`). |
| `FAIRWAY_NODE_NAME` | No | hostname | Unique node identifier (`[a-zA-Z0-9._-]{1,64}`). |
| `FAIRWAY_NODE_TAGS` | No | *(empty)* | Comma-separated Engine Tags sent on initial enrollment (e.g. `web-edge,dmz,prod`). |
| `FAIRWAY_SYNC_INTERVAL` | No | `15s` | Poll interval for `GET /api/v1/sync` (Go duration). |
| `FAIRWAY_FLUSH_INTERVAL` | No | `5s` | Max flush interval for `POST /api/v1/events`. |
| `FAIRWAY_BLOCK_MODE` | No | `html` | `html` (HTML for browser `Accept: text/html`, JSON otherwise), `plain`, or `custom_status`. |
| `FAIRWAY_BLOCK_STATUS` | No | `403` | HTTP status code returned on block (`400`–`599`). |
| `FAIRWAY_DRY_RUN` | No | `false` | Node-wide dry-run override. |
| `FAIRWAY_ALLOW_INSECURE_HTTP` | No | `false` | Allow plain `http://` `FAIRWAY_URL` to non-private hosts. |
| `FAIRWAY_LOG_STATIC_ASSETS` | No | `true` | Set `false` to skip logging allowed `<400` static asset hits (`.css`, `.js`, images, fonts, media). |

> **Persistence:** Mount Caddy’s `/data` volume persistently. Fairway stores `/data/fairway/credentials.json` and `/data/fairway/state.json.gz` inside `/data` so restarts stay protected even if `fairway-central` is temporarily offline.

### Client IP Resolution (Behind Cloudflare or Upstream Proxies)
1. Enable **Cloudflare Auto-Sync** in **Blocklists** (or run the `cloudflare` CronJob). Fairway stores Cloudflare ranges separately as `cloudflare_proxies`. `CF-Connecting-IP` is trusted **only** when the immediate TCP peer is in `cloudflare_proxies`.
2. Add any other reverse proxies / load balancers in **Settings → Allowlists & Trusted Proxies** with `kind: trusted_proxy`. `X-Forwarded-For` is walked right-to-left until the first untrusted or invalid IP.

---

## 2. Configuring `fairway-central`

`fairway-central` is stateless and horizontally scalable (`FAIRWAY_GUNICORN_WORKERS`, `FAIRWAY_GUNICORN_THREADS`) with zero local persistent disk required.

### Core Database, Redis & Sync Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `FAIRWAY_DATABASE_URL` | Yes | — | PostgreSQL URL (`postgresql+psycopg://...`; `postgres://` and `postgresql://` are normalized). |
| `FAIRWAY_LOGS_DATABASE_URL` | No | *(inherits `FAIRWAY_DATABASE_URL`)* | Optional separate PostgreSQL instance for high-volume `access_logs`. |
| `FAIRWAY_REDIS_URL` | Yes | — | Redis URL (`redis://:password@host:6379/0`) for sliding windows, `SyncCache`, heartbeats, rate limits, and CronJob locks. |
| `FAIRWAY_REDIS_PREFIX` | No | `fairway` | Namespace prefix for all Fairway Redis keys. |
| `FAIRWAY_SEED_DIR` | No | *(empty)* | Colon-separated directories/YAML files (`FAIRWAY_SEED_FILE` alias also supported). Dotfiles and Kubernetes `..data` symlinks are skipped. |
| `FAIRWAY_CONFIG_SYNC_MODE` | No | `seed` | `seed` (only when DB config tables are empty), `merge` (non-destructive upsert), or `reconcile` (replace DB config from YAML, preserving auto-synced Cloudflare proxies). |
| `FAIRWAY_GUNICORN_WORKERS` | No | `2` | Gunicorn worker processes per replica. |
| `FAIRWAY_GUNICORN_THREADS` | No | `4` | Threads per Gunicorn worker. |
| `FAIRWAY_DISABLE_BACKGROUND` | No | `false` | Disable async notification worker thread (useful for tests/CLI tooling). |
| `FAIRWAY_ALLOW_PRIVATE_FEEDS` | No | `false` | Allow blocklist HTTP feeds targeting private/loopback IPs (SSRF protection blocks them by default). |

### Authoritative Kubernetes / Secret Setting Overrides
Any Fairway setting can be locked via environment variables so secrets stay out of PostgreSQL and render read-only (**Managed via ConfigMap/Secret**) in the UI:

- **Dedicated secret variables**: `FAIRWAY_ENROLL_TOKEN`, `FAIRWAY_FLASK_SECRET_KEY`, `FAIRWAY_POW_SECRET`, `FAIRWAY_SMTP_PASSWORD`, `FAIRWAY_TELEGRAM_BOT_TOKEN`
- **Generic prefix**: `FAIRWAY_SETTING_<UPPER_KEY>` (for example, `FAIRWAY_SETTING_LOG_RETENTION_DAYS=14`, `FAIRWAY_SETTING_PROGRESSIVE_BANS=true`, `FAIRWAY_SETTING_AUTO_APPROVE_NODES=false`)

### Authentication & OIDC Variables
See [docs/deployment-oidc.md](deployment-oidc.md) for reverse-proxy headers and Authentik/Keycloak/Authelia recipes:

- `FAIRWAY_DEV_NO_AUTH`: Set `true` only for local dev without `oauth2-proxy`.
- `FAIRWAY_PUBLIC_URL`: External `https://...` URL for OIDC callbacks and `Secure` cookies.
- `FAIRWAY_OIDC_ISSUER_URL`, `FAIRWAY_OIDC_CLIENT_ID`, `FAIRWAY_OIDC_CLIENT_SECRET`, `FAIRWAY_OIDC_COOKIE_SECRET`
- `FAIRWAY_OIDC_EMAIL_DOMAINS`, `FAIRWAY_OIDC_ALLOWED_GROUPS`, `FAIRWAY_OIDC_ALLOWED_EMAILS`, `FAIRWAY_OIDC_SCOPE`, `FAIRWAY_OIDC_SESSION_STORE` (`cookie` or `redis`)

### Health, Readiness & Security Headers
- `GET /healthz`: Fast process liveness probe (`200 {"status":"ok"}`).
- `GET /readyz`: Verifies PostgreSQL (`SELECT 1`) and Redis (`PING`), returning `200` when both are healthy or `503` otherwise. Both bypass `oauth2-proxy`.
- Every Console response sets `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and a self-hosted `Content-Security-Policy` (`default-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, `frame-ancestors 'none'`).

---

## 3. Scheduled Tasks & CLI (`fairway.jobs`)

Scheduled maintenance is decoupled from web pods into Redis-locked CLI invocations (`python3 -m fairway.jobs <task>`), deployed as Kubernetes `CronJob`s in [deploy/k8s/base/cronjobs.yaml](../deploy/k8s/base/cronjobs.yaml):

| Task | Default Schedule | Purpose | Options |
|---|---|---|---|
| `maintenance` | `* * * * *` | Flush Redis node heartbeats to PostgreSQL, delete expired `decisions`, auto-disable expired `url_rules` & `scenarios`, alert on active nodes offline `>120s`. | — |
| `feeds` | `*/5 * * * *` | Refresh due enabled HTTP and GeoIP/ASN blocklists (auto-bootstrapping GeoIP into `system_blobs` on first run), invalidate `SyncCache`, dispatch feed-error alerts. | `--force` |
| `prune` | `15 * * * *` | Chunked retention cleanup (5,000 rows/batch) for `access_logs`, `security_events`, `alerts` (`alert_retention_days`), `offense_history` (7 days), and old `decision_changelog` rows. | — |
| `cloudflare` | `0 3 * * *` | Sync Cloudflare IPv4/IPv6 ranges when `cloudflare_auto_sync=true`. | `--force` |
| `geoip` | `0 4 * * 0` | Download `ip2asn-combined.tsv.gz`, store in PostgreSQL `system_blobs`, update Redis `geoip:sha256`, and recompile enabled GeoIP/ASN blocklists. | `--force` |
| `sync-config` | *(on-demand)* | Apply YAML files from `FAIRWAY_SEED_DIR` into PostgreSQL. | `--mode seed|merge|reconcile`, `--seed-dir <paths>` |

Example manual invocations:

```bash
# Reconcile declarative CRD rules from GitOps ConfigMaps
python3 -m fairway.jobs sync-config --mode reconcile --seed-dir /etc/fairway/rules

# Force-refresh all enabled blocklist feeds
python3 -m fairway.jobs feeds --force

# Bootstrap/refresh GeoIP database immediately
python3 -m fairway.jobs geoip --force
```

---

## 4. Node Lifecycle & Key Rotation

| Status | Behavior |
|---|---|
| `active` | Full access to `GET /api/v1/sync` and `POST /api/v1/events`. |
| `pending` | Created when `auto_approve_nodes=false`. Sync/events return `403`; edge stays fail-open and polls every 60s until approved in **Security Engines**. |
| `revoked` | Sync/events immediately return `403`. **Revoked nodes cannot auto-reactivate via `/api/v1/nodes/enroll`** even when `auto_approve_nodes=true`; an admin must reactivate or delete the node in the console. |

- **Rotating a single node key**: Click **Rotate Key** (or delete the node) in **Security Engines**. On the next `401`, if the edge node still holds a valid `FAIRWAY_ENROLL_TOKEN`, it clears the rejected key and re-enrolls automatically.
- **Rotating the fleet `FAIRWAY_ENROLL_TOKEN`**: Rotate in **Settings** (or via your secret manager / Doppler if env-managed). Existing `active` nodes continue using their `sk_node_...` API keys unaffected; only newly enrolling nodes need the new enrollment token.
- **Enrollment brute-force protection**: Failed `/api/v1/nodes/enroll` calls are rate-limited in Redis to 10 failures per 300s per client IP (`429`).

---

## 5. Blocklist Circuit Breakers & GeoIP

Every HTTP blocklist fetch enforces safety circuit breakers before committing entries:
- **Broad prefix guard**: Rejects IPv4 prefixes broader than `/8` (`0.0.0.0/0`) and IPv6 broader than `/24` (`::/0`).
- **Empty feed guard**: Rejects a 0-entry payload when the feed previously had entries.
- **Spike guard**: Rejects updates jumping `> 3×` when previous count was `> 1,000` entries (bypassable manually via **Force Sync** in **Blocklists**).
- **Size & timeout guard**: Caps downloads at 25 MB and 30s timeout.
- **SSRF guard**: Resolves hostnames pre-connect, blocks non-global IPs unless `FAIRWAY_ALLOW_PRIVATE_FEEDS=true`, validates redirects hop-by-hop without leaking `auth_header` cross-host, and forbids proxy-auth headers (`X-Forwarded-*`, `X-Auth-Request-*`, `X-Real-IP`, `Host`, `Cookie`) in `auth_header`.

---

## 6. Notifications (SMTP & Telegram)

Configure under **Settings → Notifications**:
- Triggers: **Notify on New Ban**, **Notify on Node Offline** (`>120s`), and **Notify on Feed Error**.
- **HA cooldown & burst protection** ([notifier.py](../central/fairway/notifier.py)):
  - Ban alerts have a **15-minute** per-`(ip, scenario)` cooldown in Redis (`notify:cool:{ip}:{scenario}`).
  - If more than **10** ban notifications fire within **60s**, Fairway sends one burst-suppression summary rather than flooding your inbox/chat.
  - Web pods send asynchronously via a background thread; short-lived `fairway.jobs` CronJobs send synchronously (`sync=True`) so alerts flush before pod exit.

---

## 7. Backup, Restore & Performance Tuning

### Backup & Restore
- **Database**: All persistent configuration, decisions, alerts, nodes, and GeoIP blobs reside in PostgreSQL (`FAIRWAY_DATABASE_URL`). Use standard `pg_dump` / `pg_restore` or CloudNativePG scheduled backups (`overlays/openshift/cnpg-cluster.yaml`).
- **Declarative YAML export**: Download the complete Kubernetes CRD configuration via **Settings → Export YAML** (`GET /rules/export?scope=full`). Feed `authHeader` secrets and `pow_secret` are intentionally omitted from UI YAML exports.
- **Redis**: Holds ephemeral sliding windows, `SyncCache` snapshots (rebuilt automatically from PostgreSQL on miss), heartbeat deltas, and distributed locks. Enabling AOF persistence (`deploy/k8s/base/redis-statefulset.yaml`) preserves sliding windows across Redis restarts.

### High-Traffic Tuning
- **Reduce edge event volume**: Set `FAIRWAY_LOG_STATIC_ASSETS=false` on `fairway-caddy` to skip logging allowed `<400` static asset hits while still logging blocks and `>=400` errors.
- **Tune flush interval**: Lower `FAIRWAY_FLUSH_INTERVAL` (e.g. `2s`) if edge nodes log `X-Fairway-Dropped-Events` during traffic spikes (each node buffers up to 8,192 normal + 4,096 priority events and flushes 250 events per batch).
- **Split telemetry database**: Point `FAIRWAY_LOGS_DATABASE_URL` at a dedicated PostgreSQL instance to isolate `access_logs` I/O from control-plane state (`decisions`, `alerts`, `url_rules`).
- **Tune log retention**: Lower `log_retention_days` (1–30 days, default 7) in **Settings** or via `FAIRWAY_SETTING_LOG_RETENTION_DAYS`.
