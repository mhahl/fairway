# Fairway

**Fairway** is an open-source, Caddy-native collaborative WAF & intrusion prevention system. A fleet of `fairway-caddy` edge reverse proxies enforces allowlists, IP/CIDR blocklists, and URL/header rules lock-free in memory while streaming access telemetry to a stateless, High-Availability `fairway-central` control plane (backed by PostgreSQL and Redis) for cross-node behavioral detection, threat feed aggregation, and fleet-wide ban propagation.

## Features

- **Lock-free edge enforcement (`bart.Lite`):** Allowlists, IP/CIDR blocklists, and compiled RE2 URL/header rules execute against an `atomic.Pointer` snapshot with zero hot-path network calls.
- **Fail-open resilience & disk cache:** Edge nodes persist their latest gzipped state snapshot to `/data/fairway/state.json.gz` so restarts retain protection even if `fairway-central` is temporarily unreachable, and retry enrollment/sync with exponential backoff.
- **60-second local instant-ban cache:** Clients triggering an `instant_ban` URL rule are blocked immediately on the edge node (bounded 10,000-entry in-memory cache) without waiting for the event flush and central sync round-trip.
- **Compute Challenge (Proof of Work):** Zero-dependency SHA-256 Web Worker challenges enforced lock-free at the Caddy edge across 5 surfaces — named per-host Compute Challenge policies (`pow_policies`, most-specific host match wins), `challenge` URL/header rules, `challenge` behavioral scenarios & IP/CIDR decisions, `challenge` HTTP/GeoIP/ASN blocklists, and per-site `fairway challenge` Caddyfile directives — with fleet-shared HMAC pass cookies bound to `Host + User-Agent + /24 (IPv4) or /64 (IPv6)`, strict `429` JSON denials for non-HTML clients, single-use replay protection, and default `pow_abuse` ban escalation.
- **URL, header, method, and wildcard-host rules:** Match normalized paths, query strings, User-Agent, or arbitrary request headers using `prefix`, `exact`, `contains_ci`, or Go RE2 `regex`, scoped by HTTP method and `include_hosts` / `exclude_hosts` (supporting `*.example.com` wildcards) with `instant_ban`, `block_and_count`, `challenge`, `log_only`, and `dry_run` modes.
- **Behavioral detection & escalation:** Cross-node sliding-window scenarios (`http_404_probing`, `http_5xx_abuse`, `crawl_non_statics`, `rate_flood`) with progressive repeat-offender ban escalation and opt-in `/24` (IPv4) / `/64` (IPv6) subnet escalation.
- **Multi-format, authenticated, & GeoIP/ASN blocklists:** Ingest line-based, CSV, and JSON/NDJSON threat feeds with optional `Header-Name: Value` authentication, `ETag` / `Last-Modified` conditional requests, minimum confidence score filtering, and circuit breakers — plus built-in `geo_country` and `geo_asn` blocklists compiled from IPtoASN data.
- **24-hour impact preview & true CIDR lookup:** Preview how a candidate blocklist would affect the last 24 hours of real traffic before enabling it, and look up any IP address across all active decisions and CIDR blocklists.
- **Curated Preset Packs & Feed Catalog:** One-click installation of curated exploit-trap rule packs and vetted public IP threat feeds directly from the console.
- **First-class YAML editors & rule tester:** Edit, validate (including RE2 regex validation), import, and export rules, scenarios, and blocklists as YAML with merge or replace modes.
- **Security Engine (Node Inspector) & alerting:** Inspect per-node health, synced ETag, request/block/dropped-event counters, and receive alert notifications via SMTP or Telegram.
- **Stateless HA control plane (PostgreSQL + Redis + Kubernetes):** Multi-replica Flask + Gunicorn (`FAIRWAY_GUNICORN_WORKERS`, `FAIRWAY_GUNICORN_THREADS`) with zero local persistent disks and OpenShift `restricted-v2` SCC hardening. PostgreSQL (`psycopg3` + SQLAlchemy 2.0) stores relational state and GeoIP blobs; Redis shares sliding detection windows, monotonic sync cache/ETags, node heartbeat buffers, enrollment rate limits, notification dedup, and distributed locks. Native Kubernetes `CronJob`s (`python3 -m fairway.jobs <task>`) handle scheduled maintenance, with bundled `oauth2-proxy` for OIDC SSO and zero runtime CDN dependencies.
- **URL & metadata inspection only:** Request bodies are never buffered or parsed. Strict RFC 8555 ACME HTTP-01 challenges (`GET`/`HEAD /.well-known/acme-challenge/<token>`) are always exempted.

## Quickstart (Local Demo)

```bash
docker compose up --build
```

Starts `postgres:19-alpine`, `redis:8-alpine`, `fairway-central` (seeded from `deploy/k8s/base/rules/`), an `echo` upstream, and `fairway-caddy`. Demo ports bind strictly to loopback (`127.0.0.1`):

- **Web Console:** `http://127.0.0.1:5000` (runs with `FAIRWAY_DEV_NO_AUTH=true` in the demo compose)
- **Protected Caddy Edge:** `http://127.0.0.1:8080`

Test an exploit trap:

```bash
curl -i http://127.0.0.1:8080/.env
```

## Kubernetes & OpenShift Deployment

Fairway ships with a production Kustomize layout in [deploy/k8s/](deploy/k8s/README.md):

- **Portable Base (`deploy/k8s/base/`):** 2-replica `fairway-central` Deployment (`restricted-v2` compliant, `readOnlyRootFilesystem: true`, `/healthz` + `/readyz`, soft anti-affinity), `PodDisruptionBudget`, `redis:8-alpine` `StatefulSet` (1Gi PVC + AOF persistence), 5 native `CronJob`s (`maintenance`, `feeds`, `prune`, `cloudflare`, `geoip`), default-deny `NetworkPolicy`, and canonical rules in [deploy/k8s/base/rules/](deploy/k8s/base/rules/README.md) generated into `ConfigMap/fairway-rules`.
- **OpenShift Overlay (`deploy/k8s/overlays/openshift/`):** CloudNativePG PostgreSQL `Cluster`, `ExternalSecret` (`ClusterSecretStore/doppler-auth-api`), `cert-manager` `Certificate` + OpenShift `Route` (`externalCertificate`) with scoped router RBAC, and OpenShift-aware `NetworkPolicy`s.

See [deploy/k8s/README.md](deploy/k8s/README.md) for Doppler secret keys, ArgoCD sync notes, and `oc kustomize` / `--dry-run=server` validation commands.

## Prebuilt Container Images (GHCR)

Published automatically via [.github/workflows/images.yml](.github/workflows/images.yml) (`linux/amd64`, `linux/arm64`):

- `ghcr.io/mhahl/fairway-central:latest`
- `ghcr.io/mhahl/fairway-caddy:latest` (Caddy 2.11.9)
- `ghcr.io/mhahl/fairway-caddy:latest-cloudflare` (Caddy 2.11.9 + `caddy-dns/cloudflare`)
- `ghcr.io/mhahl/fairway-caddy:latest-desec` (Caddy 2.11.9 + `caddy-dns/desec`)

## Caddyfile Configuration

```caddyfile
example.com {
    fairway
    reverse_proxy app:8080
}

protected.example.com {
    fairway {
        challenge 4
        exempt_path /api/webhooks/ /rss.xml
    }
    reverse_proxy app:8080
}

staging.example.com {
    fairway dry_run
    reverse_proxy staging:8080
}

health.example.com {
    fairway off
    respond "ok" 200
}
```

## Environment Variables

### `fairway-caddy` (Edge Node)

| Variable | Required | Default | Description |
|---|---|---|---|
| `FAIRWAY_URL` | Yes | — | Base URL of `fairway-central` (`https://` required for public hosts unless `FAIRWAY_ALLOW_INSECURE_HTTP=true`) |
| `FAIRWAY_ENROLL_TOKEN` | Yes* | — | Fleet enrollment token (*only required until `/data/fairway/credentials.json` is persisted) |
| `FAIRWAY_NODE_NAME` | No | container hostname | Unique readable node name (`[a-zA-Z0-9._-]{1,64}`) |
| `FAIRWAY_SYNC_INTERVAL` | No | `15s` | Poll interval for `GET /api/v1/sync` (Go duration string) |
| `FAIRWAY_FLUSH_INTERVAL` | No | `5s` | Maximum buffer window for `POST /api/v1/events` |
| `FAIRWAY_BLOCK_MODE` | No | `html` | Block response format: `html` (HTML for browsers, JSON otherwise), `plain` (text/plain), or `custom_status` (empty body with configured status code) |
| `FAIRWAY_BLOCK_STATUS` | No | `403` | HTTP status code returned on block (`400`–`599`) |
| `FAIRWAY_DRY_RUN` | No | `false` | Log & report rule/ban matches without blocking traffic |
| `FAIRWAY_ALLOW_INSECURE_HTTP` | No | `false` | Allow plain `http://` `FAIRWAY_URL` to non-private hosts |
| `FAIRWAY_LOG_STATIC_ASSETS` | No | `true` | Set `false` to skip logging allowed `<400` static asset hits (`.css`, `.js`, images, fonts, media) |

### `fairway-central` (Control Plane)

| Variable | Required | Default | Description |
|---|---|---|---|
| `FAIRWAY_DATABASE_URL` | Yes | — | PostgreSQL SQLAlchemy URL (`postgresql+psycopg://...`; `postgres://` and `postgresql://` are normalized automatically) |
| `FAIRWAY_LOGS_DATABASE_URL` | No | *(inherits `FAIRWAY_DATABASE_URL`)* | Optional separate PostgreSQL URL for the `access_logs` telemetry table |
| `FAIRWAY_REDIS_URL` | Yes | — | Redis URL used for shared sliding windows, monotonic sync cache/ETags, heartbeats, rate limits, notification dedup, and CronJob locks (e.g. `redis://:password@fairway-redis:6379/0`) |
| `FAIRWAY_REDIS_PREFIX` | No | `fairway` | Key prefix for all Fairway keys stored in Redis |
| `FAIRWAY_SEED_DIR` | No | *(empty)* | Colon-separated directories (walked recursively, skipping Kubernetes dot-symlinks) and/or YAML files loaded on boot or via `fairway.jobs sync-config` (e.g. `/etc/fairway/rules:/etc/fairway/secret-rules`; canonical rules live in [deploy/k8s/base/rules/](deploy/k8s/base/rules/README.md)). Legacy alias `FAIRWAY_SEED_FILE` is also supported |
| `FAIRWAY_CONFIG_SYNC_MODE` | No | `seed` | Declarative config sync mode for `FAIRWAY_SEED_DIR`: `seed` (only when DB is empty, preserving Web UI edits), `merge` (upsert on boot/sync), or `reconcile` (replace DB config from YAML) |
| `FAIRWAY_ENROLL_TOKEN` | No | auto-generated in Postgres | Authoritative fleet enrollment token override (rendered read-only in Settings UI when set via Secret/env) |
| `FAIRWAY_FLASK_SECRET_KEY` | No | auto-generated in Postgres | Authoritative Flask session signing key override |
| `FAIRWAY_POW_SECRET` | No | auto-generated in Postgres | Authoritative fleet PoW HMAC signing secret override (64 hex chars) |
| `FAIRWAY_SMTP_PASSWORD` | No | — | Authoritative SMTP password override (never persisted in Postgres when set via Secret/env) |
| `FAIRWAY_TELEGRAM_BOT_TOKEN` | No | — | Authoritative Telegram bot token override (never persisted in Postgres when set via Secret/env) |
| `FAIRWAY_SETTING_<UPPER_KEY>` | No | — | Authoritative ConfigMap/Secret override for any Fairway setting key (takes precedence over PostgreSQL and renders read-only in the Settings UI) |
| `FAIRWAY_PUBLIC_URL` | Yes (OIDC) | — | Public external URL of the Web Console (e.g. `https://fairway.example.com`). Required in OIDC mode (`FAIRWAY_DEV_NO_AUTH=false`); used for OIDC callback URL and cookie security |
| `FAIRWAY_OIDC_ISSUER_URL` | Yes (OIDC) | — | OIDC provider discovery issuer URL |
| `FAIRWAY_OIDC_CLIENT_ID` | Yes (OIDC) | — | OIDC client ID |
| `FAIRWAY_OIDC_CLIENT_SECRET` | Yes (OIDC) | — | OIDC client secret (passed to `oauth2-proxy` via env var, never CLI args) |
| `FAIRWAY_OIDC_COOKIE_SECRET` | Yes (OIDC) | — | 32-byte URL-safe base64 cookie encryption secret shared across all `fairway-central` replicas |
| `FAIRWAY_OIDC_EMAIL_DOMAINS` | No | `*` | Comma-separated allowed email domains for OIDC logins |
| `FAIRWAY_OIDC_ALLOWED_GROUPS` | No | — | Comma-separated OIDC group claims allowed to access the console (automatically requests the `groups` scope) |
| `FAIRWAY_OIDC_SCOPE` | No | `openid email profile groups` *(when groups set)* | Custom OIDC scope string passed to `oauth2-proxy` |
| `FAIRWAY_OIDC_ALLOWED_EMAILS` | No | — | Comma-separated exact email allowlist for OIDC logins |
| `FAIRWAY_OIDC_SESSION_STORE` | No | `cookie` | `oauth2-proxy` session store (`cookie` for encrypted browser cookies, or `redis` to use `FAIRWAY_REDIS_URL`) |
| `FAIRWAY_GUNICORN_WORKERS` | No | `2` | Number of Gunicorn worker processes per pod |
| `FAIRWAY_GUNICORN_THREADS` | No | `4` | Number of threads per Gunicorn worker |
| `FAIRWAY_DEV_NO_AUTH` | No | `false` | Set `true` for local development without `oauth2-proxy` (disables OIDC and enables template auto-reload) |
| `FAIRWAY_DISABLE_BACKGROUND` | No | `false` | Set `true` to disable the async notification delivery thread (useful for testing or offline tooling) |
| `FAIRWAY_ALLOW_PRIVATE_FEEDS` | No | `false` | Set `true` to allow blocklist HTTP feeds targeting private/loopback IP ranges (blocked by default for SSRF protection) |

## Production OIDC Mode

By default (`FAIRWAY_DEV_NO_AUTH=false`), each `fairway-central` pod runs Gunicorn on `127.0.0.1:5001` behind bundled `oauth2-proxy` on `0.0.0.0:5000`. `/api/v1/*`, `/healthz`, and `/readyz` bypass `oauth2-proxy`; API endpoints authenticate using Fairway node tokens.

```env
FAIRWAY_PUBLIC_URL=https://fairway.example.com
FAIRWAY_OIDC_ISSUER_URL=https://auth.example.com/application/o/fairway/
FAIRWAY_OIDC_CLIENT_ID=fairway
FAIRWAY_OIDC_CLIENT_SECRET=your-client-secret
FAIRWAY_OIDC_COOKIE_SECRET=your-32-byte-base64url-secret
FAIRWAY_OIDC_ALLOWED_GROUPS=fairway-admins
```

See [docs/deployment-oidc.md](docs/deployment-oidc.md) for reverse-proxy headers and provider recipes (Authentik, Keycloak, Authelia).

## Local Development & Testing

### Python (`fairway-central`)

Tests and local runs require PostgreSQL and Redis (e.g. via `podman`/`docker` `postgres:19-alpine` and `redis:8-alpine`):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r central/requirements.txt pytest

# Run unit & multi-replica HA tests against PostgreSQL + Redis
FAIRWAY_TEST_DATABASE_URL="postgresql+psycopg://fairway:fairway@127.0.0.1:5432/fairway_test" \
FAIRWAY_TEST_REDIS_URL="redis://127.0.0.1:6379/15" \
  pytest -v central/tests/

# Run locally without OIDC
FAIRWAY_DEV_NO_AUTH=true \
FAIRWAY_DATABASE_URL="postgresql+psycopg://fairway:fairway@127.0.0.1:5432/fairway" \
FAIRWAY_REDIS_URL="redis://127.0.0.1:6379/0" \
FAIRWAY_SEED_DIR="deploy/k8s/base/rules" \
  gunicorn -w 2 --threads 4 --no-control-socket --bind 127.0.0.1:5000 "fairway.app:create_app()"

# Run scheduled maintenance jobs manually (orchestrated by K8s CronJobs in production)
python3 -m fairway.jobs maintenance   # maintenance | feeds | prune | cloudflare | geoip | sync-config
```

### Go (`fairway-caddy`)

```bash
cd caddy
go vet ./...
go test -race -v ./...
```

### Rebuilding CSS (Tailwind CSS v4 + DaisyUI v5)

All UI assets are vendored inside `central/fairway/static/` with no runtime Node.js requirement. After modifying Jinja templates or `central/fairway/static/input.css`, rebuild `central/fairway/static/app.css`:

```bash
cd central
npm ci
npm run build:css
```

## Documentation

- [Kubernetes & OpenShift Deployment](deploy/k8s/README.md) — Kustomize base & OpenShift overlay (CNPG PostgreSQL, Redis StatefulSet, External Secrets, Route + cert-manager, CronJobs, NetworkPolicies).
- [Canonical Rules & Recursive Seed Library](deploy/k8s/base/rules/README.md) — Modular YAML rule packs, behavioral scenarios, Compute Challenge policies, threat feeds, and `FAIRWAY_SEED_DIR` / `FAIRWAY_CONFIG_SYNC_MODE` usage.
- [Architecture & Wire API](docs/architecture.md) — Edge/central HA architecture, PostgreSQL + Redis shared state, Kubernetes CronJobs, and `/api/v1/*` protocol contract.
- [Production Deployment & OIDC](docs/deployment-oidc.md) — Reverse-proxy TLS headers, `FAIRWAY_PUBLIC_URL`, shared cookie secret, and Authentik/Keycloak/Authelia recipes.
- [Operations Runbook](docs/operations.md) — Backup/restore, node lifecycle & key rotation, blocklist circuit breakers & Force Sync, GeoIP/ASN feeds, and event/log tuning.
- [Security Policy](SECURITY.md) — Vulnerability reporting and security architecture overview.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
