# Fairway

**Fairway** is an open-source, Caddy-native collaborative WAF & intrusion prevention system. A fleet of `fairway-caddy` edge reverse proxies enforces allowlists, IP/CIDR blocklists, and URL/header rules lock-free in memory while streaming access telemetry to a single-container `fairway-central` server for cross-node behavioral detection, threat feed aggregation, and fleet-wide ban propagation.

## Features

- **Lock-free edge enforcement (`bart.Lite`):** Allowlists, IP/CIDR blocklists, and compiled RE2 URL/header rules execute against an `atomic.Pointer` snapshot with zero hot-path network calls.
- **Fail-open resilience & disk cache:** Edge nodes persist their latest gzipped state snapshot to `/data/fairway/state.json.gz` so restarts retain protection even if `fairway-central` is temporarily unreachable, and retry enrollment/sync with exponential backoff.
- **60-second local instant-ban cache:** Clients triggering an `instant_ban` URL rule are blocked immediately on the edge node (bounded 10,000-entry in-memory cache) without waiting for the event flush and central sync round-trip.
- **Proof of Work (PoW) Shield:** Zero-dependency SHA-256 Web Worker challenges enforced lock-free at the Caddy edge across 5 surfaces — named per-host Shield policies (`pow_policies`, most-specific host match wins), `challenge` URL/header rules, `challenge` behavioral scenarios & IP/CIDR decisions, `challenge` HTTP/GeoIP/ASN blocklists, and per-site `fairway challenge` Caddyfile directives — with fleet-shared HMAC pass cookies bound to `Host + User-Agent + /24 (IPv4) or /64 (IPv6)`, strict `429` JSON denials for non-HTML clients, single-use replay protection, and default `pow_abuse` ban escalation.
- **URL, header, method, and wildcard-host rules:** Match normalized paths, query strings, User-Agent, or arbitrary request headers using `prefix`, `exact`, `contains_ci`, or Go RE2 `regex`, scoped by HTTP method and `include_hosts` / `exclude_hosts` (supporting `*.example.com` wildcards) with `instant_ban`, `block_and_count`, `challenge`, `log_only`, and `dry_run` modes.
- **Behavioral detection & escalation:** Cross-node sliding-window scenarios (`http_404_probing`, `http_5xx_abuse`, `crawl_non_statics`, `rate_flood`) with progressive repeat-offender ban escalation and opt-in `/24` (IPv4) / `/64` (IPv6) subnet escalation.
- **Multi-format, authenticated, & GeoIP/ASN blocklists:** Ingest line-based, CSV, and JSON/NDJSON threat feeds with optional `Header-Name: Value` authentication, `ETag` / `Last-Modified` conditional requests, minimum confidence score filtering, and circuit breakers — plus built-in `geo_country` and `geo_asn` blocklists compiled from IPtoASN data.
- **24-hour impact preview & true CIDR lookup:** Preview how a candidate blocklist would affect the last 24 hours of real traffic before enabling it, and look up any IP address across all active decisions and CIDR blocklists.
- **Curated Preset Packs & Feed Catalog:** One-click installation of curated exploit-trap rule packs and vetted public IP threat feeds directly from the console.
- **First-class YAML editors & rule tester:** Edit, validate (including RE2 regex validation), import, and export rules, scenarios, and blocklists as YAML with merge or replace modes.
- **Security Engine (Node Inspector) & alerting:** Inspect per-node health, synced ETag, request/block/dropped-event counters, and receive alert notifications via SMTP or Telegram.
- **Single-container central stack:** Flask + Gunicorn (`-w 1 --threads 8`), SQLAlchemy 2.0 ORM supporting zero-config split SQLite WAL (`fairway.db` + `logs.db`, with online WAL-safe backup download) or external PostgreSQL (`FAIRWAY_DATABASE_URL`), bundled `oauth2-proxy` for OIDC SSO, and zero runtime CDN dependencies.
- **URL & metadata inspection only:** Request bodies are never buffered or parsed. Strict RFC 8555 ACME HTTP-01 challenges (`GET`/`HEAD /.well-known/acme-challenge/<token>`) are always exempted.

## Quickstart (Local Demo)

```bash
docker compose up --build
```

Demo ports bind strictly to loopback (`127.0.0.1`):

- **Web Console:** `http://127.0.0.1:5000` (runs with `FAIRWAY_DEV_NO_AUTH=true` in the demo compose)
- **Protected Caddy Edge:** `http://127.0.0.1:8080`

Test an exploit trap:

```bash
curl -i http://127.0.0.1:8080/.env
```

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
| `FAIRWAY_DATA_DIR` | No | `/data` | Persistent directory for default SQLite databases (`fairway.db`, `logs.db`), GeoIP cache, and `.oauth2_cookie_secret` |
| `FAIRWAY_DATABASE_URL` | No | *(SQLite in `FAIRWAY_DATA_DIR`)* | Optional SQLAlchemy database URL (e.g. `postgresql+psycopg://user:pass@host:5432/fairway`; `postgres://` and `postgresql://` are normalized automatically). When unset, Fairway uses split SQLite WAL (`fairway.db` + `logs.db`). See [deploy/docker-compose.postgres.yml](deploy/docker-compose.postgres.yml) |
| `FAIRWAY_LOGS_DATABASE_URL` | No | *(inherits `FAIRWAY_DATABASE_URL`, or `logs.db` on SQLite)* | Optional separate database URL for the `access_logs` telemetry table |
| `FAIRWAY_SEED_DIR` | No | *(empty)* | Directory (walked recursively) or single YAML file loaded on first boot when the database is empty (see [deploy/rules/README.md](deploy/rules/README.md)). Legacy alias `FAIRWAY_SEED_FILE` is also supported |
| `FAIRWAY_ENROLL_TOKEN` | No | auto-generated | Initial fleet enrollment token seeded on first boot (otherwise generated as `enr_...`) |
| `FAIRWAY_PUBLIC_URL` | Yes (OIDC) | — | Public external URL of the Web Console (e.g. `https://fairway.example.com`). Required in OIDC mode (`FAIRWAY_DEV_NO_AUTH=false`); used for OIDC callback URL and cookie security |
| `FAIRWAY_OIDC_ISSUER_URL` | Yes (OIDC) | — | OIDC provider discovery issuer URL |
| `FAIRWAY_OIDC_CLIENT_ID` | Yes (OIDC) | — | OIDC client ID |
| `FAIRWAY_OIDC_CLIENT_SECRET` | Yes (OIDC) | — | OIDC client secret (passed to `oauth2-proxy` via env var, never CLI args) |
| `FAIRWAY_OIDC_COOKIE_SECRET` | No | persisted in `$FAIRWAY_DATA_DIR/.oauth2_cookie_secret` | 32-byte URL-safe base64 cookie encryption secret for `oauth2-proxy` |
| `FAIRWAY_OIDC_EMAIL_DOMAINS` | No | `*` | Comma-separated allowed email domains for OIDC logins |
| `FAIRWAY_OIDC_ALLOWED_GROUPS` | No | — | Comma-separated OIDC group claims allowed to access the console |
| `FAIRWAY_OIDC_ALLOWED_EMAILS` | No | — | Comma-separated exact email allowlist for OIDC logins |
| `FAIRWAY_DEV_NO_AUTH` | No | `false` | Set `true` for local development without `oauth2-proxy` (disables OIDC and enables template auto-reload) |
| `FAIRWAY_DISABLE_BACKGROUND` | No | `false` | Set `true` to disable background scheduler/notifier threads (useful for testing or offline tooling) |
| `FAIRWAY_ALLOW_PRIVATE_FEEDS` | No | `false` | Set `true` to allow blocklist HTTP feeds targeting private/loopback IP ranges (blocked by default for SSRF protection) |

## Production OIDC Mode

By default (`FAIRWAY_DEV_NO_AUTH=false`), `fairway-central` runs Gunicorn on `127.0.0.1:5001` behind bundled `oauth2-proxy` on `0.0.0.0:5000`. `/api/v1/*` and `/healthz` bypass `oauth2-proxy` and authenticate using Fairway node tokens and API keys.

```env
FAIRWAY_PUBLIC_URL=https://fairway.example.com
FAIRWAY_OIDC_ISSUER_URL=https://auth.example.com/application/o/fairway/
FAIRWAY_OIDC_CLIENT_ID=fairway
FAIRWAY_OIDC_CLIENT_SECRET=your-client-secret
FAIRWAY_OIDC_ALLOWED_GROUPS=fairway-admins
```

See [docs/deployment-oidc.md](docs/deployment-oidc.md) for reverse-proxy headers and provider recipes (Authentik, Keycloak, Authelia).

## Local Development & Testing

### Python (`fairway-central`)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r central/requirements.txt pytest

# Run unit tests
pytest -v central/tests/

# Run locally without OIDC
FAIRWAY_DEV_NO_AUTH=true FAIRWAY_DATA_DIR=/tmp/fairway-dev \
  gunicorn -w 1 --threads 8 --bind 127.0.0.1:5000 "fairway.app:create_app()"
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

- [Example Rules & Recursive Seed Library](deploy/rules/README.md) — Modular YAML rule packs, behavioral scenarios, PoW Shield policies, threat feeds, and `FAIRWAY_SEED_DIR` usage.
- [Architecture & Wire API](docs/architecture.md) — Edge/central architecture, single-worker Gunicorn rationale, split SQLite WAL, and `/api/v1/*` protocol contract.
- [Production Deployment & OIDC](docs/deployment-oidc.md) — Reverse-proxy TLS headers, `FAIRWAY_PUBLIC_URL`, cookie secret persistence, and Authentik/Keycloak/Authelia recipes.
- [Operations Runbook](docs/operations.md) — WAL-safe backup/restore, node lifecycle & key rotation, blocklist circuit breakers & Force Sync, GeoIP/ASN feeds, and event/log tuning.
- [Security Policy](SECURITY.md) — Vulnerability reporting and security architecture overview.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
