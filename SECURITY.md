# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Fairway, please **do not** open a public GitHub issue.

Instead, report it privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on this repository, including:

- A clear description of the vulnerability and affected component (`fairway-caddy`, `fairway-central`, container/packaging, etc.)
- Steps to reproduce or a minimal proof of concept
- Any suggested mitigation or patch

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Security Model Summary

Fairway is designed to sit at the HTTP reverse-proxy edge (`fairway-caddy`) with a central management and analytics control plane (`fairway-central`). Key security boundaries and hardening controls:

### Authentication & Access Boundaries
- **Web Console (`fairway-central`):** Protected in production by bundled `oauth2-proxy` (`0.0.0.0:5000` → `127.0.0.1:5001`). Flask enforces that UI requests arrive over loopback (`127.0.0.1` / `::1`) with `X-Forwarded-Email` or `X-Forwarded-User` set, unless `FAIRWAY_DEV_NO_AUTH=true` is explicitly enabled for local development.
- **CSRF & HTTP Security Headers:** Every state-mutating UI request requires a session-bound CSRF token (`X-CSRF-Token` header or `csrf_token` form field). Responses include `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy: frame-ancestors 'none'`.
- **Wire API (`/api/v1/*`):** Bypasses `oauth2-proxy` and authenticates nodes using per-node SHA-256-hashed bearer API keys (`sk_node_...`). Enrollment (`/api/v1/nodes/enroll`) requires the fleet enrollment token (`FAIRWAY_ENROLL_TOKEN`), is rate-limited per client IP, and refuses to auto-reactivate `revoked` nodes even when `auto_approve_nodes=true`.
- **Transport Security:** `fairway-caddy` refuses plain `http://` connections to public `FAIRWAY_URL` targets unless `FAIRWAY_ALLOW_INSECURE_HTTP=true` is explicitly configured, and disables HTTP redirect following on its Central API client.

### Edge Enforcement Hardening
- **ACME HTTP-01 Exemption:** Only `GET`/`HEAD` requests to `/.well-known/acme-challenge/<token>` with a single strict RFC 8555 token segment (`[A-Za-z0-9_-]+`, no `..`, `%`, or `\`) bypass blocking.
- **Client IP Resolution:** `CF-Connecting-IP` is honored only when the immediate peer matches explicit Cloudflare IP ranges (`cloudflare_proxies`), not arbitrary `trusted_proxies`. `X-Forwarded-For` headers are walked right-to-left across all header lines and stop immediately on the first unparseable token.
- **Rule Precedence:** Enforcing URL rules (`allow` > `instant_ban` > `block_and_count` > `block` > `challenge` > `log_only`) always take precedence over `dry_run` rules so a dry-run rule cannot shadow an active block.
- **No Body Inspection:** Request bodies are never buffered or parsed by the edge middleware.

### Central Server & Feed Hardening
- **SSRF Protection:** Blocklist HTTP fetches and 24h impact previews resolve hostnames prior to connecting, reject non-global IPs (loopback, RFC 1918, link-local, multicast, reserved) unless `FAIRWAY_ALLOW_PRIVATE_FEEDS=true`, validate redirect hops without forwarding `auth_header` cross-host, and disallow internal proxy headers (`X-Forwarded-*`, `X-Auth-Request-*`, `X-Real-IP`, `Host`, `Cookie`) in feed auth headers.
- **Blocklist Circuit Breakers:** Feeds reject overly broad prefixes (`< /8` IPv4, `< /24` IPv6), empty updates when entries previously existed, sudden >3× spikes over 1,000 entries (unless Force Sync is used), and responses exceeding 25 MB.
- **Ingest & Secret Hygiene:** `/api/v1/events` validates client IPs and `fw-*` reference IDs and enforces compressed (2 MB) and decompressed (16 MB) payload limits. Dedicated secret environment variables (`FAIRWAY_ENROLL_TOKEN`, `FAIRWAY_FLASK_SECRET_KEY`, `FAIRWAY_POW_SECRET`, `FAIRWAY_SMTP_PASSWORD`, `FAIRWAY_TELEGRAM_BOT_TOKEN`) are never persisted to PostgreSQL; YAML exports omit feed `authHeader` values and `pow_secret`; and feed auth headers are masked in the UI.
- **Container & Runtime Hygiene:** `fairway-central` runs as non-root user `fairway`, requires `FAIRWAY_PUBLIC_URL` in OIDC mode, writes `.oauth2_cookie_secret` and allowed-emails temp files with mode `0600`, and passes `OAUTH2_PROXY_CLIENT_SECRET` / `OAUTH2_PROXY_COOKIE_SECRET` via environment variables rather than process CLI arguments.

### Fail-Open Tradeoff
Edge nodes are intentionally **fail-open** if `fairway-central` is unreachable: they continue enforcing their last synced in-memory state (and persisted `/data/fairway/state.json.gz` across restarts) rather than taking down upstream sites. Operators requiring fail-closed behavior should monitor node offline alerts and central `/healthz` probes closely.
