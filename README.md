# Sarissa

**Sarissa** is an open-source, Caddy-native collaborative WAF & intrusion prevention system. A fleet of `sarissa-caddy` edge reverse proxies enforces allowlists, IP/CIDR blocklists, and URL/header rules lock-free in memory while streaming access telemetry back to a single-container `sarissa-central` server for cross-node behavioral detection, threat feed aggregation, and fleet-wide ban propagation.

## Key Properties

- **Zero hot-path network calls:** All IP/CIDR trie (`bart.Lite`) and RE2 URL rule checks execute lock-free against an `atomic.Pointer` snapshot.
- **Fail-open resilience:** Edge nodes serve traffic if `sarissa-central` is unreachable and automatically retry enrollment/sync with exponential backoff.
- **URL & metadata inspection only:** Request bodies are never buffered or parsed.
- **ACME HTTP-01 always exempted:** `/.well-known/acme-challenge/*` always bypasses blocking.
- **Drop-in Caddyfile integration:** Swap to `sarissa-caddy`, set 3 environment variables, and add `sarissa` to site blocks.

## Quickstart (Local Demo)

```bash
docker compose up --build
```

- **Web Console:** `http://localhost:5000` (runs with `SARISSA_DEV_NO_AUTH=true` in the demo compose)
- **Protected Caddy Edge:** `http://localhost:8080`
- Test an exploit trap:
  ```bash
  curl -i http://localhost:8080/.env
  ```

## Prebuilt Container Images (GHCR)

Published automatically via `.github/workflows/images.yml` (`linux/amd64`, `linux/arm64`):

- `ghcr.io/mhahl/sarissa-central:latest`
- `ghcr.io/mhahl/sarissa-caddy:latest` (standard Caddy 2.10)
- `ghcr.io/mhahl/sarissa-caddy:latest-cloudflare` (with `caddy-dns/cloudflare`)
- `ghcr.io/mhahl/sarissa-caddy:latest-desec` (with `caddy-dns/desec`)

## Caddyfile Configuration

```caddyfile
example.com {
    sarissa
    reverse_proxy app:8080
}

staging.example.com {
    sarissa dry_run
    reverse_proxy staging:8080
}

health.example.com {
    sarissa off
    respond "ok" 200
}
```

### Edge Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `SARISSA_URL` | Yes | — | Base URL of `sarissa-central` |
| `SARISSA_ENROLL_TOKEN` | Yes | — | Fleet enrollment token |
| `SARISSA_NODE_NAME` | Yes | hostname | Unique readable node name |
| `SARISSA_SYNC_INTERVAL` | No | `15s` | Poll interval for `/api/v1/sync` |
| `SARISSA_FLUSH_INTERVAL` | No | `5s` | Max buffer window for `/api/v1/events` |
| `SARISSA_BLOCK_MODE` | No | `html` | `html`, `plain`, or `custom_status` |
| `SARISSA_BLOCK_STATUS` | No | `403` | HTTP status code returned on block |
| `SARISSA_DRY_RUN` | No | `false` | Log & report without blocking |
| `SARISSA_ALLOW_INSECURE_HTTP` | No | `false` | Allow plain `http://` to public hosts |

## Production OIDC Mode (`sarissa-central`)

By default (`SARISSA_DEV_NO_AUTH=false`), `sarissa-central` supervises Gunicorn (`127.0.0.1:5001`) behind bundled `oauth2-proxy` (`0.0.0.0:5000`):

```env
SARISSA_PUBLIC_URL=https://sarissa.example.com
SARISSA_OIDC_ISSUER_URL=https://auth.example.com/application/o/sarissa/
SARISSA_OIDC_CLIENT_ID=sarissa
SARISSA_OIDC_CLIENT_SECRET=your-client-secret
SARISSA_OIDC_ALLOWED_GROUPS=sarissa-admins
```

`/api/v1/*` and `/healthz` bypass `oauth2-proxy` and authenticate using Sarissa node tokens and API keys.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
