# Production Deployment & OIDC Guide

By default (`FAIRWAY_DEV_NO_AUTH=false`), `fairway-central` runs in **production OIDC mode**:

- Bundled **`oauth2-proxy`** listens on `0.0.0.0:5000` and handles OIDC login, session cookies, and group/email authorization.
- **Gunicorn** binds strictly to loopback (`127.0.0.1:5001`). Flask refuses UI requests that do not originate from `127.0.0.1` / `::1` or lack `X-Forwarded-Email` / `X-Forwarded-User`.
- `/api/v1/*` and `/healthz` bypass `oauth2-proxy` (`--skip-auth-regex`) and use Fairway node API keys or remain unauthenticated health probes.

---

## Required Environment Variables

In OIDC mode, `entrypoint.sh` fails fast if any of these four variables are unset:

```env
FAIRWAY_PUBLIC_URL=https://fairway.example.com
FAIRWAY_OIDC_ISSUER_URL=https://auth.example.com/application/o/fairway/
FAIRWAY_OIDC_CLIENT_ID=fairway
FAIRWAY_OIDC_CLIENT_SECRET=replace-with-strong-client-secret
```

Optional access restrictions and secrets:

```env
# Persist a 32-byte URL-safe base64 secret across container recreations / multi-host deploys
# (if omitted, entrypoint.sh generates and stores one at $FAIRWAY_DATA_DIR/.oauth2_cookie_secret with mode 0600)
FAIRWAY_OIDC_COOKIE_SECRET=...

# Restrict console access (pick one or combine)
FAIRWAY_OIDC_EMAIL_DOMAINS=example.com
FAIRWAY_OIDC_ALLOWED_GROUPS=fairway-admins
FAIRWAY_OIDC_ALLOWED_EMAILS=alice@example.com,bob@example.com
```

### Cookie Secret Persistence

`oauth2-proxy` requires a 32-byte cookie encryption secret. You have two options:

1. **Automatic persistence (default):** Mount a persistent volume at `/data` (`FAIRWAY_DATA_DIR`). On first boot, `entrypoint.sh` generates a cryptographically random 32-byte URL-safe base64 secret under `umask 077` (`0600`) at `/data/.oauth2_cookie_secret` and reuses it on subsequent restarts.
2. **Explicit secret:** Generate one yourself and inject `FAIRWAY_OIDC_COOKIE_SECRET` from your secret manager:
   ```bash
   python3 -c 'import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
   ```

Both `FAIRWAY_OIDC_CLIENT_SECRET` and the cookie secret are passed to `oauth2-proxy` via `OAUTH2_PROXY_CLIENT_SECRET` and `OAUTH2_PROXY_COOKIE_SECRET` environment variables (never CLI flags).

### `FAIRWAY_PUBLIC_URL` & HTTPS Cookies

- `FAIRWAY_PUBLIC_URL` sets the OIDC redirect URI (`${FAIRWAY_PUBLIC_URL}/oauth2/callback`) and controls secure cookie flags.
- Always use `https://` in production so `oauth2-proxy` (`--cookie-secure=true`) and Flask (`SESSION_COOKIE_SECURE=True`) mark session cookies `Secure`.
- Do not include a trailing slash (trailing slashes are stripped automatically).

---

## Reverse-Proxy TLS Termination

`fairway-central` speaks HTTP on port `5000` and expects TLS to be terminated by an upstream reverse proxy (Caddy, Nginx, Traefik, or a cloud load balancer). Because `oauth2-proxy` runs with `--reverse-proxy=true`, your reverse proxy **must** forward:

- `Host`
- `X-Forwarded-Proto` (`https`)
- `X-Forwarded-For` (client IP chain, also used for `/api/v1/nodes/enroll` rate limiting)
- `X-Real-IP`

### Caddy Example

Caddy sets `Host`, `X-Forwarded-Proto`, and `X-Forwarded-For` automatically:

```caddyfile
fairway.example.com {
    reverse_proxy fairway-central:5000 {
        header_up X-Real-IP {remote_host}
    }
}
```

> **Note:** Do not add the `fairway` WAF directive to the `fairway-central` management hostname itself unless you have explicitly allowlisted your admin IPs and edge node egress IPs, to avoid accidentally locking out node syncs or administrators.

### Nginx Example

```nginx
server {
    listen 443 ssl http2;
    server_name fairway.example.com;

    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffer_size 128k;
        proxy_buffers 4 256k;
        proxy_busy_buffers_size 256k;
    }
}
```

Increased proxy buffers prevent `502 Bad Gateway` errors when OIDC providers return large session/ID-token cookies.

---

## OIDC Provider Recipes

For every provider below, register the redirect / callback URI as:

```text
https://fairway.example.com/oauth2/callback
```

### Authentik

1. Create an **OAuth2/OpenID Provider** (`Client type: Confidential`, `Redirect URIs: https://fairway.example.com/oauth2/callback`).
2. Under **Scopes**, include `openid`, `email`, and `profile` (Authentik includes `groups` in the `profile` scope by default).
3. Attach the provider to a new **Application** (slug e.g. `fairway`).
4. Configure `fairway-central`:
   ```env
   FAIRWAY_PUBLIC_URL=https://fairway.example.com
   FAIRWAY_OIDC_ISSUER_URL=https://auth.example.com/application/o/fairway/
   FAIRWAY_OIDC_CLIENT_ID=<authentik-client-id>
   FAIRWAY_OIDC_CLIENT_SECRET=<authentik-client-secret>
   FAIRWAY_OIDC_ALLOWED_GROUPS=fairway-admins
   ```
   *(Authentik's issuer URL requires the trailing slash.)*

### Keycloak

1. In your realm, create a **Client** (`Client authentication: ON`, `Standard flow: ON`, `Valid redirect URIs: https://fairway.example.com/oauth2/callback`).
2. To restrict access by group (`FAIRWAY_OIDC_ALLOWED_GROUPS`), add a **Group Membership** protocol mapper to the client (or client scope) with **Token Claim Name** set to `groups` and **Full group path** disabled (or match the exact `/group` path).
3. Configure `fairway-central`:
   ```env
   FAIRWAY_PUBLIC_URL=https://fairway.example.com
   FAIRWAY_OIDC_ISSUER_URL=https://keycloak.example.com/realms/myrealm
   FAIRWAY_OIDC_CLIENT_ID=fairway
   FAIRWAY_OIDC_CLIENT_SECRET=<keycloak-client-secret>
   FAIRWAY_OIDC_ALLOWED_GROUPS=fairway-admins
   ```

### Authelia

1. Add a client under `identity_providers.oidc.clients` in Authelia's `configuration.yml`:
   ```yaml
   - client_id: fairway
     client_name: Fairway
     client_secret: '$pbkdf2-sha512$...'
     public: false
     authorization_policy: two_factor
     redirect_uris:
       - https://fairway.example.com/oauth2/callback
     scopes:
       - openid
       - email
       - profile
       - groups
     userinfo_signed_response_alg: none
   ```
2. Configure `fairway-central`:
   ```env
   FAIRWAY_PUBLIC_URL=https://fairway.example.com
   FAIRWAY_OIDC_ISSUER_URL=https://auth.example.com
   FAIRWAY_OIDC_CLIENT_ID=fairway
   FAIRWAY_OIDC_CLIENT_SECRET=<plaintext-client-secret>
   FAIRWAY_OIDC_ALLOWED_GROUPS=fairway-admins
   ```
