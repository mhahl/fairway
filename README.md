# Fairway

**Fairway** is an open-source, multi-engine collaborative WAF, Linux host intrusion prevention system, and Proof-of-Work edge shield.

A fleet of **`fairway-caddy`** Web edge nodes and **`fairway-agent`** Linux host engines (OpenSSH + `firewalld`) enforces shared allowlists, threat blocklists, CIDR tries, RE2 HTTP rules, and SHA-256 Compute Challenges while streaming compact telemetry to a stateless, high-availability **`fairway-central`** control plane (PostgreSQL + Redis) for cross-engine behavioral detection and fleet-wide ban propagation.

---

## Key Capabilities

- **Zero-latency Web enforcement (`fairway-caddy`)**: Evaluates allowlists, `bart.Lite` IP/CIDR tries, compiled Go RE2 rules, per-rule edge rate limits, and 60-second local instant bans via `atomic.Pointer` with zero synchronous network calls on the request hot path.
- **Linux Host security engine (`fairway-agent`)**: Zero-PyPI-dependency Python 3.12+ RPM daemon for **RHEL 10 & Fedora** that streams OpenSSH (`sshd` / `sshd-session`) events from `journald` or `/var/log/secure` and enforces cross-engine bans directly via `firewalld` D-Bus (`fairway_v4` / `fairway_v6` ipsets in the `drop` zone) as an unprivileged `fairway` user authorized via Polkit (SELinux Enforcing compatible).
- **Unified multi-engine policy**: Separate detection source (`http` / `ssh` / `*`) from enforcement target (`All engines` / `Web only` / `Hosts only`), with allow-only subtraction on host firewalls (never subtracting Cloudflare/CDN `trusted_proxy` ranges) and optional per-host blocklist opt-out (`enforce_blocklists = false`).
- **Fail-open resilience**: Edge nodes persist gzipped snapshots (`/data/fairway/state.json.gz`) and node credentials (`/data/fairway/credentials.json`) to survive restarts and control-plane outages without dropping legitimate traffic.
- **Compute Challenge (Proof of Work)**: Zero-dependency Web Worker SHA-256 challenges enforced at the Caddy edge across five surfaces (host policies, URL/header rules, behavioral scenarios, IP/blocklists, and Caddyfile directives) with `auto` / `interactive` modes, fleet-shared HMAC cookies (`Host + User-Agent + /24 or /64`), replay protection, and strict `429` JSON responses for non-browser clients.
- **Declarative behavioral detectors**: Cross-node Redis Lua sliding windows supporting both built-in detectors (`404_probing`, `auth_bruteforce`, `crawl_non_statics`, `rate_flood`, `5xx_abuse`, `pow_abuse`) and **custom declarative detectors** (`kind: custom`) with `groupBy` (`ip`, `subnet`, `ip_host`, `subnet_host`, `asn`), `metric` (`count`, `distinct_paths`, `distinct_ips`, `distinct_uas`, `distinct_queries`, `ratio`), GeoIP/ASN/CIDR scoping, `cooldownSec`, `expiresAt`, and `log_only` / `challenge` / `ban` actions.
- **Advanced URL, header, cookie & protocol rules**: 2-pass URL/query normalization, HTTP method/host/path/Geo/ASN/CIDR scoping, `negate` and `missing` matching, `http_version` and `content_length` inspection, custom HTTP block status overrides (including `444` drop), and a live in-console Rule Tester.
- **Kubernetes CRD-style YAML & GitOps**: Rules, scenarios, and preset packs use `apiVersion: fairway.io/v1alpha1` (`FairwayURLRule`, `FairwayScenario`, `FairwayRuleSet`) and support recursive `FAIRWAY_SEED_DIR` loading (`seed`, `merge`, `reconcile`).
- **Stateless HA control plane**: Multi-replica Flask + Gunicorn (`readOnlyRootFilesystem: true`, OpenShift `restricted-v2` compliant) backed by PostgreSQL, Redis, Kubernetes `CronJob`s (`fairway.jobs`), bundled `oauth2-proxy` OIDC SSO, and SMTP/Telegram alerting.
- **Metadata-only inspection**: Request bodies are never buffered or parsed. Strict RFC 8555 ACME HTTP-01 challenges (`/.well-known/acme-challenge/<token>`) are always exempted.

---

## Architecture

```text
Internet HTTP Traffic                     Internet SSH / Host Traffic
       │                                           │
       ▼                                           ▼
┌─────────────────────────────────┐     ┌─────────────────────────────────┐
│ fairway-caddy (Web Engines)     │     │ fairway-agent (Linux Hosts)     │
│ • Lock-free bart.Lite CIDR trie │     │ • OpenSSH journald/file tailer  │
│ • RE2 URL/header rules & PoW    │     │ • firewalld D-Bus ipsets (drop) │
│ • /data/fairway/state.json.gz   │     │ • /var/lib/fairway/state.json.gz│
└──────────┬──────────────▲───────┘     └──────────┬──────────────▲───────┘
           │ POST /events │ GET /sync              │ POST /events │ GET /sync?scope=decisions
           └───────┬──────┴────────────────────────┴───────┬──────┘
                   ▼                                       │
┌─────────────────────────────────────────┐                │
│  fairway-central (Stateless HA, 1..N)   │────────────────┘
│  • oauth2-proxy (:5000) -> Gunicorn     │
│  • BehavioralEngine & 3-Profile Cache   │
│  • Console UI (HTMX + Alpine + DaisyUI) │
└──────────┬───────────────────┬──────────┘
           ▼                   ▼
┌─────────────────────┐ ┌─────────────────────┐
│ Redis (StatefulSet) │ │ PostgreSQL          │
│ • Sliding windows   │ │ • Rules, decisions  │
│ • SyncCache & ETag  │ │ • Alerts, nodes     │
│ • Heartbeats/locks  │ │ • Access & Security │
└──────────▲──────────┘ │   Events + GeoIP    │
           │            └──────────▲──────────┘
           └───────────┬───────────┘
           ┌───────────┴───────────┐
           │ Kubernetes CronJobs   │
           │ (python3 -m           │
           │  fairway.jobs <task>) │
           └───────────────────────┘
```

---

## Quickstart (Local Demo)

Start `postgres:19-alpine`, `redis:8-alpine`, `fairway-central` (seeded from [deploy/k8s/base/rules/](deploy/k8s/base/rules/)), an `echo` upstream, and `fairway-caddy`:

```bash
docker compose up --build
```

Demo endpoints bind strictly to loopback (`127.0.0.1`):

- **Web Console**: `http://127.0.0.1:5000` (`FAIRWAY_DEV_NO_AUTH=true` in demo compose)
- **Protected Caddy Edge**: `http://127.0.0.1:8080`

Try a few requests against the protected edge:

```bash
# Normal request -> 200 OK from upstream echo
curl -i http://127.0.0.1:8080/

# Exploit trap -> blocked immediately (403) and banned across the fleet
curl -i http://127.0.0.1:8080/.env

# Double-encoded path traversal -> caught after 2-pass normalization
curl -i "http://127.0.0.1:8080/download?file=..%252f..%252fetc/passwd"
```

---

## Examples

### Caddyfile (`fairway-caddy`)

```caddyfile
# Standard protection
app.example.com {
    fairway
    reverse_proxy app:8080
}

# Enforce interactive Compute Challenge (difficulty 5) with exempt paths
git.example.com {
    fairway {
        challenge 5 interactive
        exempt_path /api/webhooks/ /healthz
    }
    reverse_proxy forgejo:3000
}

# Observe matches in dry-run mode without blocking
staging.example.com {
    fairway dry_run
    reverse_proxy staging:8080
}

# Disable Fairway for a specific site block
health.example.com {
    fairway off
    respond "ok" 200
}
```

### Linux Host Security Engine (`fairway-agent` on RHEL 10 / Fedora)

Install the RPM from GitHub Releases (installs disabled by default with unprivileged `fairway` user, systemd hardening, and Polkit rule for `firewalld` D-Bus):

```bash
# Install RPM (EL10 or Fedora)
sudo dnf install ./fairway-agent-*.noarch.rpm

# Generate /etc/fairway/config.toml (0640 root:fairway) with your management CIDR allowlisted
sudo fairway-agent init \
  --url https://fairway.example.com \
  --token enr_your_token_here \
  --allow 10.0.0.0/8 \
  --verify-enroll

# Enable and start the daemon
sudo systemctl enable --now fairway-agent

# Verify parsing locally against sample OpenSSH logs
journalctl -u sshd -n 50 --no-pager | fairway-agent test-log
```

### Kubernetes CRD Rules & Custom Detectors

Fairway rules and behavioral detectors use Kubernetes CRD-style YAML (`apiVersion: fairway.io/v1alpha1`):

```yaml
apiVersion: fairway.io/v1alpha1
kind: FairwayURLRule
metadata:
  name: block-missing-session-cookie
  labels:
    fairway.io/category: auth
spec:
  displayName: Require Session Cookie on Admin Paths
  target: cookie
  headerName: session_id
  matchType: missing
  patterns: []
  includePaths: ["/admin"]
  action: block
  blockStatus: 403
  enabled: true
  dryRun: false
---
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: custom-distributed-login-stuffing
  labels:
    fairway.io/category: auth
spec:
  displayName: Distributed Login Credential Stuffing (/24)
  kind: custom
  groupBy: subnet
  metric: distinct_ips
  threshold: 6
  windowSec: 300
  ignoreStaticAssets: true
  match:
    methods: ["POST"]
    includePaths: ["/login", "/api/auth"]
    statuses: [401, 403]
  action: challenge
  challengeDifficulty: 5
  banDurationSec: 7200
  cooldownSec: 300
  enabled: true
  dryRun: true
```

See [docs/rules-and-crds.md](docs/rules-and-crds.md) for the complete schema and examples for every rule, detector, blocklist, allowlist, and PoW policy kind.

---

## Screenshots

> Add console screenshots under `docs/images/` (recommended `1440×900` dark theme) and update the image paths below.

| Overview & Fleet Telemetry | Alerts & Incident Inspector |
|---|---|
| *Overview dashboard (`docs/images/overview.png`)* | *Alert drawer with GeoIP, ASN, Ref IDs & quick actions (`docs/images/alerts.png`)* |

| Rules, Custom Detectors & CRD YAML | Compute Challenge (PoW) |
|---|---|
| *Rules, Tier-1 detectors & CRD editor (`docs/images/rules.png`)* | *Per-host PoW policies & interactive preview (`docs/images/pow.png`)* |

---

## Prebuilt Container Images

Published automatically via [.github/workflows/images.yml](.github/workflows/images.yml) for `linux/amd64` and `linux/arm64`:

- `ghcr.io/mhahl/fairway-central:latest`
- `ghcr.io/mhahl/fairway-caddy:latest` (Caddy 2.11.9)
- `ghcr.io/mhahl/fairway-caddy:latest-cloudflare` (Caddy 2.11.9 + `caddy-dns/cloudflare`)
- `ghcr.io/mhahl/fairway-caddy:latest-desec` (Caddy 2.11.9 + `caddy-dns/desec`)

---

## Documentation

| Guide | Audience | Covers |
|---|---|---|
| **[User Guide](docs/user-guide.md)** | Security & App Operators | Web Console pages, Incident Inspector, URL/header rules, Live Rule Tester, Tier-1 custom detectors, Compute Challenge, Blocklists & 24h preview, Presets, CRD YAML editor |
| **[Admin & Operations Guide](docs/admin-guide.md)** | Platform & SRE Admins | Deploying `fairway-caddy` & `fairway-central`, all environment variables, `fairway.jobs` CronJobs, OIDC, node lifecycle & key rotation, circuit breakers, backups & tuning |
| **[Rules, Detectors & CRD Reference](docs/rules-and-crds.md)** | Rule Authors & GitOps | Full `apiVersion: fairway.io/v1alpha1` schema (`FairwayURLRule`, `FairwayScenario`, `FairwayRuleSet`, etc.) with copy-paste examples |
| **[Automation REST API Reference](docs/api.md)** | Automation & CI/CD | Bearer API tokens (`fwt_*`), scopes, OpenAPI (`/api/v1/openapi.json`), and `curl` examples for every Fairway component |
| **[Architecture & Wire API](docs/architecture.md)** | Contributors & Integrators | Edge hot path, PostgreSQL + Redis HA design, `SyncCache`, `BehavioralEngine`, and `/api/v1/*` protocol |
| **[Production Deployment & OIDC](docs/deployment-oidc.md)** | Platform Admins | `oauth2-proxy`, TLS reverse-proxy headers, Authentik / Keycloak / Authelia recipes |
| **[Kubernetes & OpenShift Guide](deploy/k8s/README.md)** | Cluster Admins | Kustomize base, OpenShift overlay (CNPG, ExternalSecrets, cert-manager, Route, SCC/NetworkPolicy), ArgoCD |
| **[Seed Rules Library](deploy/k8s/base/rules/README.md)** | Rule Authors | Canonical built-in packs, default posture, and `FAIRWAY_SEED_DIR` / `FAIRWAY_CONFIG_SYNC_MODE` |
| **[Security Policy](SECURITY.md)** | Everyone | Vulnerability reporting, auth boundaries, SSRF/circuit-breaker controls, fail-open model |

---

## Local Development & Testing

### Python (`fairway-central`)

Tests require PostgreSQL and Redis:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r central/requirements.txt pytest

FAIRWAY_TEST_DATABASE_URL="postgresql+psycopg://fairway:fairway@127.0.0.1:5432/fairway_test" \
FAIRWAY_TEST_REDIS_URL="redis://127.0.0.1:6379/15" \
  pytest -v central/tests/
```

### Go (`fairway-caddy`)

```bash
cd caddy
go vet ./...
go test -race -v ./...
```

### Rebuilding Console CSS (Tailwind CSS v4 + DaisyUI v5)

UI assets are vendored in `central/fairway/static/` (no runtime Node.js dependency). After modifying templates or `central/fairway/static/input.css`:

```bash
cd central
npm ci
npm run build:css
```

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
