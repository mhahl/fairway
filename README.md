<div align="center">

<img src="central/fairway/static/fairway.svg" alt="Fairway logo" width="76" />

# Fairway

**Collaborative multi-engine WAF, Linux host intrusion prevention, and Proof-of-Work edge shield.**

[![Test & Build Images](https://github.com/mhahl/fairway/actions/workflows/images.yml/badge.svg)](https://github.com/mhahl/fairway/actions/workflows/images.yml)
[![Host Agent RPMs](https://github.com/mhahl/fairway/actions/workflows/agent.yml/badge.svg)](https://github.com/mhahl/fairway/actions/workflows/agent.yml)

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-0969DA?style=flat)](https://www.python.org/)
[![Caddy 2.11](https://img.shields.io/badge/caddy-2.11%20plugin-1F2328?style=flat)](https://caddyserver.com/)
[![PostgreSQL + Redis](https://img.shields.io/badge/backend-PostgreSQL%20%2B%20Redis-1F2328?style=flat)](https://www.postgresql.org/)
[![Packaging](https://img.shields.io/badge/packages-RPM%20%7C%20OCI-0969DA?style=flat)](https://github.com/mhahl/fairway/releases)
[![Container Registry](https://img.shields.io/badge/ghcr.io-mhahl%2Ffairway-1F2328?style=flat)](https://github.com/mhahl?tab=packages&repo_name=fairway)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-2DA44E?style=flat)](LICENSE)

[Features](#features) · [Components](#components) · [Architecture](#architecture) · [Quickstart](#quickstart) · [Container Images](#container-images) · [Documentation](#documentation)

</div>

---

Fairway coordinates a fleet of **`fairway-caddy`** Web edge nodes and **`fairway-agent`** Linux host engines (`hybrid`, `enforcer`, or `sensor` roles) behind a stateless, high-availability **`fairway-central`** control plane (PostgreSQL + Redis). Threat intelligence feeds, allowlists, RE2 HTTP rules, SHA-256 Compute Challenges, and cross-engine behavioral bans propagate across HTTP edges and kernel firewalls (`firewalld` / `nftables`) in seconds.

## Features

- **Zero-Latency Web Edge (`fairway-caddy`):** Evaluates allowlists, `bart.Lite` IP/CIDR tries, compiled Go RE2 URL/header/cookie/protocol rules, per-rule edge rate limits, and local instant bans via `atomic.Pointer` with zero synchronous network calls on the hot path and fail-open snapshot persistence (`/data/fairway/state.json.gz`).
- **Linux Host Engine & Firewall Enforcer (`fairway-agent`):** Zero-PyPI-dependency Python 3.12+ `noarch` RPM daemon for RHEL 10 / AlmaLinux 10 / Fedora supporting `hybrid`, `enforcer`, and `sensor` roles. Tails OpenSSH (`sshd` / `sshd-session`) and declarative `regex_log` sources and enforces bans via unprivileged `firewalld` D-Bus ipsets (Polkit + automatic `--reload` recovery) or native atomic `nftables` (`10-nftables.conf` drop-in).
- **Unified Multi-Engine Policy & Engine Tags:** Tag engines (`--tag`, `FAIRWAY_NODE_TAGS`, or Web Console) to route blocklists and decisions via `target_tags`, separate detection source (`http` / `ssh` / `*`) from enforcement target (`All engines` / `Web only` / `Hosts only`), and enforce allow-only subtraction safely on host firewalls.
- **Compute Challenge (Proof of Work):** Zero-dependency Web Worker SHA-256 challenges enforced at the Caddy edge across host policies, URL rules, behavioral scenarios, blocklists, and Caddyfile directives with `auto` / `interactive` modes, fleet-shared HMAC cookies, and strict `429` JSON responses for non-browser clients.
- **Declarative Behavioral Detectors & CRDs:** Cross-node Redis Lua sliding windows (`404_probing`, `auth_bruteforce`, `crawl_non_statics`, `rate_flood`, `5xx_abuse`, `pow_abuse`, `ssh_*`, and `kind: custom`) supporting `groupBy` (`ip`, `subnet`, `ip_host`, `subnet_host`, `asn`), `distinct_attr:<field>`, `ratio`, wildcard `eventTypes`, and Kubernetes CRD-style YAML (`apiVersion: fairway.io/v1alpha1`) for GitOps sync.
- **Stateless HA Control Plane & OIDC:** Horizontally scalable Flask + Gunicorn (`readOnlyRootFilesystem: true`, OpenShift `restricted-v2` compliant) with bundled `oauth2-proxy` OIDC SSO, strict CSP, zero external CDNs, SSRF/circuit-breaker blocklist guards, REST API v1 + OpenAPI 3.1, and SMTP/Telegram alerting.

## Components

| Directory | Component | Summary |
| --- | --- | --- |
| **[`central/`](central/)** | `fairway-central` | Stateless HA Flask + Gunicorn control plane, Web Console (HTMX + Alpine + DaisyUI v5), BehavioralEngine, `fairway.jobs` CLI, and pytest suite |
| **[`caddy/`](caddy/)** | `fairway-caddy` | Native Caddy v2.11 HTTP handler plugin (`github.com/fairway/caddy`), lock-free matcher, PoW solver/verifier, and multi-arch OCI builds (`base`, `cloudflare`, `desec`) |
| **[`agent/`](agent/)** | `fairway-agent` | Pure-stdlib Python 3.12+ Linux host engine & firewall enforcer (`firewalld` D-Bus / atomic `nftables`, `sshd` + `regex_log`, EL10 & Fedora RPMs) |
| **[`deploy/`](deploy/)** | Deployment Manifests | Kubernetes Kustomize base, OpenShift overlay (CNPG, ExternalSecrets, Route, NetworkPolicy), CronJobs, and canonical CRD seed rule packs |

## Architecture

```mermaid
flowchart LR
    Web["Internet HTTP"] --> Caddy["fairway-caddy (Web Edge)"]
    SSH["Internet SSH / Host"] --> Agent["fairway-agent (Linux Host)"]
    Browser["Operator (OIDC)"] -->|"HTTPS"| Proxy["oauth2-proxy"]
    Proxy -->|"Console UI"| Central["fairway-central (HA 1..N)"]
    Caddy <-->|"GET /sync · POST /events"| Central
    Agent <-->|"GET /enforcer/decisions · POST /events"| Central
    Central --> PG[("PostgreSQL")]
    Central <--> Redis[("Redis")]
    Jobs["fairway.jobs CronJobs"] --> PG
    Jobs --> Redis
```

## Quickstart

### 1. Run Locally (Docker / Podman Compose)

Start PostgreSQL, Redis, `fairway-central` (seeded from [deploy/k8s/base/rules/](deploy/k8s/base/rules/)), `fairway-jobs`, an upstream echo service, and `fairway-caddy`:

```bash
docker compose up --build

# Or include the optional fairway-agent Linux host demo container (safe noop backend):
docker compose --profile agent up --build
```

Demo endpoints bind strictly to loopback (`127.0.0.1`):

- **Web Console:** `http://127.0.0.1:5000` (`FAIRWAY_DEV_NO_AUTH=true` in local compose)
- **Protected Caddy Edge:** `http://127.0.0.1:8080`

```bash
# Normal request -> 200 OK from upstream echo
curl -i http://127.0.0.1:8080/

# Exploit trap -> blocked immediately (403) and banned across the fleet
curl -i http://127.0.0.1:8080/.env

# Double-encoded path traversal -> caught after 2-pass normalization
curl -i "http://127.0.0.1:8080/download?file=..%252f..%252fetc/passwd"
```

### 2. Protect Sites with `fairway-caddy`

```caddyfile
# Standard protection (synced rules, decisions, blocklists, and host PoW policies)
app.example.com {
    fairway
    reverse_proxy app:8080
}

# Interactive Compute Challenge (difficulty 5) with exempt paths
git.example.com {
    fairway {
        challenge 5 interactive
        exempt_path /api/webhooks/ /healthz
    }
    reverse_proxy forgejo:3000
}

# Dry-run observation mode (logs and alerts without blocking)
staging.example.com {
    fairway dry_run
    reverse_proxy staging:8080
}
```

### 3. Enroll Linux Hosts with `fairway-agent`

Install the `noarch` RPM from [GitHub Releases](https://github.com/mhahl/fairway/releases) on RHEL 10, AlmaLinux 10, or Fedora:

```bash
sudo dnf install -y ./fairway-agent-*.noarch.rpm

# Configure hybrid mode (OpenSSH detection + unprivileged firewalld enforcement)
sudo fairway-agent init \
  --url https://fairway.example.com \
  --token enr_your_token_here \
  --role hybrid \
  --backend firewalld \
  --tag prod --tag ssh-bastion \
  --allow 10.0.0.0/8 \
  --verify-enroll

sudo systemctl enable --now fairway-agent

# Verify OpenSSH parsing offline
journalctl -u sshd -n 50 --no-pager | fairway-agent test-log
```

See [docs/agent-guide.md](docs/agent-guide.md) for standalone `enforcer` mode (`--api-key`), `nftables` (`10-nftables.conf`), and custom `regex_log` parsers.

### 4. Deploy on Kubernetes / OpenShift

```bash
# Base manifests
kubectl kustomize deploy/k8s/base

# OpenShift production overlay (CNPG, ExternalSecrets, Route, NetworkPolicy)
kubectl kustomize deploy/k8s/overlays/openshift
```

See [deploy/k8s/README.md](deploy/k8s/README.md) and [docs/operations.md](docs/operations.md#production-kustomize-image-pinning) for pinning release tags (`1.0.0`).

## Container Images

Published automatically via [.github/workflows/images.yml](.github/workflows/images.yml) for `linux/amd64` and `linux/arm64`:

| Image | Description | Tags |
| --- | --- | --- |
| `ghcr.io/mhahl/fairway-central` | Control plane + Web Console + `oauth2-proxy` | `1.0.0`, `1.0`, `latest` |
| `ghcr.io/mhahl/fairway-caddy` | Caddy 2.11.9 + Fairway plugin | `1.0.0`, `1.0`, `latest` |
| `ghcr.io/mhahl/fairway-caddy` | Caddy 2.11.9 + Fairway + `caddy-dns/cloudflare` | `1.0.0-cloudflare`, `latest-cloudflare` |
| `ghcr.io/mhahl/fairway-caddy` | Caddy 2.11.9 + Fairway + `caddy-dns/desec` | `1.0.0-desec`, `latest-desec` |

EL10 & Fedora `fairway-agent` RPMs, SRPMs, tarballs, and `SHA256SUMS` are published on [GitHub Releases](https://github.com/mhahl/fairway/releases) via [.github/workflows/agent.yml](.github/workflows/agent.yml).

## Documentation

| Guide | Topics |
| --- | --- |
| **[User Guide](docs/user-guide.md)** | Unified Web Console (`Activity`, `Detectors`, `Security Engines`), Incident Inspector, URL/header rules, Live Rule Tester, custom detectors, Engine Tags, PoW, Blocklists, and CRD YAML editor |
| **[Host Agent & Enforcer Guide](docs/agent-guide.md)** | Installing `fairway-agent` RPM (`hybrid`, `enforcer`, `sensor`), `firewalld` Polkit vs `nftables` drop-in, `sshd` & `regex_log` collectors, Engine Tags, and SELinux troubleshooting |
| **[Admin & Operations Guide](docs/admin-guide.md)** | Deploying `fairway-caddy` & `fairway-central`, all environment variables, `fairway.jobs` CronJobs, OIDC, node lifecycle & key rotation, circuit breakers, backups, and tuning |
| **[Operations Runbook](docs/operations.md)** | Backup/restore, node & enforcer lifecycle, Kustomize `1.0.0` image pinning, blocklist circuit breakers, `decision_changelog` recovery, and retention tuning |
| **[Rules, Detectors & CRD Reference](docs/rules-and-crds.md)** | Full `apiVersion: fairway.io/v1alpha1` schema (`FairwayURLRule`, `FairwayScenario`, `FairwayBlocklist`, `FairwayRuleSet`, etc.) with copy-paste examples |
| **[Automation REST API Reference](docs/api.md)** | Bearer API tokens (`fwt_*`), scopes, OpenAPI 3.1 (`/api/v1/openapi.json`), standalone enforcer provisioning, engine tags, and `curl` recipes |
| **[Architecture & Wire API](docs/architecture.md)** | Edge hot path, PostgreSQL + Redis HA design, `SyncCache`, `BehavioralEngine`, and `/api/v1/*` wire protocol |
| **[Production Deployment & OIDC](docs/deployment-oidc.md)** | `oauth2-proxy`, TLS reverse-proxy headers, Authentik / Keycloak / Authelia recipes |
| **[Kubernetes & OpenShift Guide](deploy/k8s/README.md)** | Kustomize base, OpenShift overlay, CloudNativePG, ExternalSecrets, cert-manager, and ArgoCD |
| **[Seed Rules Library](deploy/k8s/base/rules/README.md)** | Canonical built-in rule packs, default posture, and `FAIRWAY_SEED_DIR` / `FAIRWAY_CONFIG_SYNC_MODE` |
| **[Changelog](CHANGELOG.md)** | Release notes and version history |
| **[Security Policy](SECURITY.md)** | Vulnerability reporting, auth boundaries, SSRF/circuit-breaker controls, and fail-open model |

## Maintenance CLI & Development

Run scheduled or on-demand control-plane tasks via `python3 -m fairway.jobs`:

```bash
python3 -m fairway.jobs maintenance                     # Flush heartbeats, expire decisions/rules, alert offline nodes
python3 -m fairway.jobs feeds --force                   # Refresh enabled HTTP & GeoIP/ASN blocklists
python3 -m fairway.jobs geoip --force                   # Download & hot-reload ip2asn database
python3 -m fairway.jobs prune                           # Chunked retention cleanup (logs, alerts, changelog)
python3 -m fairway.jobs sync-config --mode reconcile    # Reconcile declarative CRD YAML from FAIRWAY_SEED_DIR
```

Run the test suites and rebuild Console CSS/JS assets:

```bash
# Central (requires PostgreSQL + Redis)
FAIRWAY_TEST_DATABASE_URL="postgresql+psycopg://fairway:fairway@127.0.0.1:5432/fairway_test" \
FAIRWAY_TEST_REDIS_URL="redis://127.0.0.1:6379/15" \
  pytest -v central/tests/

# Linux host agent
PYTHONPATH=agent pytest -v agent/tests/

# Caddy edge plugin
(cd caddy && go vet ./... && go test -race -v ./...)

# Rebuild vendored Console CSS (Tailwind CSS v4 + DaisyUI v5)
(cd central && npm ci && npm run build:css)
```

## License

Released under the [Apache License 2.0](LICENSE).
