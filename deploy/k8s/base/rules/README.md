# Fairway Seed & Example Rules Library

This directory is a ready-to-use, recursive `FAIRWAY_SEED_DIR` rule library covering modern web attack patterns, behavioral detection scenarios, Compute Challenge policies, threat feeds, and allowlists.

Fairway ships with **no hardcoded default rules**. On first boot (when the database configuration tables are empty), `fairway-central` recursively walks `FAIRWAY_SEED_DIR` in deterministic sorted order, validates **every** `.yaml`/`.yml` file (including Go RE2 regex compatibility) before writing anything, and commits the entire seed atomically. Subsequent edits made in the Web Console are preserved across restarts.

## Directory Layout

```text
deploy/k8s/base/rules/
├── allowlists/
│   └── 01-private-and-loopback.yaml      # Loopback & RFC1918 allowlists (+ trusted_proxy template)
├── blocklists/
│   ├── 01-threat-feeds.yaml              # Spamhaus DROP, FireHOL L1, IPsum, Blocklist.de (+ opt-in feeds)
│   └── 02-geo-and-asn-examples.yaml      # Opt-in GeoIP & bulk cloud/VPS ASN Compute Challenges (disabled)
├── pow/
│   └── 01-pow-defaults-and-policies.yaml # Global Compute Challenge defaults, host/wildcard examples & Under Attack toggle
├── scenarios/
│   ├── 01-core-behavioral.yaml           # Core 404, auth brute-force, crawl, rate flood, 5xx & Challenge abuse (CRD)
│   ├── 02-strict-and-pow-escalation.yaml # Stricter host-scoped tiers & Challenge-before-ban escalation (CRD, dry-run)
│   └── 03-custom-detectors.yaml          # Tier-1 declarative custom detectors: subnet stuffing, param fuzzing, UA rotation, 404 ratio, slow latency (CRD, dry-run)
└── url_rules/
    ├── 01-secrets-and-recon.yaml         # .env/.git/CI secrets, DB backups, debug profilers, cloud IMDS SSRF
    ├── 02-injection-and-rce.yaml         # Traversal/LFI, SQLi, XSS, OS cmd injection, SSTI/JNDI, NoSQLi, XXE/CRLF
    ├── 03-cve-and-framework-traps.yaml   # Next.js CVE-2025-29927, Vite CVE-2025-30208, PHP/Java/VPN/K8s sprays
    ├── 04-scanners-bots-and-ai.yaml      # Offensive scanners (ban) + AI/SEO/headless/CLI Compute Challenges (dry-run)
    └── 05-protocol-and-header-abuse.yaml # TRACE/CONNECT, X-Original-URL, X-Forwarded-Host, Range DoS, Referer
```

## Default Enforcement Posture

| Pack | Default Posture | Rationale |
|---|---|---|
| `allowlists/01-private-and-loopback.yaml` | **Enabled** | Prevents internal health checks and LAN admin traffic from triggering bans. |
| `blocklists/01-threat-feeds.yaml` | **6 live / 4 disabled** | Low-FP core feeds active; broader feeds opt-in after 24h impact preview. |
| `blocklists/02-geo-and-asn-examples.yaml` | **Disabled (`enabled: false`)** | Opt-in ASN/country Compute Challenges for operators who want them. |
| `pow/01-pow-defaults-and-policies.yaml` | **Dry-Run / Disabled** | Host examples use placeholder domains; emergency catch-all is ready to toggle on. |
| `scenarios/01-core-behavioral.yaml` | **Live (`dryRun: false`)** | Balanced fleet-wide behavioral thresholds across all 6 preset detector kinds (`FairwayScenario` CRDs). |
| `scenarios/02-strict-and-pow-escalation.yaml` | **Dry-Run (`dryRun: true`)** | Tighter thresholds & Challenge escalation to observe against your real traffic first (`FairwayScenario` CRDs). |
| `scenarios/03-custom-detectors.yaml` | **Dry-Run (`dryRun: true`)** | Tier-1 declarative `kind: custom` detectors for subnet credential stuffing, query fuzzing, UA rotation, 404 ratio, and slow endpoints (`FairwayScenario` CRDs). |
| `url_rules/01` – `03`, `05` | **Live on high-confidence traps, Dry-Run on app-sensitive rules** | `FairwayURLRule` CRDs: exploit traps (`.env`, IMDS, CVE-2025-29927, VPN sprays, Log4Shell) ban immediately; Swagger/GraphiQL, `POST /wp-login.php`, static-site method guard, and method-override start in `dryRun: true`. |
| `url_rules/04-scanners-bots-and-ai.yaml` | **Live on offensive scanners, Dry-Run on AI/SEO/headless/CLI Challenges** | `FairwayURLRule` CRDs: `sqlmap`/`nuclei`/`nikto` ban immediately; AI/SEO/headless/CLI challenges start in `dryRun: true` so API/webhook hosts can be excluded first. |

## Usage

### 1. Recursive First-Boot Seeding (Kubernetes & Compose)

In Kubernetes/OpenShift, `deploy/k8s/base/kustomization.yaml` automatically generates `ConfigMap/fairway-rules` from this directory and mounts it read-only at `/etc/fairway/rules` with `FAIRWAY_SEED_DIR=/etc/fairway/rules` (or `/etc/fairway/rules:/etc/fairway/secret-rules` when an optional `Secret/fairway-rules-secret` is also mounted) and `FAIRWAY_CONFIG_SYNC_MODE=seed` (`seed`, `merge`, or `reconcile`).

In Docker / Podman Compose, mount your customized copy of `deploy/k8s/base/rules/` read-only into `fairway-central` and set `FAIRWAY_SEED_DIR`:

```yaml
services:
  fairway-central:
    image: ghcr.io/mhahl/fairway-central:latest
    environment:
      FAIRWAY_SEED_DIR: "/seed"
    volumes:
      - ./deploy/k8s/base/rules:/seed:ro,z
```

Tips:
- **Add custom rules:** Drop your own files anywhere under the mounted directory (e.g., `deploy/k8s/base/rules/custom/my-app.yaml`, and add them to `configMapGenerator` in `deploy/k8s/base/kustomization.yaml` for Kubernetes). Hidden files and directories (starting with `.`) are skipped automatically.
- **Omit a category:** Delete any file or subdirectory before first boot (for example, remove `blocklists/` if you manage feeds manually).
- **Start completely blank:** Leave `FAIRWAY_SEED_DIR` unset.
- **Single-file seeding:** `FAIRWAY_SEED_DIR` (or legacy `FAIRWAY_SEED_FILE`) also accepts a single `.yaml` file path or colon-separated paths.
- **Container permissions:** `fairway-central` runs as non-root (`999:0` / arbitrary OpenShift UID in group `0`). If your host uses a restrictive umask (e.g. `027`), ensure your mounted seed directory is world-readable (`chmod -R a+rX ./deploy/k8s/base/rules`).

### 2. Importing Individual Packs into an Existing Instance

To add or update individual packs without resetting your database:

1. Open the Web Console → **Rules & Scenarios** (or **Compute Challenge** / **Blocklists**) → switch to **YAML**.
2. Click **Load File** and select any file under `deploy/k8s/base/rules/`.
3. Uncheck **Replace** to merge/upsert alongside existing rules, click **Validate & Diff**, then **Apply YAML**.

### 3. Safe Rollout Checklist

1. Replace placeholder hostnames (`git.example.com`, `auth.example.com`, `api.example.com`, `*.app.example.com`, `static.example.com`) with your real domains.
2. Add your upstream reverse proxy CIDRs with `kind: trusted_proxy` in `allowlists/01-private-and-loopback.yaml` if Caddy sits behind another proxy.
3. Observe `dry_run: true` rules in **Logs** and test edge cases with the **Live Rule Tester** before flipping `dry_run` off.
