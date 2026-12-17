# Operations Runbook

> See the full **[Admin & Operations Guide](admin-guide.md)** for complete deployment, environment variable, CronJob, and tuning documentation.

## PostgreSQL & Redis Backup and Restore

`fairway-central` stores relational state (`nodes`, `decisions`, `alerts`, `blocklists`, `url_rules`, `scenarios`, `pow_policies`, `allowlists`, `settings`, `system_blobs`) in `FAIRWAY_DATABASE_URL` and access telemetry (`access_logs`) in `FAIRWAY_LOGS_DATABASE_URL` (which defaults to `FAIRWAY_DATABASE_URL`). Redis holds ephemeral sliding windows, `SyncCache` snapshots, heartbeat deltas, and distributed locks.

### Logical Backup (`pg_dump`)

```bash
# Back up control-plane state (exclude access_logs if kept separately or ephemeral)
pg_dump --format=custom --no-owner --exclude-table=access_logs \
  "$FAIRWAY_DATABASE_URL" > "fairway-state-$(date +%F).dump"
```

### Export Declarative CRD Config

Download all rules, scenarios, blocklists (excluding `authHeader` secrets), PoW policies (excluding `pow_secret`), and allowlists as Kubernetes CRD YAML from **Settings → Export YAML** (`GET /rules/export?scope=full`).

### Restore (`pg_restore`)

```bash
pg_restore --clean --if-exists --no-owner --dbname="$FAIRWAY_DATABASE_URL" \
  ./fairway-state-YYYY-MM-DD.dump
```

For Kubernetes/OpenShift deployments using CloudNativePG (`deploy/k8s/overlays/openshift/cnpg-cluster.yaml`), configure CNPG `ScheduledBackup` / `BarmanObjectStore` on `Cluster/fairway-db`.

---

## Node Lifecycle & Key Rotation

| State | Behavior |
|---|---|
| `active` | Full access to `GET /api/v1/sync` and `POST /api/v1/events`. |
| `pending` | Created when `auto_approve_nodes=false`. Sync/events return `403`; the edge node stays fail-open and polls every 60s until approved in **Security Engines**. |
| `revoked` | Sync/events immediately return `403`. **Revoked nodes cannot auto-reactivate via `/api/v1/nodes/enroll`** even if `auto_approve_nodes=true` — an administrator must explicitly reactivate or delete the node in the console. |

- **Single node re-key**: Rotating a node's key or deleting the node in **Security Engines** causes `GET /api/v1/sync` to return `401`. If the edge node still has a valid `FAIRWAY_ENROLL_TOKEN`, it clears the rejected key from memory and re-enrolls automatically, writing `/data/fairway/credentials.json` (`0600`).
- **Rotating `FAIRWAY_ENROLL_TOKEN`**: Rotate in **Settings** (or in your Kubernetes Secret / Doppler when env-managed). Existing `active` nodes keep using their `sk_node_...` keys unaffected; only newly enrolling nodes require the new token.
- **Offline detection**: `python3 -m fairway.jobs maintenance` marks active nodes offline and dispatches alerts (if enabled) when `last_seen` exceeds **120 seconds**.

---

## Linux Host Engines & Standalone Enforcers (`fairway-agent`)

> See **[Host Agent & Enforcer Guide](agent-guide.md)** for full RPM installation, `firewalld` Polkit vs. `nftables` drop-in (`10-nftables.conf`), and `regex_log` collector setup.

- **Pre-provisioned `enforcer` key rotation & revocation**: Standalone enforcers provisioned via **Security Engines → Enroll Engine** (`POST /api/v1/enforcers`) authenticate with a static `sk_node_...` key instead of `FAIRWAY_ENROLL_TOKEN`. Revoking the enforcer immediately returns `403` on `/api/v1/enforcer/decisions`; rotating its key requires updating `api_key` (or `api_key_file`) on the host and restarting `fairway-agent`.
- **`decision_changelog` pruning & `full_sync` recovery**: Standalone enforcers poll `GET /api/v1/enforcer/decisions?cursor=<id>`. The hourly `prune` job cleans old `decision_changelog` rows; if an offline enforcer reconnects with an expired cursor, Central automatically returns `full_sync: true` with the full active decision snapshot so the enforcer atomically reconciles its firewall sets.
- **`firewalld` reload resilience**: `fairway-agent` monitors `firewalld` ipset state and automatically recreates `fairway_v4` / `fairway_v6` ipsets and `drop` zone bindings after `firewall-cmd --reload`.

---

## Production Kustomize Image Pinning

`deploy/k8s/base/` tracks `:latest` for development convenience. Pin production Kustomize overlays (such as `deploy/k8s/overlays/openshift/kustomization.yaml`) to a tagged release using Kustomize `images:`:

```yaml
images:
  - name: ghcr.io/mhahl/fairway-central
    newTag: "1.0.0"
```

---

## Blocklist Circuit Breakers & Force Sync

Every HTTP blocklist refresh enforces these safety guards:

| Guard | Threshold / Behavior |
|---|---|
| **Broad prefix guard** | Rejects IPv4 prefixes broader than `/8` (`0.0.0.0/0`) and IPv6 prefixes broader than `/24` (`::/0`). |
| **Empty feed guard** | Rejects a 0-entry response if the feed previously had `> 0` entries. |
| **Spike guard** | Rejects updates jumping **> 3×** when the previous count was `> 1,000` entries. |
| **Size & timeout guard** | Caps downloads at **25 MB** and **30s** per request. |
| **SSRF protection** | Resolves hostnames pre-connect and blocks private/loopback/link-local/reserved IPs (unless `FAIRWAY_ALLOW_PRIVATE_FEEDS=true`). Validates redirects per hop and never forwards `auth_header` across hosts. |

When a circuit breaker trips, previous entries remain active, `last_error` is recorded on the feed, and an alert notification is sent. Use **Force Sync** in **Blocklists** (or `python3 -m fairway.jobs feeds --force`) to bypass conditional HTTP caches and the 3× spike guard.

---

## GeoIP & ASN Blocklists

`python3 -m fairway.jobs geoip` (and `feeds` auto-bootstrap on cold start) downloads `https://iptoasn.com/data/ip2asn-combined.tsv.gz`, persists it in PostgreSQL `system_blobs` (`key='ip2asn_tsv_gz'`), and publishes `geoip:sha256` in Redis so all `fairway-central` replicas hot-reload in memory with zero local disk storage.

- **Country blocklists (`geo_country`)**: Comma- or space-separated 2-letter ISO 3166-1 alpha-2 codes (e.g. `KP, IR`).
- **ASN blocklists (`geo_asn`)**: ASN numbers with or without `AS` (e.g. `AS14061, 4134`).

---

## Tuning Dropped Events & Log Retention

### Investigating Dropped Events (`X-Fairway-Dropped-Events`)

Each `fairway-caddy` node buffers access events in an **8,192-event** channel (plus **4,096** priority events) and flushes gzipped batches of up to **250 events** every `FAIRWAY_FLUSH_INTERVAL` (default `5s`). If the queue overflows or `POST /api/v1/events` fails, `X-Fairway-Dropped-Events` increments (visible in **Security Engines**).

1. **Skip static asset telemetry**: Set `FAIRWAY_LOG_STATIC_ASSETS=false` on `fairway-caddy` (blocked and `>=400` responses are still logged).
2. **Shorten flush interval**: Lower `FAIRWAY_FLUSH_INTERVAL` (e.g. `2s`) during bursts.
3. **Separate logs DB**: Configure `FAIRWAY_LOGS_DATABASE_URL` to isolate `access_logs` writes on a dedicated PostgreSQL instance.

### Log Retention (`access_logs`)

- Configure **Retention Days (1–30)** in **Settings** (`log_retention_days`, default `7`) or `FAIRWAY_SETTING_LOG_RETENTION_DAYS`.
- `python3 -m fairway.jobs prune` runs hourly via Kubernetes `CronJob` in **5,000-row chunks** to clean up expired `access_logs`, `security_events`, `alerts` (`alert_retention_days`, default `30`), `offense_history` (7 days), and old `decision_changelog` entries.
