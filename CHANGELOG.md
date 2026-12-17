# Changelog

All notable changes to Fairway (`fairway-central`, `fairway-caddy`, and `fairway-agent`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-12-17

### Changed

- **Packaging (`fairway-agent`):** Added Fedora 44 (`fc44`) RPM/SRPM build target alongside EL10 and Fedora latest in `.github/workflows/agent.yml`.
- **Kubernetes / OpenShift (`deploy/k8s/`):** Pinned the OpenShift overlay (`deploy/k8s/overlays/openshift/kustomization.yaml`) to `fairway-central` release tags and converted `NetworkPolicy/allow-fairway-central-ingress` to a Kustomize JSON patch to eliminate resource ID conflicts.

## [1.0.0] - 2026-12-16

### Added

- **Multi-Engine Control Plane (`fairway-central`)**
  - Stateless HA Flask + Gunicorn control plane backed by PostgreSQL (separate optional logs database via `FAIRWAY_LOGS_DATABASE_URL`) and Redis (`SyncCache` snapshots, sliding-window behavioral engine, heartbeat overlay, distributed job locks).
  - Unified multi-engine ingestion (`POST /api/v1/events`, `POST /api/v1/security-events`) supporting HTTP edge proxies (`fairway-caddy`) and Linux host engines (`fairway-agent`).
  - **Standalone Firewall Enforcer Protocol**: Pre-provisioned enforcer keys (`POST /api/v1/enforcers`) and cursor-based incremental delta stream (`GET /api/v1/enforcer/decisions`) with `decision_changelog` tracking and automatic `full_sync` fallback.
  - **Engine Routing Tags**: Tag any security engine (`PUT /api/v1/nodes/{id}/tags`, `--tag`, `FAIRWAY_NODE_TAGS`) and scope blocklists or decisions to specific engine subsets via `target_tags`.
  - **Declarative Detectors & Rules**: URL/header/cookie/protocol rules with RE2 validation, host/path/GeoIP/ASN/CIDR scoping, edge rate limiting, dry-run mode, Live Rule Tester, preset packs, and behavioral scenarios with `source_engines`, wildcard `event_types` (e.g. `ssh.*`), `distinct_attr:<field>`, and subnet grouping.
  - **Blocklist Manager**: HTTP threat feeds (`lines`, `csv`, `json`, `ndjson`) with SSRF protection and circuit breakers (broad-prefix, empty-feed, 3× spike, size/timeout guards), GeoIP Country & ASN feeds (`iptoasn.com`), Curated Feed Catalog, 24h Impact Preview, and CIDR IP Lookup.
  - **Compute Challenge (PoW)**: Host-scoped SHA-256 Proof-of-Work policies (`auto` / `interactive`), configurable difficulty, HMAC-signed clearance cookies, and live `/pow/preview`.
  - **Kubernetes CRD YAML Sync & Export**: Declarative seed/config directory sync and full YAML backup export (`GET /rules/export?scope=full`).
  - **Unified Web Console**: Built on the Sigaint Design System v3.0 (DaisyUI v5 / Tailwind CSS v4, Arctic Blue & Obsidian themes, Dual Density) with Activity (HTTP + Host Events), Detectors (URL Rules + Behavioral Scenarios), Security Engines (role/tag filtering + unified 2-tab Enroll modal), Incident Inspector drawer, Quick Jump search, and OIDC proxy authentication (`oidc-proxy-sigaint`).
  - **Management REST API & OpenAPI**: Bearer-authenticated management API (`/api/v1/mgmt/...` and `/api/v1/...`) with dynamic OpenAPI 3.1 spec (`GET /api/v1/openapi.json`).

- **HTTP Edge Engine (`fairway-caddy`)**
  - Native Caddy v2 HTTP handler plugin (`github.com/fairway/caddy`) with sub-millisecond in-memory IP/CIDR radix & map matching, URL/header/cookie/protocol rule evaluation, local edge rate limiting, Compute Challenge issuance/verification, fail-open behavior, auto-enrollment with `FAIRWAY_NODE_TAGS`, gzipped telemetry batching, and prebuilt multi-arch images (`base`, `cloudflare`, `desec`).

- **Linux Host Engine & Firewall Enforcer (`fairway-agent`)**
  - Pure Python 3.12+ stdlib daemon packaged as a `noarch` RPM for RHEL 10 / AlmaLinux 10 / Fedora with hardened unprivileged `systemd` unit, `sysusers.d`, `tmpfiles.d`, and Polkit rules.
  - Supports `hybrid` (detect + block), `enforcer` (firewall blocking only via delta stream), and `sensor` (telemetry only) roles.
  - **Collectors**: Built-in OpenSSH (`sshd` / `sshd-session`) parser plus declarative `regex_log` parsers over `journald` or log files, with offline `fairway-agent test-log` verification.
  - **Enforcer Backends**: Default unprivileged `firewalld` D-Bus ipsets (`fairway_v4` / `fairway_v6`) with automatic `--reload` reconciliation, plus native atomic `nftables` (`inet fairway`) backend with opt-in `10-nftables.conf` systemd drop-in.

- **Deployment & Operations**
  - Production Kubernetes & OpenShift Kustomize manifests (`deploy/k8s/`) with CloudNativePG, Redis StatefulSet, CronJobs (`feeds`, `geoip`, `maintenance`, `prune`), NetworkPolicies, and ExternalSecrets.
  - Local Docker/Podman Compose stack (`docker-compose.yml`) with opt-in `agent` profile (`--profile agent`).
