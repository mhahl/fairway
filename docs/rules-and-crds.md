# Rules, Custom Detectors & Kubernetes CRD Reference

Fairway uses Kubernetes CRD-style YAML (`apiVersion: fairway.io/v1alpha1`) for rules, behavioral detectors, engine configs, presets, and full-config exports, ready for GitOps (`FAIRWAY_SEED_DIR` / `ConfigMap`) and future Kubernetes Operator reconciliation.

> **Compatibility:** Both `camelCase` (canonical) and `snake_case` keys are accepted inside `spec`, and legacy `version: 1` flat YAML continues to import cleanly. Multi-document (`---`), Kubernetes `v1` `List`, and `FairwayRuleSet` formats are all supported.

---

## Resource Kinds Overview

| `kind` | `apiVersion` | Purpose |
|---|---|---|
| `FairwayURLRule` | `fairway.io/v1alpha1` | Edge-evaluated URL, query, User-Agent, header, cookie, HTTP version, and content-length rule. |
| `FairwayScenario` | `fairway.io/v1alpha1` | Cross-node Redis sliding-window detector (built-in or `kind: custom`). |
| `FairwayRuleSet` | `fairway.io/v1alpha1` | Bundle / preset pack containing `urlRules`, `scenarios`, and optional `blocklists`, `powPolicies`, `allowlists`, `pow`. |
| `FairwayBlocklist` | `fairway.io/v1alpha1` | HTTP (`lines`/`csv`/`json`/`ndjson`) or GeoIP (`geo_country`, `geo_asn`) feed. |
| `FairwayPowPolicy` | `fairway.io/v1alpha1` | Host-scoped Compute Challenge (Proof of Work) policy. |
| `FairwayPowConfig` | `fairway.io/v1alpha1` | Global non-secret Compute Challenge defaults. |
| `FairwayAllowlist` | `fairway.io/v1alpha1` | `allow` or `trusted_proxy` CIDR entry. |
| `FairwayEngineConfig` | `fairway.io/v1alpha1` | Fleet-wide or per-node Security Engine runtime configuration (`bypassPaths`, `ignoreLogPaths`, `dryRun`, `blockMode`, sync intervals). |
| `List` | `v1` | Standard Kubernetes list wrapper (`items: [...]`). |

### `metadata` Conventions (Operator Readiness)
- `metadata.name`: RFC-1123 lowercase DNS subdomain name (e.g. `rule-env-probe`, `custom-api-param-fuzzing`).
- `metadata.labels["fairway.io/category"]`: Optional category (`exploit_trap`, `sqli`, `bots`, `behavioral`, `auth`, `api_abuse`, etc.).
- `metadata.annotations["fairway.io/id"]`: Optional internal ID override when the Fairway database ID uses underscores (e.g. `rule_env_probe`); defaults to `metadata.name` when omitted.

---

## 1. `FairwayURLRule`

Evaluated lock-free on every `fairway-caddy` edge node. Precedence: `allow` > `instant_ban` > `block_and_count` > `block` > `challenge` > `log_only` > `dry_run`.

### `spec` Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `displayName` | string | `metadata.name` | Human-readable rule name. |
| `target` | string | *(required)* | `path`, `query`, `path_and_query`, `user_agent`, `header`, `cookie`, `http_version`, `content_length`. |
| `headerName` | string | `""` | Header name (required for `target: header`) or cookie name (optional for `target: cookie`). |
| `matchType` | string | *(required)* | `prefix`, `contains_ci`, `exact`, `regex` (Go RE2), `missing`. |
| `negate` | bool | `false` | Invert match result (`NOT`). |
| `patterns` | list[str] | `[]` | Patterns to match (empty allowed only when `matchType: missing`). |
| `methods` | list[str] | `[]` | HTTP methods (`GET`, `POST`, ...); empty = all. |
| `includeHosts` / `excludeHosts` | list[str] | `[]` | Host filters (supports `*.example.com`). |
| `includePaths` / `excludePaths` | list[str] | `[]` | Path prefix filters. |
| `includeCountries` / `excludeCountries` | list[str] | `[]` | ISO 3166-1 alpha-2 country codes (`AU`, `US`). |
| `includeAsns` / `excludeAsns` | list[str] | `[]` | ASNs (`AS14061` or `14061`). |
| `includeCidrs` / `excludeCidrs` | list[str] | `[]` | Source IP/CIDR filters. |
| `action` | string | `instant_ban` | `allow`, `instant_ban`, `block_and_count`, `block`, `challenge`, `log_only`. |
| `blockStatus` | int | `0` | HTTP status override (`0` = global default, or `400`–`599`, e.g. `404`, `429`, `444`). |
| `challengeDifficulty` | int | `0` | PoW difficulty override (`0` = global default, or `1`–`8`). |
| `rateLimitRequests` / `rateLimitWindowSec` | int | `0` | Optional in-memory edge rate limit enforced on matching requests. |
| `countThreshold` / `countWindowSec` | int | `3` / `300` | Sliding window for `block_and_count`. |
| `banDurationSec` | int | `86400` | Ban duration in seconds (`0` = permanent). |
| `expiresAt` | int | `0` | Unix timestamp after which `maintenance` disables the rule. |
| `enabled` | bool | `true` | Enable/disable rule. |
| `dryRun` | bool | `false` | Log & alert without blocking/banning. |

### `FairwayURLRule` Examples

```yaml
# 1. Exploit path trap (instant ban)
apiVersion: fairway.io/v1alpha1
kind: FairwayURLRule
metadata:
  name: rule-env-probe
  labels:
    fairway.io/category: exploit_trap
spec:
  displayName: Dotenv & VCS Secrets Probe
  target: path
  matchType: prefix
  patterns:
    - /.env
    - /.git/
  action: instant_ban
  banDurationSec: 86400
  enabled: true
  dryRun: false
---
# 2. Header inspection with Go RE2 regex (Log4Shell / JNDI)
apiVersion: fairway.io/v1alpha1
kind: FairwayURLRule
metadata:
  name: rule-referer-jndi
  labels:
    fairway.io/category: rce
spec:
  displayName: Block JNDI Injection in Referer
  target: header
  headerName: Referer
  matchType: regex
  patterns:
    - '(?i)\$\{(?:jndi|lower|upper):'
  action: instant_ban
  banDurationSec: 86400
  enabled: true
  dryRun: false
---
# 3. Missing session cookie on admin routes (stealth 404)
apiVersion: fairway.io/v1alpha1
kind: FairwayURLRule
metadata:
  name: require-admin-session-cookie
  labels:
    fairway.io/category: auth
spec:
  displayName: Require Session Cookie on /admin
  target: cookie
  headerName: session_id
  matchType: missing
  patterns: []
  includePaths: ["/admin"]
  excludePaths: ["/admin/login"]
  action: block
  blockStatus: 404
  enabled: true
  dryRun: false
---
# 4. Content-Length guard + edge rate limit
apiVersion: fairway.io/v1alpha1
kind: FairwayURLRule
metadata:
  name: upload-size-ratelimit
  labels:
    fairway.io/category: dos
spec:
  displayName: Rate-Limit Large Uploads (>10 MB)
  target: content_length
  matchType: exact
  patterns: [">10485760"]
  methods: ["POST", "PUT"]
  includePaths: ["/upload"]
  action: block
  blockStatus: 429
  rateLimitRequests: 5
  rateLimitWindowSec: 60
  enabled: true
  dryRun: false
```

---

## 2. `FairwayScenario` (Behavioral & Tier-1 Custom Detectors)

Evaluated in `fairway-central` across all edge nodes via Redis Lua sliding windows.

### `spec` Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `displayName` | string | `metadata.name` | Human-readable scenario name. |
| `sourceEngines` | list[str] | `["http"]` | Detection input stream(s): `["http"]`, `["ssh"]`, or `["*"]`. Defaults to `["ssh"]` for `ssh_*` kinds. |
| `targetEngines` | list[str] | `[]` | Enforcement target surface: `[]` (All engines), `["http"]` (Web only), or `["host"]` (Host firewalls only). PoW `challenge` actions are strictly `["http"]`. |
| `kind` | string | *(required)* | HTTP: `404_probing`, `auth_bruteforce`, `crawl_non_statics`, `rate_flood`, `5xx_abuse`, `pow_abuse`. Host/SSH: `ssh_bruteforce`, `ssh_user_enum`, `ssh_preauth_scan`. Any: `custom`. |
| `groupBy` | string | `ip` | `ip`, `subnet` (`/24` v4, `/48` v6), `ip_host`, `subnet_host`, `asn`. |
| `metric` | string | `count` | `count`, `distinct_paths`, `distinct_users`, `distinct_attr:<field>` (e.g. `distinct_attr:username`), `distinct_ips`, `distinct_uas`, `distinct_queries`, `ratio`. |
| `threshold` | int | `10` | Hit/distinct count threshold (`>= 1`). For `metric: ratio`, minimum total samples before evaluating ratio. |
| `windowSec` | int | `60` | Sliding window in seconds (`>= 1`). |
| `distinctPaths` | bool | `false` | Backward-compatible flag synced with `metric: distinct_paths`. |
| `ignoreStaticAssets` | bool | `true` | Skip `.css`, `.js`, images, fonts, media. |
| `match` | object | `{}` | Declarative predicate filter (see below). |
| `methods` | list[str] | `[]` | HTTP methods (`GET`, `POST`, ...). |
| `includeHosts` / `excludeHosts` | list[str] | `[]` | Host filters (supports `*.example.com`). |
| `includePaths` / `excludePaths` | list[str] | `[]` | Path prefix filters. |
| `includeCountries` / `excludeCountries` | list[str] | `[]` | ISO-2 country filters. |
| `includeAsns` / `excludeAsns` | list[str] | `[]` | ASN filters (`AS14061`). |
| `includeCidrs` / `excludeCidrs` | list[str] | `[]` | Source IP/CIDR filters. |
| `action` | string | `ban` | `ban`, `challenge`, `log_only`. |
| `challengeDifficulty` | int | `0` | PoW difficulty override (`0` = default, or `1`–`8`). |
| `banDurationSec` | int | `14400` | Decision duration in seconds. |
| `cooldownSec` | int | `0` | Optional per-target Redis cooldown after triggering. |
| `expiresAt` | int | `0` | Unix timestamp after which `maintenance` disables the scenario. |
| `enabled` | bool | `true` | Enable/disable scenario. |
| `dryRun` | bool | `false` | Record alerts without issuing a decision. |

### `spec.match` Predicate Fields

| Field | Type | Description |
|---|---|---|
| `statuses` | list[int \| str] | Exact codes (`401`), class strings (`"4xx"`, `"5xx"`), or inclusive ranges (`"500-504"`). |
| `methods` | list[str] | HTTP methods. |
| `includePaths` / `excludePaths` | list[str] | Path prefix filters. |
| `pathRegex` / `queryRegex` | string | Go RE2-validated regex matched against `path` or `query`. |
| `uaPatterns` / `excludeUaPatterns` | list[str] | Case-insensitive substring match against `User-Agent` (`"<empty>"` matches blank UA). |
| `minLatencyMs` | int | Minimum upstream response latency in milliseconds. |
| `eventActions` | list[str] | Edge telemetry `action` filter (`"allow"`, `"blocked"`, `"challenge_failed"`, `"log_only_rule"`, `"observed"`). |
| `ruleIds` | list[str] | Match events emitted by specific `URLRule` IDs (e.g. `log_only` rules). |
| `eventTypes` | list[str] | Host/SSH event types; supports exact names (`"ssh.auth_failed"`, `"ssh.invalid_user"`, `"ssh.max_auth_exceeded"`, `"ssh.key_rejected"`, `"ssh.connection_closed_preauth"`, `"ssh.banner_error"`, `"ssh.kex_error"`) or prefix wildcards (`"ssh.*"`, `"mail.*"`). |
| `services` | list[str] | Host service names (e.g. `["sshd"]`). |
| `usernames` / `excludeUsernames` | list[str] | Case-insensitive username filters for SSH events (e.g. `["root", "admin"]`). |
| `attributes` | object | Exact key/value match against structured host event attributes (e.g. `{"auth_method": "password"}`). |
| `ratioThreshold` | float | Required for `metric: ratio` (`0.0 < x <= 1.0`, default `0.8`). |
| `numerator` | object | Required for `metric: ratio`; nested match predicate defining numerator events. |

### `FairwayScenario` Examples

```yaml
# 1. Built-in preset kind scoped to login host & POST method
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: strict-sso-login-bruteforce
  labels:
    fairway.io/category: auth
spec:
  displayName: Strict SSO Login Brute-Force
  kind: auth_bruteforce
  groupBy: ip
  metric: count
  threshold: 5
  windowSec: 60
  ignoreStaticAssets: true
  methods: ["POST"]
  includeHosts: ["auth.example.com"]
  includePaths: ["/login", "/oauth/token"]
  action: ban
  banDurationSec: 14400
  enabled: true
  dryRun: true
---
# 2. Custom distributed credential stuffing across a /24 (/48 IPv6) subnet
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: distributed-login-stuffing
  labels:
    fairway.io/category: auth
spec:
  displayName: Distributed Login Stuffing (Distinct IPs/Subnet)
  kind: custom
  groupBy: subnet
  metric: distinct_ips
  threshold: 6
  windowSec: 300
  match:
    methods: ["POST"]
    includePaths: ["/login", "/api/auth"]
    statuses: [401, 403]
    eventActions: ["allow"]
  action: challenge
  challengeDifficulty: 5
  banDurationSec: 7200
  cooldownSec: 300
  enabled: true
  dryRun: true
---
# 3. Custom query-string parameter fuzzer detector
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: api-param-fuzzing
  labels:
    fairway.io/category: api_abuse
spec:
  displayName: API Parameter & ID Enumeration
  kind: custom
  groupBy: subnet
  metric: distinct_queries
  threshold: 40
  windowSec: 120
  match:
    methods: ["GET"]
    includePaths: ["/api/"]
    statuses: [400, 404]
  excludePaths: ["/api/health"]
  action: challenge
  challengeDifficulty: 5
  banDurationSec: 3600
  enabled: true
  dryRun: true
---
# 4. High 404-ratio scanner detector (avoids punishing busy NATs)
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: high-404-ratio-scanner
  labels:
    fairway.io/category: recon
spec:
  displayName: High 404 Ratio Scanner (>=85% over 25+ reqs)
  kind: custom
  groupBy: ip
  metric: ratio
  threshold: 25
  windowSec: 120
  match:
    ratioThreshold: 0.85
    numerator:
      statuses: [404]
  action: ban
  banDurationSec: 14400
  enabled: true
  dryRun: true
---
# 5. Slow-endpoint exhaustion / empty-UA detector (alert only)
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: slow-blank-ua-probe
  labels:
    fairway.io/category: dos
spec:
  displayName: Slow Request with Blank User-Agent
  kind: custom
  groupBy: ip_host
  metric: count
  threshold: 10
  windowSec: 60
  match:
    minLatencyMs: 2500
    uaPatterns: ["<empty>"]
    statuses: ["2xx", "5xx"]
  action: log_only
  banDurationSec: 3600
  cooldownSec: 120
  enabled: true
  dryRun: false
---
# 6. Host SSH username enumeration (bans across both Web & Host firewalls)
apiVersion: fairway.io/v1alpha1
kind: FairwayScenario
metadata:
  name: ssh-user-enumeration
  labels:
    fairway.io/category: ssh
spec:
  displayName: SSH Username Enumeration
  sourceEngines: ["ssh"]
  targetEngines: [] # All engines (Web + Host firewalls)
  kind: ssh_user_enum
  groupBy: ip
  metric: distinct_users
  threshold: 4
  windowSec: 600
  action: ban
  banDurationSec: 28800
  enabled: true
  dryRun: false
```

---

## 3. `FairwayRuleSet` & Other CRD Kinds

### `FairwayRuleSet` (Bundle / Preset Pack)

```yaml
apiVersion: fairway.io/v1alpha1
kind: FairwayRuleSet
metadata:
  name: preset-custom-api-shield
  labels:
    fairway.io/category: api_abuse
  annotations:
    fairway.io/display-name: Custom API Shield
    fairway.io/description: Protects /api endpoints from parameter fuzzing and missing auth cookies.
spec:
  urlRules:
    - apiVersion: fairway.io/v1alpha1
      kind: FairwayURLRule
      metadata:
        name: api-block-trace
      spec:
        displayName: Block TRACE on API
        target: path
        matchType: prefix
        patterns: ["/api/"]
        methods: ["TRACE"]
        action: block
        blockStatus: 405
  scenarios:
    - apiVersion: fairway.io/v1alpha1
      kind: FairwayScenario
      metadata:
        name: api-404-ratio
      spec:
        displayName: API High 404 Ratio
        kind: custom
        groupBy: ip
        metric: ratio
        threshold: 20
        windowSec: 60
        match:
          includePaths: ["/api/"]
          ratioThreshold: 0.85
          numerator:
            statuses: [404]
        action: challenge
        banDurationSec: 3600
```

### `FairwayBlocklist`, `FairwayPowPolicy`, `FairwayPowConfig` & `FairwayAllowlist`

```yaml
apiVersion: fairway.io/v1alpha1
kind: FairwayBlocklist
metadata:
  name: custom-threat-feed
spec:
  displayName: Custom Threat Feed
  kind: http
  url: https://feeds.example.com/blocklist.txt
  format: lines
  action: ban
  refreshMinutes: 60
  minScore: 0
  # Optional engine routing filters (empty = apply to all eligible engines):
  targetEngines: []          # e.g. ["http"] or ["host"]
  targetTags: ["dmz"]        # OR-matched against security engine tags
  enabled: true
---
apiVersion: fairway.io/v1alpha1
kind: FairwayPowConfig
metadata:
  name: default
spec:
  defaultDifficulty: 4
  defaultMode: auto
  cookieTtlSec: 86400
  challengeTtlSec: 300
  pageTitle: Verifying your browser
  pageSubtitle: Automated anti-scraper check powered by Fairway.
---
apiVersion: fairway.io/v1alpha1
kind: FairwayPowPolicy
metadata:
  name: pow-git-forge
spec:
  displayName: Git Forge Compute Challenge
  difficulty: 5
  mode: interactive
  includeHosts: ["git.example.com"]
  exemptPaths: ["/robots.txt", "/favicon.ico", "/.well-known/", "/healthz"]
  exemptStaticAssets: true
  enabled: true
  dryRun: false
---
apiVersion: fairway.io/v1alpha1
kind: FairwayAllowlist
metadata:
  name: allow-office-vpn
spec:
  cidr: 198.51.100.0/24
  kind: allow
  note: Office VPN
```

---

## 5. `FairwayEngineConfig`

Central-managed runtime configuration synced to `fairway-caddy` edge nodes via ETag-gated `GET /api/v1/nodes/me/config`. Omit `spec.nodeName` (or set `metadata.name: fleet-defaults`) for fleet-wide defaults; set `spec.nodeName` to apply per-engine overrides.

### `spec` Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `nodeName` | string | `""` | Target Security Engine name (blank = fleet defaults). |
| `bypassPaths` | list[str] | `[]` | Path prefixes completely bypassed (no enforcement or access logging). |
| `ignoreLogPaths` | list[str] | `[]` | Path prefixes excluded from routine `allow` access logs while keeping enforcement active. |
| `bypassHosts` | list[str] | `[]` | Hostnames (or `*.domain`) bypassed by Fairway on this engine. |
| `replaceFleetLists` | bool | `false` | When `true` on a per-node override, replaces fleet `bypassPaths`/`ignoreLogPaths`/`bypassHosts` instead of merging. |
| `dryRun` | bool \| null | `null` | Override edge dry-run mode (`null` = inherit fleet/local default). |
| `blockMode` | string | `""` | Override block response format (`html`, `json`, `text`, `empty`). |
| `blockStatus` | int \| null | `null` | Override default HTTP block status (`400`–`599`). |
| `logStaticAssets` | bool \| null | `null` | Whether to log allowed static asset requests. |
| `allowLogSampleRate` | float \| null | `null` | Sampling rate (`0.0`–`1.0`) for allowed access logs. |
| `syncIntervalSec` | int \| null | `null` | Policy sync polling interval in seconds. |
| `flushIntervalSec` | int \| null | `null` | Event batch flush interval in seconds. |
| `eventBatchMax` | int \| null | `null` | Maximum events buffered per batch flush. |

```yaml
apiVersion: fairway.io/v1alpha1
kind: FairwayEngineConfig
metadata:
  name: fleet-defaults
spec:
  ignoreLogPaths:
    - /healthz
    - /metrics
  blockMode: html
  blockStatus: 403
  logStaticAssets: false
---
apiVersion: fairway.io/v1alpha1
kind: FairwayEngineConfig
metadata:
  name: edge-nb-01-override
spec:
  nodeName: edge-nb-01
  ignoreLogPaths:
    - /signalexchange.SignalExchange/
  bypassPaths:
    - /relay
  replaceFleetLists: false
```
