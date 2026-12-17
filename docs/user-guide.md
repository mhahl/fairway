# Fairway User Guide

This guide covers day-to-day security monitoring, rule authoring, custom behavioral detectors, Compute Challenge tuning, and blocklist management in the **Fairway Web Console**.

---

## 1. Navigating the Web Console

- **Quick Jump Search (`/` or `Cmd+K`)**: Press `/` anywhere in the console to focus the command palette and jump directly to an IP, CIDR, hostname, or `fw-...` block Reference ID.
- **Fleet Sync Indicator**: Shows whether all active `fairway-caddy` and `fairway-agent` engines have pulled the latest `SyncCache` ETag or delta cursor (`Fleet Synced` vs `Node Stale`).
- **Theme Toggle**: Switch between `sigaint-dark` (dark) and `sigaint-light` (light) themes from the sidebar footer (high-contrast variants are also supported).

### Console Pages

| Section | Page | Purpose |
|---|---|---|
| **Monitoring** | **Overview** | KPI cards, traffic/block/challenge timeline (`1h`, `24h`, `7d`), top targeted hosts/services, offending ASNs/countries, and active alerts/decisions summary. |
| **Monitoring** | **Alerts** | Searchable multi-engine incident feed (`fw-...` Ref ID, IP, host/service, scenario, ASN) with the **Incident Inspector** slide-over drawer. |
| **Monitoring** | **Activity** | Unified telemetry view with tabs for **HTTP Access Logs** (`fairway-caddy`) and **Host Security Events** (`fairway-agent` SSH / `regex_log`), with quick Ban/Challenge/Allowlist actions. |
| **Protection** | **Decisions** | Active IP and CIDR `ban` / `challenge` decisions (global or tag-scoped), manual creation, bulk unban/extend, and quick unban. |
| **Protection** | **Blocklists** | HTTP threat feeds (`lines`, `csv`, `json`, `ndjson`), GeoIP Country & ASN feeds, engine & tag targeting (`target_tags`), Curated Feed Catalog, **24h Impact Preview**, and **CIDR IP Lookup**. |
| **Protection** | **Detectors** | Unified **URL & Header Rules**, **Behavioral Scenarios** (HTTP + SSH/host + Tier-1 custom detectors), **Live Rule Tester**, **Preset Packs**, and **CRD YAML Editor**. |
| **Protection** | **Compute Challenge** | Global PoW settings, host-scoped `pow_policies` (`auto` / `interactive`), and live **Challenge Preview** (`/pow/preview`). |
| **Infrastructure** | **Security Engines** | Unified fleet table for `fairway-caddy` web edges and `fairway-agent` Linux hosts (`hybrid`, `enforcer`, `sensor`), role & tag filtering, inline Engine Tags management, unified 2-tab **Enroll Engine** modal, approval, key rotation, and revocation. |
| **Infrastructure** | **Settings** | Allowlists & `trusted_proxy` CIDRs, enrollment token & auto-approve toggle, automation API tokens (`fwt_*`), log retention, SMTP/Telegram notifications, and YAML backup export. |

---

## 2. Investigating Alerts & Logs

### Incident Inspector Drawer (**Alerts**)
Click any row (or use the row action menu → **Inspect Incident**) to open the drawer showing:
- IP, country flag, ASN organization, triggering scenario/rule ID, security engine name, and target host.
- Captured `User-Agent`, `fw-...` block Reference IDs, and up to 10 sample offending URLs.
- One-click actions: **Ban / Extend 24h**, **Unban**, **Allowlist IP**, or **View Logs for IP**.

### Reference ID Correlation
When `fairway-caddy` blocks a request in HTML or JSON mode, it returns a unique Reference ID (e.g. `fw-a1b2c3d4`). Searching that Reference ID in the top quick-search bar, **Alerts**, or **Access Logs** pinpoints the exact request, rule, and edge node.

---

## 3. Managing Decisions & Allowlists

### Creating Manual Decisions (**Decisions**)
1. Go to **Decisions → Add Decision**.
2. Enter an IPv4/IPv6 address or CIDR (e.g. `198.51.100.42` or `203.0.113.0/24`).
3. Choose **Action**:
   - `ban`: Hard HTTP block (`403` or configured `FAIRWAY_BLOCK_STATUS`).
   - `challenge`: Require solving a SHA-256 Compute Challenge before forwarding upstream.
4. Set duration (`1h`, `4h`, `24h`, `7d`, or `0` for permanent) and a human-readable reason.

> **Important:** Allowlisted IPs/CIDRs in **Settings → Allowlists & Trusted Proxies** always bypass bans, URL rules, and Compute Challenges. Allowlists are subtracted from compiled edge snapshots automatically.

---

## 4. Authoring URL, Header, Cookie & Protocol Rules

Go to **Rules & Scenarios → URL & Header Rules → Add URL Rule** (or edit an existing rule in Form or CRD YAML mode).

### Supported Targets & Match Types

| Target | Inspects | Notes |
|---|---|---|
| `path` | Normalized URL path | 2-pass percent-decoded and path-cleaned at the edge. |
| `query` | Normalized query string | 2-pass percent-decoded; catches encoded SQLi/XSS/traversal. |
| `path_and_query` | `path?query` | Useful for patterns spanning path and parameters. |
| `user_agent` | `User-Agent` header | Ideal for scanner signatures (`sqlmap`, `nuclei`, `nikto`) or AI bots. |
| `header` | Any request header | Requires `header_name` (e.g. `Referer`, `X-Forwarded-Host`, `X-Original-URL`). |
| `cookie` | Named cookie or raw `Cookie` header | Set `header_name` to a cookie name (e.g. `session_id`) or leave blank for raw `Cookie`. |
| `http_version` | Protocol version | e.g. `HTTP/1.0`, `HTTP/1.1`, `HTTP/2.0`. |
| `content_length` | Request `Content-Length` | Supports numeric comparisons: `>10485760`, `>=0`, `<512`, `=0`. |

**Match types:** `prefix`, `contains_ci` (case-insensitive substring), `exact`, `regex` (Go **RE2** syntax — validated automatically; PCRE lookaheads/backreferences are rejected), and `missing` (fires when header/cookie/query is absent or empty). Enable **Negate (`NOT`)** to invert the match.

### Actions & Precedence
At the edge, enforcing rules execute before dry-run rules in strict precedence order:
`allow` → `instant_ban` → `block_and_count` → `block` → `challenge` → `log_only` → `dry_run`.

- **`allow`**: Immediately bypasses all remaining URL rules and Compute Challenges for matching requests.
- **`block`**: Rejects with `403` (or `block_status` override, including `444` drop) without creating a fleet-wide IP ban.
- **`instant_ban`**: Rejects immediately, caches a 60s local edge ban, and triggers a fleet-wide ban in `fairway-central`.
- **`block_and_count`**: Rejects the request and bans the IP across the fleet once `count_threshold` hits occur within `count_window_sec`.
- **`challenge`**: Enforces a Compute Challenge (optionally overriding `challenge_difficulty` 1–8).
- **`log_only`**: Records telemetry (`action=log_only_rule`) without blocking—great for feeding custom behavioral detectors.

### Advanced Scoping & Edge Rate Limiting
Expand **Path, Geo / ASN / CIDR Scoping, Edge Rate Limit & Expiry** in the rule modal to scope any rule by:
- HTTP `methods`, `include_hosts` / `exclude_hosts` (supports `*.example.com`), `include_paths` / `exclude_paths`
- `include_countries` / `exclude_countries` (ISO-2, e.g. `AU, US`)
- `include_asns` / `exclude_asns` (e.g. `AS14061`)
- `include_cidrs` / `exclude_cidrs`
- **Edge Rate Limit** (`rate_limit_requests` / `rate_limit_window_sec`): Enforced locally in memory on each edge node when the rule matches.
- **Auto-Expire** (`expires_in_sec` / `expires_at`): Temporary rules are automatically disabled by the `maintenance` job when expired.

### Testing Rules Safely
1. **Live URL & Header Rule Tester**: Expand the tester at the top of **Rules & Scenarios** to test Method, Host, URL+Query, User-Agent, custom headers, Client IP (for Geo/ASN/CIDR checks), HTTP version, Content-Length, and Cookie against all active rules with 2-pass normalization preview.
2. **Dry-Run & Clone**: Use **Clone (Dry-Run)** or toggle **Dry-Run** on a rule to observe matches in **Alerts** and **Access Logs** before enforcing.
3. **Bulk Actions**: Select checkboxes (Shift+click supported) to bulk-enable, disable, toggle Dry-Run, change action, or delete rules.

---

## 5. Behavioral Scenarios & Custom Detectors

Behavioral scenarios aggregate access telemetry across all edge nodes in Redis sliding windows.

### Built-in Detector Kinds
- `404_probing`: Repeated `404` responses (with optional `distinct_paths` and `ignore_static_assets`).
- `auth_bruteforce`: Repeated `401`/`403` responses not already blocked by a URL rule.
- `crawl_non_statics`: High request rate to non-static endpoints.
- `rate_flood`: Total request flood across all paths.
- `5xx_abuse`: Repeated `500–599` errors triggered by a client.
- `pow_abuse`: Repeated `challenge_failed` PoW verification attempts.

### Creating Custom Declarative Detectors (`kind: custom`)
Click **Rules & Scenarios → Behavioral Scenarios → Add Scenario** to build custom detectors without writing code:

1. **Choose `kind: custom`** (or augment any built-in kind with extra filters).
2. **Select `Group By`**:
   - `ip`: Track per client IP (triggers `ip` decision).
   - `subnet`: Track across `/24` (IPv4) or `/48` (IPv6) — triggers a `cidr` decision (skips subnets overlapping allowlists).
   - `ip_host` / `subnet_host`: Track per-IP or per-subnet scoped independently to each `Host`.
   - `asn`: Aggregate across all traffic from the same ASN (`AS...`).
3. **Select `Metric`**:
   - `count`: Total matching events in `window_sec`.
   - `distinct_paths`: Unique URL paths.
   - `distinct_ips`: Unique source IPs (pair with `group_by: subnet` to catch distributed credential stuffing).
   - `distinct_uas`: Unique `User-Agent` strings per IP/subnet (catches rotating-UA scrapers).
   - `distinct_queries`: Unique `path?query` combinations (catches parameter fuzzing / ID enumeration).
   - `distinct_users` / `distinct_attr:<field>`: Unique usernames or custom structured attributes from host/SSH events (e.g. `distinct_attr:username`, `distinct_attr:sasl_user`).
   - `ratio`: Triggers when `numerator_hits / total_hits >= ratio_threshold` once `total_hits >= threshold` (min samples). Example: catch scanners whose requests are `>= 85%` HTTP `404` over `>= 25` requests without false-positives on normal NAT IPs.
4. **Configure Declarative Match Filters**:
   - `Source Engines` (`http`, `ssh`, `*`) and `Event Types` (exact names or prefix wildcards like `ssh.*`, `mail.*`).
   - `Status Codes / Ranges`: e.g. `401, 403, 4xx, 500-504`
   - `Path Regex (RE2)` & `Query Regex (RE2)`
   - `UA Substrings` (use `<empty>` to match blank User-Agents) & `Exclude UA Substrings`
   - `Min Latency (ms)`: Catch slow-endpoint / expensive-query abuse (e.g. `3000`).
   - `Edge Event Actions` (`allow`, `blocked`, `challenge_failed`, `log_only_rule`) & `Triggering URL Rule IDs`.
5. **Action, Cooldown & Escalation**:
   - Trigger `ban`, `challenge` (PoW), or `log_only` (alert only).
   - Set **Cooldown (sec)** to prevent alert noise and **Auto-Expire** for temporary mitigations.
   - Use the **Escalation Policy** toggles at the top of the **Behavioral Scenarios** tab to enable fleet-wide **Progressive Repeat-Offender Escalation** (`1× → 4× → 12×`, max 7 days within 24h) and **Opt-in /24 Subnet Escalation** (`>= 5` distinct banned IPs in 10 minutes → 2h `/24` ban).

---

## 6. Compute Challenge (Proof of Work)

Manage Compute Challenge under **Compute Challenge** in the sidebar:

- **Global Settings**: Set default difficulty (`1`–`8` leading SHA-256 hex zeros; `4`–`5` is recommended for interactive/auto web protection), default mode (`auto` vs `interactive` button click), pass-cookie TTL, challenge TTL, and custom page title/subtitle.
- **Host Policies (`pow_policies`)**: Target specific hosts (`auth.example.com`, `*.app.example.com`), exempt paths (`/robots.txt`, `/favicon.ico`, `/.well-known/`, `/healthz`, webhook paths), exempt User-Agents, or exempt static assets. Most-specific host match wins: exact host > wildcard `*.domain` > catch-all `*`.
- **Preview**: Open **Preview Challenge** (`/pow/preview`) to inspect the rendered interstitial page and test browser solving.
- **Non-browser clients**: Automated clients not sending `Accept: text/html` on `GET` receive `429 Too Many Requests` JSON (`{"error":"challenge_required","ref":"fw-..."}`) rather than HTML.

---

## 7. Blocklists, 24h Impact Preview & Presets

### Blocklists (**Blocklists**)
- **HTTP Feeds**: Add `lines`, `csv`, `json`, or `ndjson` feeds with optional `auth_header` (`Header-Name: Value`), `min_score`, `refresh_minutes`, and `ban` or `challenge` action.
- **GeoIP & ASN Feeds**: Choose `geo_country` (e.g. `KP, IR`) or `geo_asn` (e.g. `AS14061, AS24940`). Fairway compiles matching CIDRs from the IPtoASN dataset with allowlist ranges subtracted.
- **Curated Catalog**: Click **Browse Catalog** to install vetted public feeds in one click.
- **24h Impact Preview**: Paste or select a candidate feed URL and click **Preview 24h Impact** to see which IPs and hosts from the past 24 hours of `access_logs` would match before enabling enforcement.
- **CIDR IP Lookup**: Test whether any IP is currently matched by an active decision or blocklist CIDR.

### Preset Packs & CRD YAML Editor (**Detectors**)
- **Preset Packs**: Click **Preset Packs** to install curated packs (WordPress hardening, PHP/Java exploits, AI scrapers, strict auth, SSH hardening, PoW shield) non-destructively.
- **YAML Tab**: Edit all URL rules and scenarios (or Full Config) in Kubernetes CRD format (`FairwayURLRule`, `FairwayScenario`, `FairwayRuleSet`). Click **Validate & Diff** to inspect `added` / `updated` / `removed` counts before clicking **Apply YAML**. Uncheck **Replace** to merge/upsert instead of replacing existing items.

---

## 8. Security Engines, Engine Tags & Targeted Enforcement

Manage your entire fleet of `fairway-caddy` web edges and `fairway-agent` Linux hosts under **Security Engines**:

- **Unified 2-Tab Enroll Modal**: Click **Enroll Engine** and pick either **Web Edge (`fairway-caddy`)** or **Linux Host (`fairway-agent`)** (`hybrid`, `enforcer`, or `sensor` role, `firewalld` or `nftables` backend) to get ready-to-run installation & enrollment commands. Pre-provisioned `enforcer` mode generates a one-time `sk_node_...` API key directly in the modal.
- **Engine Tags**: Assign lowercase routing tags (e.g. `web-edge`, `dmz`, `ssh-bastion`, `prod`) either at startup (`FAIRWAY_NODE_TAGS` on `fairway-caddy`, `--tag` on `fairway-agent`) or directly from each engine's row in **Security Engines**.
- **Targeted Blocklists & Decisions**: Leave **Target Tags** blank on a blocklist or decision to enforce it globally across all eligible engines, or add one or more tags (OR-matched) to restrict enforcement to specific engine groups. See [Host Agent & Enforcer Guide](agent-guide.md) for Linux host details.
