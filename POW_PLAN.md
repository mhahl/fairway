# Fairway Proof-of-Work (Anubis-Style) Implementation Plan

> **Branch:** `feat/proof-of-work`
> **Status:** Finalized Design Specification (ready for implementation)
> **Goal:** Add a stateless, zero-external-dependency, SHA-256 Proof-of-Work (PoW) challenge layer to Fairway — inspired by [Anubis](https://github.com/TecharoHQ/anubis) — executing lock-free at the `fairway-caddy` edge and managed centrally from `fairway-central`.

---

## 1. Design Decisions Summary

| Area | Finalized Decision |
|---|---|
| **Triggering Layers** | All three: (1) Global / Per-Site PoW mode, (2) URL Rules (`action: challenge`), and (3) Behavioral Scenarios & manual Decisions (`action: challenge`). |
| **Behavioral Escalation** | Per-scenario `action` (`ban` \| `challenge`). If an IP already has an active `challenge` decision and re-triggers a challenge scenario — or floods invalid PoW submissions (`pow_failed`) — automatically escalate to a hard `ban`. |
| **Non-HTML / API Handling** | Mode-dependent: in `browser` mode, only browser/HTML requests are challenged (APIs/CLI/well-known bypass unless matched by a `challenge` rule or `challenge` decision). When a non-HTML client *is* required to solve PoW (`all` mode, `challenge` rule, or `challenge` decision), return `403` JSON `{"error": "challenge_required", "ref": "fw-..."}`. |
| **Cookie Binding** | Configurable IP binding mode (`exact` \| `subnet` (`/24` IPv4, `/56` IPv6) \| `off`, default `exact`) + always bind to `User-Agent` hash and normalized `Host`. |
| **Challenge HTTP Status** | Default `200 OK` with `Cache-Control: no-store` (matching Anubis for browser/proxy compatibility), configurable in Central (`200`, `403`, `429`). |
| **Challenge Page UX** | Match Fairway's dark card UI (`caddy/blockpage.go`) with live hash-rate/progress indicator + optional configurable title & message in Central (plain text only, HTML-escaped). |
| **Web Console UI** | Dedicated **Proof of Work** page under **Protection** in the sidebar, plus `challenge` action options in **Decisions** (manual & table badges) and **Rules & Scenarios**. |
| **Default Posture** | Global PoW mode disabled (`off`) by default on fresh installs, plus a disabled-by-default **AI Scrapers / Crawlers** `challenge` URL rule in `central/seed/defaults.yaml`. |

---

## 2. Alignment with Fairway Invariants

1. **Zero hot-path network calls:** Challenge issuance, SHA-256 verification, and `__fairway_pow` cookie validation are 100% stateless using HMAC-SHA256 with a fleet key synced into `atomic.Pointer[MatcherState]`.
2. **Fail-open resilience:** If `fairway-central` hasn't synced yet (no signing key), edge nodes fail open without blocking traffic.
3. **No request body inspection:** PoW solutions submit via `GET /.well-known/fairway/pow/pass?token=...&nonce=...&hash=...&redir=...` — zero body reading or buffering.
4. **Always exempt ACME:** `/.well-known/acme-challenge/*` and `/.well-known/fairway/pow/*` bypass PoW unconditionally.
5. **Zero external CDN deps:** Challenge HTML, CSS, and parallel Web Worker SHA-256 solver are embedded in `fairway-caddy` via `//go:embed`.
6. **Single-container Central:** Stored in `fairway.db`, distributed via existing gzipped `/api/v1/sync`, rendered in existing DaisyUI/HTMX/Alpine UI.

---

## 3. Request Lifecycle

```mermaid
sequenceDiagram
    participant C as Client / Browser
    participant E as fairway-caddy (Edge)
    participant U as Upstream App
    participant F as fairway-central

    Note over E,F: Background (15s): GET /api/v1/sync (bans, challenges, rules, PoW config + key)

    C->>E: HTTP Request
    E->>E: 1. Exempt /.well-known/acme-challenge/*
    E->>E: 2. Handle /.well-known/fairway/pow/pass (verify token + SHA-256 -> Set-Cookie + 302)
    E->>E: 3. Allowlisted IP? -> Proxy immediately
    E->>E: 4. Banned IP/CIDR? -> Block (403)
    E->>E: 5. URL Rule match? (instant_ban / block_and_count -> Block; challenge -> reqPoW)
    E->>E: 6. Active 'challenge' Decision for IP/CIDR? -> reqPoW
    E->>E: 7. Global / Per-Site PoW mode ('browser' / 'all') + bypass check -> reqPoW
    alt reqPoW && !validCookie(__fairway_pow, reqDifficulty)
        alt Dry Run
            E->>E: Log action = dry_run_pow, continue to upstream
        else HTML browser request
            E-->>C: Status (default 200) + Cache-Control: no-store + Challenge HTML/JS
            Note over C: Web Workers solve SHA-256(nonce + ":" + i) >= difficulty leading '0's
            C->>E: GET /.well-known/fairway/pow/pass?token=...&nonce=...&hash=...&redir=...
            E-->>C: 302 Found -> redir + Set-Cookie: __fairway_pow=<signed>
            C->>E: Retry original request with __fairway_pow
        else Non-HTML / API client
            E-->>C: 403 JSON {"error": "challenge_required", "ref": "fw-..."}
        end
    end
    E->>U: Proxy request
    U-->>C: Upstream response
    Note over E,F: Async batch: POST /api/v1/events (pow_issued / pow_passed / pow_failed / dry_run_pow)
```

---

## 4. Cryptographic & Protocol Specification

### 4.1 Fleet Signing Key & Rotation
- `pow_signing_key`: 32-byte random hex string auto-generated in `fairway.db` (`settings`) on startup, synced via `/api/v1/sync`.
- `pow_signing_key_prev`: previous key retained during **Graceful Rotation** (existing cookies stay valid until expiry; new challenges/cookies use the new key), or cleared on **Immediate Revoke** (forces all clients to re-solve).

### 4.2 IP Binding Helper
Given `clientIP` (`netip.Addr`) and `ip_bind_mode`:
- `exact`: `clientIP.Unmap().String()`
- `subnet`: IPv4 `/24` masked prefix (`192.0.2.0/24`), IPv6 `/56` masked prefix (`2001:db8:abcd:ef00::/56`)
- `off`: `""` (empty string; IP not bound)

`iph = hex(SHA-256(ipKey)[:8])` (or `""` when `off`), `uah = hex(SHA-256(User-Agent)[:8])`.

### 4.3 Stateless Challenge Token
- Payload JSON (base64url without padding):
  ```json
  {"n":"<16-byte random hex>","d":4,"exp":1764716000,"iph":"...","uah":"...","h":"example.com"}
  ```
- Format: `v1.<payload_b64>.<base64url(HMAC-SHA256(key, "pow-chal:" + payload_b64))>`
- Default TTL: `pow_challenge_ttl_sec = 300` (5 minutes).

### 4.4 Proof-of-Work Puzzle & Embedded Solver
- **Puzzle:** Find non-negative decimal integer `nonce` such that lowercase hex `SHA-256(n + ":" + nonce)` starts with `d` `'0'` hex characters (`1 <= d <= 8`, default `4`).
- **Client Solver (`caddy/pow_assets/solver.js`):**
  - Spawns `Math.max(1, Math.min(Math.floor((navigator.hardwareConcurrency || 2) / 2), 8))` Web Workers created from an inline Blob URL (zero extra HTTP requests).
  - Uses `crypto.subtle.digest('SHA-256', ...)` when available (`https://` or `localhost`), with a compact pure-JS SHA-256 fallback for plain `http://` LAN/demo environments.
  - Reports live hash rate & elapsed time to the UI; on completion, redirects to `/.well-known/fairway/pow/pass?token=...&nonce=...&hash=...&redir=...`.

### 4.5 Verification Endpoint (`/.well-known/fairway/pow/pass`) & Pass Cookie
- Validates:
  1. `token` HMAC against `signing_key` (or `signing_key_prev`) and `exp > now`.
  2. `iph` matches current client IP binding, `uah` matches current `User-Agent`, `h` matches normalized `r.Host`.
  3. `nonce` is a valid non-negative integer; `SHA-256(n + ":" + nonce)` equals `hash` and has `>= d` leading `'0'` hex chars.
  4. **Open-redirect protection:** `redir` must start with `/`, must NOT start with `//` or `/\`, must not contain control characters (`\r`, `\n`), and must parse with empty scheme and host; otherwise fallback to `/`.
- On failure: returns `403` (HTML or JSON) and emits `AccessEvent{Action: "pow_failed"}`.
- On success:
  - Mints `__fairway_pow` cookie: `v1.<payload_b64>.<base64url(HMAC-SHA256(key, "pow-pass:" + payload_b64))>` with `{"exp": now + ttl, "iph": ..., "uah": ..., "h": host, "d": d}`.
  - Sets `Path=/; HttpOnly; SameSite=Lax; Max-Age=<ttl>` (+ `Secure` when `r.TLS != nil` or `X-Forwarded-Proto: https`).
  - Emits `AccessEvent{Action: "pow_passed"}` and responds `302 Found` to `redir`.

---

## 5. Component Changes

### 5.1 `fairway-caddy` (Go)
- **`caddy/matcher.go`:**
  - Extend `DecisionsPayload` with `ChallengeIPs []string` and `ChallengeCIDRs []string` (compiled into `challengeIPs map[netip.Addr]struct{}` and `challengeCIDRs *bart.Lite` in `MatcherState`).
  - Add `PoWDifficulty int` to `URLRulePayload` and `CompiledURLRule`.
  - Add `PoWConfigPayload` to `SyncPayload` and `CompiledPoWConfig` to `MatcherState` (keys decoded to `[]byte`, normalized protected hosts set, bypass path prefixes, static asset toggle, title/message, status code, IP bind mode).
  - Add `IsChallenged(ip netip.Addr) bool`.
- **`caddy/pow.go` *(new)*:**
  - `issueChallengeToken()`, `verifyChallengeToken()`, `verifyPoWHash()`, `mintPassCookie()`, `verifyPassCookie()`.
  - `handlePoWPass()` for `/.well-known/fairway/pow/pass`.
  - `servePoWChallenge()` rendering embedded `challenge.html` (with HTML-escaped title/message and JSON-encoded challenge params) or `403` JSON for non-HTML clients.
  - `evaluatePoWRequirement()` combining site Caddyfile override, global mode, bypass paths/static assets, `challenge` URL rules, and `challenge` IP/CIDR decisions.
  - `sanitizeRedir()` open-redirect guard.
- **`caddy/pow_assets/` *(new, `//go:embed`)*:**
  - `challenge.html`: Dark card UI matching `caddy/blockpage.go`, live progress/hash-rate display, `<noscript>` notice, retry button.
  - `solver.js`: Parallel Web Worker SHA-256 solver + pure-JS SHA-256 fallback.
- **`caddy/plugin.go`:**
  - Add `PoWMode string` (`off` | `browser` | `all`) and `PoWDifficulty int` to `Middleware`; parse `pow` and `pow_difficulty` in `UnmarshalCaddyfile`.
  - Wire `/.well-known/fairway/pow/pass`, URL rule `challenge` action, `state.IsChallenged(clientIP)`, and global/site PoW checks into `ServeHTTP`.
  - Emit `pow_issued`, `pow_passed`, `pow_failed`, and `dry_run_pow` events.
- **`caddy/pow_test.go` *(new)*:**
  - Unit tests covering crypto round-trips, key rotation, IP binding modes (`exact`/`subnet`/`off`), UA/host mismatch, expiry, difficulty checks, open-redirect blocking, `browser` vs `all` vs non-HTML JSON 403, `challenge` decisions, `challenge` URL rules, dry-run, fail-open, and Caddyfile parsing.

### 5.2 `fairway-central` (Python / Flask / SQLite)
- **`central/fairway/db.py`:**
  - Seed default `pow_*` settings:
    - `pow_enabled`: `"false"`
    - `pow_mode`: `"browser"`
    - `pow_difficulty`: `"4"`
    - `pow_cookie_ttl_sec`: `"86400"`
    - `pow_challenge_ttl_sec`: `"300"`
    - `pow_ip_bind_mode`: `"exact"`
    - `pow_status_code`: `"200"`
    - `pow_bypass_static_assets`: `"true"`
    - `pow_bypass_paths_json`: `'["/robots.txt","/favicon.ico","/sitemap.xml","/.well-known/"]'`
    - `pow_protected_hosts_json`: `'[]'`
    - `pow_title`: `"Verifying your browser"`
    - `pow_message`: `"This site uses a brief proof-of-work check to protect against automated scraping."`
    - `pow_signing_key`: `secrets.token_hex(32)`
    - `pow_signing_key_prev`: `""`
    - `pow_failed_ban_threshold`: `"10"` (window `300`s → auto-ban PoW flooders)
  - Idempotent schema migrations (`PRAGMA table_info` check + `ALTER TABLE`):
    - `url_rules`: add `pow_difficulty INTEGER NOT NULL DEFAULT 0`
    - `scenarios`: add `action TEXT NOT NULL DEFAULT 'ban'`
- **`central/fairway/cache.py`:**
  - Query active `decisions` with `action IN ('ban', 'challenge')`; subtract allowlist from both; populate `decisions.ips`, `decisions.cidrs`, `decisions.challenge_ips`, `decisions.challenge_cidrs`.
  - Include `pow_difficulty` in `url_rules` and `action` in cached `scenarios`.
  - Include compiled `pow` config block in `body_core` so any PoW setting change or key rotation automatically updates the ETag.
- **`central/fairway/engine.py`:**
  - Skip `pow_issued` and `pow_passed` events in normal error/flood scenarios so solving a challenge never falsely triggers a ban.
  - Track `pow_failed` events per IP in a sliding window (`300`s); if an IP exceeds `pow_failed_ban_threshold`, trigger a hard `ban` (`scenario="pow_failed_flood"`).
  - For scenarios with `action == "challenge"`:
    - If the IP does **not** have an active `challenge` decision → issue a `challenge` decision (and create an alert).
    - If the IP **already** has an active `challenge` decision and re-triggers a challenge scenario → escalate to a hard `ban` decision.
- **`central/fairway/yaml_io.py` & `central/seed/defaults.yaml`:**
  - Add `"challenge"` to `VALID_RULE_ACTIONS` and support `pow_difficulty` on `url_rules`, `action` (`ban` | `challenge`) on `scenarios`, and optional top-level `pow` config in YAML import/export.
  - Add a disabled-by-default `rule_ai_scrapers` (`action: challenge`, `target: user_agent`, `match_type: contains_ci`) to `defaults.yaml`.
- **`central/fairway/ui.py` & Templates:**
  - New route `/pow` (`templates/pow.html`) + sidebar entry **Proof of Work** under **Protection** in `base.html`:
    - Live KPIs (24h `pow_issued`, `pow_passed`, `pow_failed`, pass rate).
    - Global PoW toggle, mode (`browser` / `all`), difficulty slider (`1–8` with estimated solve time), HTTP status (`200` / `403` / `429`), IP binding (`exact` / `subnet` / `off`), cookie & challenge TTLs, bypass static assets toggle, bypass paths, protected hosts, custom title & message.
    - Signing key management: **Rotate Key (Graceful)** and **Revoke All Cookies (Immediate)** actions.
  - Update **Decisions** (`decisions.html`, `decisions_table.html`) to allow creating manual `ban` or `challenge` decisions and show distinct badges (`BAN` vs `CHALLENGE`).
  - Update **Rules & Scenarios** (`rules.html`, `rules_content.html`) to support `challenge` action + optional `pow_difficulty` on URL rules, and `ban` vs `challenge` action on scenarios.
  - Update **Access Logs** (`logs_table.html`) to style `pow_issued`, `pow_passed`, `pow_failed`, and `dry_run_pow` badges cleanly.
- **`central/tests/test_pow.py` *(new)*:**
  - Pytest coverage for DB migrations, sync payload (`pow` + `challenge_ips`/`challenge_cidrs` + ETag bump), key rotation, behavioral challenge-to-ban escalation, `pow_failed` flood auto-ban, YAML round-trip, and `/pow` + Decisions + Rules UI routes.

---

## 6. Phased Execution & Verification

1. **Phase 1 — Edge PoW Engine (`caddy/`):** Implement `pow.go`, embedded assets, `matcher.go`, `plugin.go`, and `pow_test.go`. Verify with `go test -v ./...`.
2. **Phase 2 — Central Backend (`central/fairway/`):** Implement DB settings/migrations, `SyncCache`, `BehavioralEngine` escalation & `pow_failed` flood protection, and `yaml_io.py` + `defaults.yaml`. Verify with `pytest`.
3. **Phase 3 — Web Console UI (`central/fairway/ui.py` & templates):** Add `/pow` page, sidebar nav, Decisions `challenge` support, Rules & Scenarios updates, and Access Log badges. Verify with `pytest`.
4. **Phase 4 — End-to-End Smoke Test:** Run `docker compose up --build` (or local Caddy + Central), verify browser PoW solve & cookie pass, `curl` JSON 403 in `all`/rule mode, `dry_run`, key rotation, and Central telemetry.
