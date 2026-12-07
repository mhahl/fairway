# Fairway Automation REST API Reference

Fairway exposes a full-coverage JSON/YAML REST API under `/api/v1/*` for CI/CD pipelines, Ansible/Terraform, SOAR playbooks, and custom scripts. All `/api/v1/*` routes bypass OIDC cookies and CSRF checks and authenticate exclusively with **DB-managed Bearer API tokens (`fwt_*`)**.

> Edge Caddy nodes use separate `fwk_*` keys on `/api/v1/sync` and `/api/v1/events`. Edge keys are rejected by the management API, and `fwt_*` tokens are rejected by edge wire endpoints.

---

## 1. Creating & Using API Tokens

Create tokens in **Settings → Automation API Tokens** in the Web Console. Plaintext secrets (`fwt_...`) are shown **once** on creation and stored hashed (`SHA-256`) in PostgreSQL.

Pass your token using either header:

```bash
export FAIRWAY_URL="https://fairway.example.com"
export FAIRWAY_TOKEN="fwt_your_token_here"

curl -sS -H "Authorization: Bearer $FAIRWAY_TOKEN" "$FAIRWAY_URL/api/v1/status" | jq
# or
curl -sS -H "X-API-Key: $FAIRWAY_TOKEN" "$FAIRWAY_URL/api/v1/me" | jq
```

### Scopes

| Scope | Grants |
|---|---|
| `*` (default) | Full read/write access to all Fairway components, including API token management (`tokens:admin`) |
| `read` | Read-only access to all `GET` endpoints, `/rules/test`, `/blocklists/preview`, and `/config/yaml/validate` |
| `write` | `read` plus all component `*:write` scopes (excludes `tokens:admin`) |
| `decisions:write` | Read + create/bulk/revoke active bans & challenges |
| `rules:write` | Read + CRUD on URL/header rules |
| `scenarios:write` | Read + CRUD on behavioral scenarios |
| `blocklists:write` | Read + CRUD, manual sync, and sync-all on blocklists |
| `pow:write` | Read + CRUD on Compute Challenge policies |
| `nodes:write` | Read + approve/revoke, reset counters, rotate keys, and delete nodes |
| `allowlists:write` | Read + upsert/delete allowlists & trusted proxies |
| `yaml:write` | Export, validate, and apply declarative YAML / CRDs |
| `settings:write` | Read + update non-managed settings and rebuild fleet cache |
| `tokens:admin` | List, create, revoke, and delete API tokens via `/api/v1/tokens` |

Sensitive secrets (`smtp_password`, `telegram_bot_token`, `pow_secret`, `flask_secret_key`, `enroll_token`, `Blocklist.auth_header`, `Node.api_key_hash`, `ApiToken.token_hash`) are never returned in `GET` responses.

---

## 2. OpenAPI Discovery & Pagination

- **OpenAPI 3.1 Spec:** `GET /api/v1/openapi.json`
- **Paginated Lists:** Accept `?p=1&per_page=50` (aliases `page`, `limit`, max `200`) and return:

```json
{
  "items": [],
  "pagination": {
    "page": 1,
    "per_page": 50,
    "total": 120,
    "total_pages": 3,
    "has_prev": false,
    "has_next": true
  }
}
```

High-volume endpoints (`/api/v1/logs` and `/api/v1/blocklists/entries`) use lookahead pagination (`total: null`, `has_next: true|false`).

---

## 3. Endpoints & Examples

### Status & Discovery
- `GET /api/v1/status` — version, fleet ETag, Postgres/Redis health, and object counts
- `GET /api/v1/me` — active token metadata & scopes
- `GET /api/v1/openapi.json` — OpenAPI 3.1 schema
- `GET /api/v1/overview/timeline?range=24h` — traffic & enforcement buckets (`1h`, `24h`, `7d`)

### Decisions (Bans & Challenges)
```bash
# Ban an IP for 24 hours
curl -sS -X POST "$FAIRWAY_URL/api/v1/decisions" \
  -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"target":"203.0.113.42","action":"ban","duration_sec":86400,"reason":"SOAR playbook"}'

# Check effective enforcement for an IP (allowlist + active decisions + blocklists)
curl -sS -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  "$FAIRWAY_URL/api/v1/decisions/check?ip=203.0.113.42" | jq

# Revoke by target IP/CIDR
curl -sS -X DELETE -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  "$FAIRWAY_URL/api/v1/decisions/target?target=203.0.113.42"

# Bulk extend / revoke / switch action
curl -sS -X POST "$FAIRWAY_URL/api/v1/decisions/bulk" \
  -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"op":"revoke","ids":[10,11,12]}'
```

### Alerts & Access Logs
```bash
# Query recent alerts
curl -sS -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  "$FAIRWAY_URL/api/v1/alerts?range=24h&active_only=1&per_page=25" | jq

# Query access logs by IP, host, status, or action
curl -sS -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  "$FAIRWAY_URL/api/v1/logs?action=blocked&status=403&per_page=50" | jq
```

### URL Rules & Behavioral Scenarios
```bash
# Create a URL rule (supports flat JSON or FairwayURLRule CRD fields)
curl -sS -X POST "$FAIRWAY_URL/api/v1/rules" \
  -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Block Internal Admin",
    "category": "custom",
    "target": "path",
    "match_type": "prefix",
    "patterns": ["/internal-admin"],
    "action": "instant_ban",
    "ban_duration_sec": 3600
  }'

# Toggle dry-run via PATCH
curl -sS -X PATCH "$FAIRWAY_URL/api/v1/rules/rule_block_internal_admin_a1b2" \
  -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"dry_run": true}'

# Live rule tester
curl -sS -X POST "$FAIRWAY_URL/api/v1/rules/test" \
  -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"method":"GET","host":"app.example.com","url":"/.env","ua":"curl/8.0"}'

# Behavioral scenarios CRUD: GET/POST /api/v1/scenarios, GET/PUT/PATCH/DELETE /api/v1/scenarios/<id>
```

### Blocklists, Compute Challenge (PoW), Nodes & Allowlists
```bash
# Trigger sync for all enabled blocklist feeds
curl -sS -X POST -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  "$FAIRWAY_URL/api/v1/blocklists/sync-all"

# Create a Compute Challenge policy
curl -sS -X POST "$FAIRWAY_URL/api/v1/pow/policies" \
  -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"API Challenge","difficulty":4,"mode":"auto","include_hosts":["api.example.com"]}'

# Approve all pending edge Caddy nodes
curl -sS -X POST -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  "$FAIRWAY_URL/api/v1/nodes/approve-all"

# Configure per-engine overrides (bypass URLs, ignore logs, sampling, dry-run)
curl -sS -X PUT "$FAIRWAY_URL/api/v1/nodes/<node_id>/config" \
  -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "bypass_paths": ["/healthz", "/webhooks/*"],
    "ignore_log_paths": ["/api/ping"],
    "allow_log_sample_rate": 0.25,
    "event_batch_max": 500
  }'

# Update fleet-wide Security Engine defaults
curl -sS -X PATCH "$FAIRWAY_URL/api/v1/settings" \
  -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"fleet_engine_config": {"bypass_paths": ["/healthz"], "log_static_assets": false}}'

# Add an allowlist CIDR
curl -sS -X POST "$FAIRWAY_URL/api/v1/allowlists" \
  -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"cidr":"198.51.100.0/24","kind":"allow","note":"Office egress"}'
```

### Declarative YAML / GitOps Sync
```bash
# Export current rules & scenarios YAML
curl -sS -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  "$FAIRWAY_URL/api/v1/config/yaml?scope=rules" > rules.yaml

# Dry-run validate & diff
curl -sS -X POST "$FAIRWAY_URL/api/v1/config/yaml/validate?scope=rules&replace=true" \
  -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  -H "Content-Type: application/x-yaml" \
  --data-binary @rules.yaml | jq

# Apply declaratively to PostgreSQL + fleet sync cache
curl -sS -X POST "$FAIRWAY_URL/api/v1/config/yaml/apply?scope=rules&replace=true" \
  -H "Authorization: Bearer $FAIRWAY_TOKEN" \
  -H "Content-Type: application/x-yaml" \
  --data-binary @rules.yaml | jq
```

### Settings, Cache & Tokens
- `GET /api/v1/settings`, `PATCH /api/v1/settings` (returns `409` for env/ConfigMap-managed keys)
- `POST /api/v1/cache/rebuild` — force immediate sync snapshot ETag rebuild
- `GET /api/v1/tokens`, `POST /api/v1/tokens`, `POST /api/v1/tokens/<id>/revoke`, `DELETE /api/v1/tokens/<id>` (`*` or `tokens:admin` required)
