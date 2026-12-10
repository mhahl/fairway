#!/usr/bin/env bash
set -euo pipefail

GUNICORN_WORKERS="${FAIRWAY_GUNICORN_WORKERS:-2}"
GUNICORN_THREADS="${FAIRWAY_GUNICORN_THREADS:-4}"

if [ "${FAIRWAY_DEV_NO_AUTH:-false}" = "true" ]; then
  echo "[fairway-central] Starting in FAIRWAY_DEV_NO_AUTH=true mode on :5000 (workers=${GUNICORN_WORKERS}, threads=${GUNICORN_THREADS})"
  exec gunicorn \
    --no-control-socket \
    -w "$GUNICORN_WORKERS" \
    --threads "$GUNICORN_THREADS" \
    --bind 0.0.0.0:5000 \
    --access-logfile - \
    "fairway.app:create_app()"
fi

trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

# Production OIDC mode via bundled oauth2-proxy
for var in \
  FAIRWAY_PUBLIC_URL \
  FAIRWAY_OIDC_ISSUER_URL \
  FAIRWAY_OIDC_CLIENT_ID \
  FAIRWAY_OIDC_CLIENT_SECRET \
  FAIRWAY_OIDC_COOKIE_SECRET; do
  if [ -z "${!var:-}" ]; then
    echo "[fairway-central] ERROR: $var must be set in OIDC mode (or set FAIRWAY_DEV_NO_AUTH=true for local dev)" >&2
    exit 1
  fi
done

PUBLIC_URL="${FAIRWAY_PUBLIC_URL%/}"
COOKIE_SECURE="true"
if [[ "$PUBLIC_URL" == http://* ]]; then
  echo "[fairway-central] WARNING: FAIRWAY_PUBLIC_URL uses plain http://; setting cookie-secure=false" >&2
  COOKIE_SECURE="false"
fi

SESSION_STORE="${FAIRWAY_OIDC_SESSION_STORE:-cookie}"
if [ "$SESSION_STORE" = "redis" ] && [ -z "${FAIRWAY_REDIS_URL:-}" ]; then
  echo "[fairway-central] ERROR: FAIRWAY_REDIS_URL must be set when FAIRWAY_OIDC_SESSION_STORE=redis" >&2
  exit 1
fi

PROXY_PID=""
EMAILS_FILE=""
CLEANED_UP=0

cleanup() {
  if [ "$CLEANED_UP" -eq 1 ]; then
    return
  fi
  CLEANED_UP=1
  if [ -n "$PROXY_PID" ]; then
    kill -TERM "$PROXY_PID" 2>/dev/null || true
    wait "$PROXY_PID" 2>/dev/null || true
  fi
  if [ -n "${GUNICORN_PID:-}" ]; then
    kill -TERM "$GUNICORN_PID" 2>/dev/null || true
    wait "$GUNICORN_PID" 2>/dev/null || true
  fi
  if [ -n "$EMAILS_FILE" ]; then
    rm -f "$EMAILS_FILE"
  fi
}
trap cleanup TERM INT

gunicorn \
  --no-control-socket \
  -w "$GUNICORN_WORKERS" \
  --threads "$GUNICORN_THREADS" \
  --bind 127.0.0.1:5001 \
  --access-logfile - \
  "fairway.app:create_app()" &
GUNICORN_PID=$!

# Wait for Gunicorn socket before opening oauth2-proxy (up to 30s to tolerate CPU throttling)
GUNICORN_READY=false
for _ in $(seq 1 150); do
  if ! kill -0 "$GUNICORN_PID" 2>/dev/null; then
    echo "[fairway-central] ERROR: Gunicorn exited prematurely during startup" >&2
    wait "$GUNICORN_PID" || true
    exit 1
  fi
  if python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 5001), 0.5); s.close()" 2>/dev/null; then
    GUNICORN_READY=true
    break
  fi
  sleep 0.2
done

if [ "$GUNICORN_READY" != "true" ]; then
  echo "[fairway-central] ERROR: Gunicorn did not become ready on 127.0.0.1:5001" >&2
  cleanup
  exit 1
fi

# Pass OIDC secrets via environment variables so they are not exposed in /proc/<pid>/cmdline
export OAUTH2_PROXY_CLIENT_SECRET="$FAIRWAY_OIDC_CLIENT_SECRET"
export OAUTH2_PROXY_COOKIE_SECRET="$FAIRWAY_OIDC_COOKIE_SECRET"

PROXY_ARGS=(
  "--http-address=0.0.0.0:5000"
  "--upstream=http://127.0.0.1:5001"
  "--provider=oidc"
  "--oidc-issuer-url=${FAIRWAY_OIDC_ISSUER_URL}"
  "--client-id=${FAIRWAY_OIDC_CLIENT_ID}"
  "--redirect-url=${PUBLIC_URL}/oauth2/callback"
  "--cookie-secure=${COOKIE_SECURE}"
  "--skip-auth-regex=^/api/v1/"
  "--skip-auth-regex=^/healthz$"
  "--skip-auth-regex=^/readyz$"
  "--pass-user-headers=true"
  "--set-xauthrequest=true"
  "--reverse-proxy=true"
)

if [ "$SESSION_STORE" = "redis" ]; then
  export OAUTH2_PROXY_REDIS_CONNECTION_URL="$FAIRWAY_REDIS_URL"
  PROXY_ARGS+=("--session-store-type=redis")
fi

IFS=',' read -ra DOMAINS <<< "${FAIRWAY_OIDC_EMAIL_DOMAINS:-*}"
for d in "${DOMAINS[@]}"; do
  d_trim="$(trim "$d")"
  if [ -n "$d_trim" ]; then
    PROXY_ARGS+=("--email-domain=${d_trim}")
  fi
done

if [ -n "${FAIRWAY_OIDC_ALLOWED_GROUPS:-}" ]; then
  PROXY_ARGS+=("--scope=${FAIRWAY_OIDC_SCOPE:-openid email profile groups}")
  IFS=',' read -ra ALLOWED_GROUPS <<< "$FAIRWAY_OIDC_ALLOWED_GROUPS"
  for g in "${ALLOWED_GROUPS[@]}"; do
    g_trim="$(trim "$g")"
    if [ -n "$g_trim" ]; then
      PROXY_ARGS+=("--allowed-group=${g_trim}")
    fi
  done
elif [ -n "${FAIRWAY_OIDC_SCOPE:-}" ]; then
  PROXY_ARGS+=("--scope=${FAIRWAY_OIDC_SCOPE}")
fi

if [ -n "${FAIRWAY_OIDC_ALLOWED_EMAILS:-}" ]; then
  EMAILS_FILE="$(umask 077 && mktemp /tmp/fairway_allowed_emails.XXXXXX)"
  chmod 600 "$EMAILS_FILE"
  IFS=',' read -ra EMAILS <<< "$FAIRWAY_OIDC_ALLOWED_EMAILS"
  for e in "${EMAILS[@]}"; do
    e_trim="$(trim "$e")"
    if [ -n "$e_trim" ]; then
      printf '%s\n' "$e_trim" >> "$EMAILS_FILE"
    fi
  done
  PROXY_ARGS+=("--authenticated-emails-file=${EMAILS_FILE}")
fi

sigaint-entrypoint "${PROXY_ARGS[@]}" &
PROXY_PID=$!

EXIT_CODE=0
wait -n "$GUNICORN_PID" "$PROXY_PID" || EXIT_CODE=$?
cleanup
exit "$EXIT_CODE"
