#!/usr/bin/env bash
set -euo pipefail

export FAIRWAY_DATA_DIR="${FAIRWAY_DATA_DIR:-/data}"
mkdir -p "$FAIRWAY_DATA_DIR"

if [ "${FAIRWAY_DEV_NO_AUTH:-false}" = "true" ]; then
  echo "[fairway-central] Starting in FAIRWAY_DEV_NO_AUTH=true mode on :5000"
  exec gunicorn -w 1 --threads 8 --bind 0.0.0.0:5000 --access-logfile - "fairway.app:create_app()"
fi

# Production OIDC mode via bundled oauth2-proxy
for var in FAIRWAY_OIDC_ISSUER_URL FAIRWAY_OIDC_CLIENT_ID FAIRWAY_OIDC_CLIENT_SECRET; do
  if [ -z "${!var:-}" ]; then
    echo "[fairway-central] ERROR: $var must be set (or set FAIRWAY_DEV_NO_AUTH=true for local dev)" >&2
    exit 1
  fi
done

COOKIE_SECRET="${FAIRWAY_OIDC_COOKIE_SECRET:-}"
if [ -z "$COOKIE_SECRET" ]; then
  SECRET_FILE="$FAIRWAY_DATA_DIR/.oauth2_cookie_secret"
  if [ -f "$SECRET_FILE" ]; then
    COOKIE_SECRET="$(cat "$SECRET_FILE")"
  else
    COOKIE_SECRET="$(python3 -c 'import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')"
    printf '%s' "$COOKIE_SECRET" > "$SECRET_FILE"
    chmod 600 "$SECRET_FILE"
  fi
fi

PUBLIC_URL="${FAIRWAY_PUBLIC_URL:-http://localhost:5000}"
PUBLIC_URL="${PUBLIC_URL%/}"
COOKIE_SECURE="true"
if [[ "$PUBLIC_URL" == http://* ]]; then
  COOKIE_SECURE="false"
fi

gunicorn -w 1 --threads 8 --bind 127.0.0.1:5001 --access-logfile - "fairway.app:create_app()" &
GUNICORN_PID=$!

# Wait briefly for Gunicorn socket before opening oauth2-proxy
for _ in $(seq 1 30); do
  if python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 5001), 0.5); s.close()" 2>/dev/null; then
    break
  fi
  sleep 0.2
done

PROXY_ARGS=(
  "--http-address=0.0.0.0:5000"
  "--upstream=http://127.0.0.1:5001"
  "--provider=oidc"
  "--oidc-issuer-url=${FAIRWAY_OIDC_ISSUER_URL}"
  "--client-id=${FAIRWAY_OIDC_CLIENT_ID}"
  "--client-secret=${FAIRWAY_OIDC_CLIENT_SECRET}"
  "--redirect-url=${PUBLIC_URL}/oauth2/callback"
  "--cookie-secret=${COOKIE_SECRET}"
  "--cookie-secure=${COOKIE_SECURE}"
  "--skip-auth-regex=^/api/v1/"
  "--skip-auth-regex=^/healthz$"
  "--pass-user-headers=true"
  "--set-xauthrequest=true"
  "--reverse-proxy=true"
)

IFS=',' read -ra DOMAINS <<< "${FAIRWAY_OIDC_EMAIL_DOMAINS:-*}"
for d in "${DOMAINS[@]}"; do
  d_trim="$(echo "$d" | xargs)"
  [ -n "$d_trim" ] && PROXY_ARGS+=("--email-domain=${d_trim}")
done

if [ -n "${FAIRWAY_OIDC_ALLOWED_GROUPS:-}" ]; then
  IFS=',' read -ra GROUPS <<< "$FAIRWAY_OIDC_ALLOWED_GROUPS"
  for g in "${GROUPS[@]}"; do
    g_trim="$(echo "$g" | xargs)"
    [ -n "$g_trim" ] && PROXY_ARGS+=("--allowed-group=${g_trim}")
  done
fi

if [ -n "${FAIRWAY_OIDC_ALLOWED_EMAILS:-}" ]; then
  EMAILS_FILE="/tmp/fairway_allowed_emails.txt"
  : > "$EMAILS_FILE"
  IFS=',' read -ra EMAILS <<< "$FAIRWAY_OIDC_ALLOWED_EMAILS"
  for e in "${EMAILS[@]}"; do
    e_trim="$(echo "$e" | xargs)"
    [ -n "$e_trim" ] && echo "$e_trim" >> "$EMAILS_FILE"
  done
  PROXY_ARGS+=("--authenticated-emails-file=${EMAILS_FILE}")
fi

oauth2-proxy "${PROXY_ARGS[@]}" &
PROXY_PID=$!

cleanup() {
  kill -TERM "$PROXY_PID" "$GUNICORN_PID" 2>/dev/null || true
  wait "$PROXY_PID" "$GUNICORN_PID" 2>/dev/null || true
}
trap cleanup TERM INT

wait -n "$GUNICORN_PID" "$PROXY_PID"
EXIT_CODE=$?
cleanup
exit "$EXIT_CODE"
