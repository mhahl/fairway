#!/usr/bin/env bash
set -euo pipefail

export FAIRWAY_DATA_DIR="${FAIRWAY_DATA_DIR:-/data}"
mkdir -p "$FAIRWAY_DATA_DIR"

if [ "${FAIRWAY_DEV_NO_AUTH:-false}" = "true" ]; then
  echo "[fairway-central] Starting in FAIRWAY_DEV_NO_AUTH=true mode on :5000"
  exec gunicorn -w 1 --threads 8 --bind 0.0.0.0:5000 --access-logfile - "fairway.app:create_app()"
fi

trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

# Production OIDC mode via bundled oauth2-proxy
for var in FAIRWAY_PUBLIC_URL FAIRWAY_OIDC_ISSUER_URL FAIRWAY_OIDC_CLIENT_ID FAIRWAY_OIDC_CLIENT_SECRET; do
  if [ -z "${!var:-}" ]; then
    echo "[fairway-central] ERROR: $var must be set in OIDC mode (or set FAIRWAY_DEV_NO_AUTH=true for local dev)" >&2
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
    (
      umask 077
      printf '%s' "$COOKIE_SECRET" > "$SECRET_FILE"
    )
    chmod 600 "$SECRET_FILE"
  fi
fi

PUBLIC_URL="${FAIRWAY_PUBLIC_URL%/}"
COOKIE_SECURE="true"
if [[ "$PUBLIC_URL" == http://* ]]; then
  echo "[fairway-central] WARNING: FAIRWAY_PUBLIC_URL uses plain http://; setting cookie-secure=false" >&2
  COOKIE_SECURE="false"
fi

PROXY_PID=""
EMAILS_FILE=""

cleanup() {
  if [ -n "$PROXY_PID" ]; then
    kill -TERM "$PROXY_PID" 2>/dev/null || true
  fi
  if [ -n "${GUNICORN_PID:-}" ]; then
    kill -TERM "$GUNICORN_PID" 2>/dev/null || true
  fi
  if [ -n "$PROXY_PID" ]; then
    wait "$PROXY_PID" 2>/dev/null || true
  fi
  if [ -n "${GUNICORN_PID:-}" ]; then
    wait "$GUNICORN_PID" 2>/dev/null || true
  fi
  if [ -n "$EMAILS_FILE" ]; then
    rm -f "$EMAILS_FILE"
  fi
}
trap cleanup TERM INT

gunicorn -w 1 --threads 8 --bind 127.0.0.1:5001 --access-logfile - "fairway.app:create_app()" &
GUNICORN_PID=$!

# Wait briefly for Gunicorn socket before opening oauth2-proxy
GUNICORN_READY=false
for _ in $(seq 1 30); do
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
export OAUTH2_PROXY_COOKIE_SECRET="$COOKIE_SECRET"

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
  "--pass-user-headers=true"
  "--set-xauthrequest=true"
  "--reverse-proxy=true"
)

IFS=',' read -ra DOMAINS <<< "${FAIRWAY_OIDC_EMAIL_DOMAINS:-*}"
for d in "${DOMAINS[@]}"; do
  d_trim="$(trim "$d")"
  [ -n "$d_trim" ] && PROXY_ARGS+=("--email-domain=${d_trim}")
done

if [ -n "${FAIRWAY_OIDC_ALLOWED_GROUPS:-}" ]; then
  IFS=',' read -ra GROUPS <<< "$FAIRWAY_OIDC_ALLOWED_GROUPS"
  for g in "${GROUPS[@]}"; do
    g_trim="$(trim "$g")"
    [ -n "$g_trim" ] && PROXY_ARGS+=("--allowed-group=${g_trim}")
  done
fi

if [ -n "${FAIRWAY_OIDC_ALLOWED_EMAILS:-}" ]; then
  EMAILS_FILE="$(umask 077 && mktemp /tmp/fairway_allowed_emails.XXXXXX)"
  chmod 600 "$EMAILS_FILE"
  IFS=',' read -ra EMAILS <<< "$FAIRWAY_OIDC_ALLOWED_EMAILS"
  for e in "${EMAILS[@]}"; do
    e_trim="$(trim "$e")"
    [ -n "$e_trim" ] && printf '%s\n' "$e_trim" >> "$EMAILS_FILE"
  done
  PROXY_ARGS+=("--authenticated-emails-file=${EMAILS_FILE}")
fi

oauth2-proxy "${PROXY_ARGS[@]}" &
PROXY_PID=$!

wait -n "$GUNICORN_PID" "$PROXY_PID"
EXIT_CODE=$?
cleanup
exit "$EXIT_CODE"
