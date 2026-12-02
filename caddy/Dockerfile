ARG CADDY_VERSION=2.10
FROM docker.io/library/caddy:${CADDY_VERSION}-builder-alpine AS builder

ARG EXTRA_PLUGINS=""
WORKDIR /src
COPY go.mod go.sum ./
COPY *.go ./

RUN set -eu; \
    EXTRA_ARGS=""; \
    for p in $EXTRA_PLUGINS; do EXTRA_ARGS="$EXTRA_ARGS --with $p"; done; \
    xcaddy build \
      --output /usr/bin/caddy \
      --with github.com/fairway/caddy=/src \
      $EXTRA_ARGS

FROM docker.io/library/caddy:${CADDY_VERSION}-alpine
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
