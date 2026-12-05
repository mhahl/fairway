ARG CADDY_VERSION=2.11.9
FROM docker.io/library/caddy:${CADDY_VERSION}-builder-alpine AS builder

ARG EXTRA_PLUGINS=""
WORKDIR /src
COPY go.mod go.sum ./
COPY *.go powpage.html blockpage.html powpage.css ./

RUN set -euf; \
    set -- --output /usr/bin/caddy --with github.com/fairway/caddy=/src; \
    for p in $EXTRA_PLUGINS; do \
      set -- "$@" --with "$p"; \
    done; \
    xcaddy build "$@"

FROM docker.io/library/caddy:${CADDY_VERSION}-alpine
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
