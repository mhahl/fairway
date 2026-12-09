ARG CADDY_VERSION=2.11.9
FROM docker.io/library/caddy:${CADDY_VERSION}-builder-alpine AS builder

ARG EXTRA_PLUGINS=""
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go powpage.html blockpage.html powpage.css ./

RUN set -euf; \
    set -- --output /usr/bin/caddy --with github.com/fairway/caddy=/src; \
    for p in $EXTRA_PLUGINS; do \
      set -- "$@" --with "$p"; \
    done; \
    xcaddy build "$@"

FROM docker.io/library/caddy:${CADDY_VERSION}-alpine
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
RUN apk add --no-cache libcap \
    && setcap cap_net_bind_service=+ep /usr/bin/caddy \
    && apk del libcap

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["caddy", "version"]
