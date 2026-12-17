FROM docker.io/library/node:26-alpine AS css-builder
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY fairway/static/input.css ./fairway/static/input.css
COPY fairway/static/sigaint-daisyui-plugin.css ./fairway/static/sigaint-daisyui-plugin.css
COPY fairway/static/yaml_editor.js ./fairway/static/yaml_editor.js
COPY fairway/static/icons.js ./fairway/static/icons.js
COPY fairway/templates ./fairway/templates
COPY fairway/ui ./fairway/ui
RUN npm run build:fonts && npm run build:css && npm run build:editor && npm run build:icons

# Pinned multi-arch OCI index (linux/amd64 + linux/arm64) for reproducible builds
FROM ghcr.io/sigaint-au/oidc-proxy-sigaint@sha256:91aabe2cdf737c7f9b9089521465165e335dc6843fc14d6ff3904930cf5dc9bd AS oauth2-proxy

FROM docker.io/library/python:3.15-slim
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY --from=oauth2-proxy /usr/bin/oauth2-proxy /usr/bin/oauth2-proxy
COPY --from=oauth2-proxy /usr/bin/sigaint-entrypoint /usr/local/bin/sigaint-entrypoint
COPY fairway ./fairway
COPY --from=css-builder /build/fairway/static/app.css ./fairway/static/app.css
COPY --from=css-builder /build/fairway/static/fonts ./fairway/static/fonts
COPY --from=css-builder /build/fairway/static/vendor/yaml-editor.min.js ./fairway/static/vendor/yaml-editor.min.js
COPY --from=css-builder /build/fairway/static/vendor/icons.min.js ./fairway/static/vendor/icons.min.js
COPY seed ./seed
COPY entrypoint.sh /app/entrypoint.sh

RUN useradd --system --uid 999 --gid 0 --home-dir /app --shell /usr/sbin/nologin fairway \
    && chmod +x /app/entrypoint.sh \
    && chgrp -R 0 /app \
    && chmod -R g=rX,o=rX /app

USER 999:0

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/readyz', timeout=3).read()"]

ENTRYPOINT ["/app/entrypoint.sh"]
