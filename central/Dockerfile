FROM docker.io/library/node:22-alpine AS css-builder
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY fairway/static/input.css ./fairway/static/input.css
COPY fairway/templates ./fairway/templates
COPY fairway/ui.py ./fairway/ui.py
RUN npm run build:css

FROM quay.io/oauth2-proxy/oauth2-proxy:v7.8.1 AS oauth2-proxy

FROM docker.io/library/python:3.12-slim
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    FAIRWAY_DATA_DIR=/data \
    FAIRWAY_SEED_FILE=/app/seed/defaults.yaml

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY --from=oauth2-proxy /bin/oauth2-proxy /usr/local/bin/oauth2-proxy
COPY fairway ./fairway
COPY --from=css-builder /build/fairway/static/app.css ./fairway/static/app.css
COPY seed ./seed
COPY entrypoint.sh /app/entrypoint.sh

RUN groupadd --system fairway \
    && useradd --system --gid fairway --home-dir /app --shell /usr/sbin/nologin fairway \
    && chmod +x /app/entrypoint.sh \
    && mkdir -p /data \
    && chown -R fairway:fairway /app /data

USER fairway

EXPOSE 5000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=3).read()"]

ENTRYPOINT ["/app/entrypoint.sh"]
