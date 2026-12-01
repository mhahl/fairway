FROM docker.io/library/node:22-alpine AS css-builder
WORKDIR /build
COPY package.json package-lock.json* tailwind.config.js ./
RUN npm install --no-audit --no-fund
COPY sarissa/static/input.css ./sarissa/static/input.css
COPY sarissa/templates ./sarissa/templates
COPY sarissa/ui.py ./sarissa/ui.py
RUN npm run build:css

FROM quay.io/oauth2-proxy/oauth2-proxy:v7.8.1 AS oauth2-proxy

FROM docker.io/library/python:3.12-slim
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SARISSA_DATA_DIR=/data \
    SARISSA_SEED_FILE=/app/seed/defaults.yaml

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY --from=oauth2-proxy /bin/oauth2-proxy /usr/local/bin/oauth2-proxy
COPY sarissa ./sarissa
COPY --from=css-builder /build/sarissa/static/app.css ./sarissa/static/app.css
COPY seed ./seed
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh && mkdir -p /data

EXPOSE 5000
VOLUME ["/data"]
ENTRYPOINT ["/app/entrypoint.sh"]
