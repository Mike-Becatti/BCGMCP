# syntax=docker/dockerfile:1.7
FROM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4 AS frontend
WORKDIR /src
RUN corepack enable
COPY apps/family-pwa/frontend/package.json apps/family-pwa/frontend/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY apps/family-pwa/frontend/index.html apps/family-pwa/frontend/tsconfig.json \
    apps/family-pwa/frontend/tsconfig.app.json apps/family-pwa/frontend/tsconfig.node.json \
    apps/family-pwa/frontend/vite.config.ts ./
COPY apps/family-pwa/frontend/public/ ./public/
COPY apps/family-pwa/frontend/src/ ./src/
RUN pnpm run build

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME_PWA_ENV=production \
    HOME_PWA_DATA_DIR=/data \
    HOME_PWA_STATIC_DIR=/app/static \
    OPENAI_API_KEY_FILE=/run/secrets/openai_api_key \
    HOME_MCP_PROFILE=family \
    HOME_PWA_MCP_COMMAND='["python","-m","home_mcp_server"]' \
    PYTHONPATH=/app/backend:/app

RUN groupadd --system --gid 10001 app && useradd --system --uid 10001 --gid app --home /app app
WORKDIR /app
COPY home_mcp_server/ ./home_mcp_server/
COPY apps/family-pwa/backend/pyproject.toml ./backend/pyproject.toml
COPY apps/family-pwa/backend/requirements.lock ./backend/requirements.lock
COPY apps/family-pwa/backend/family_pwa/ ./backend/family_pwa/
RUN pip install --no-cache-dir --require-hashes -r ./backend/requirements.lock
COPY --from=frontend /src/dist ./static
RUN mkdir -p /data /security /delivery /activation && \
    chown -R app:app /app /data /security /delivery /activation
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health/live', timeout=3)"
CMD ["python", "-m", "family_pwa.verified_start", "app"]
