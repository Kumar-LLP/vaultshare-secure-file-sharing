# Stage 1: Build React + Vite + TypeScript frontend
FROM node:22-alpine AS frontend-builder
WORKDIR /build
COPY frontend/package.json ./
RUN npm install --no-audit --no-fund
COPY frontend/index.html frontend/tsconfig.json frontend/vite.config.ts ./
COPY frontend/src ./src
RUN npm run build

# Stage 2: Caddy reverse proxy serving HTTPS + static SPA
FROM caddy:2.11-alpine
COPY caddy/Caddyfile /etc/caddy/Caddyfile
COPY --from=frontend-builder /build/dist /srv/frontend
EXPOSE 80 443
