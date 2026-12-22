# Build static frontend bundle inside a clean Node container
FROM node:22-alpine AS builder
WORKDIR /build
COPY package.json ./
RUN npm install --no-audit --no-fund
COPY index.html tsconfig.json vite.config.ts ./
COPY src ./src
RUN npm run build

# Stage static assets for Caddy to serve (no Node runtime shipped)
FROM alpine:3.21 AS export
WORKDIR /out
COPY --from=builder /build/dist ./dist
CMD ["sh", "-c", "cp -r /out/dist/. /srv/frontend/ && echo Frontend assets exported."]
