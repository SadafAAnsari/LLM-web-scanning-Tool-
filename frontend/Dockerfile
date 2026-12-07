# syntax=docker/dockerfile:1
# Multi-stage build: TypeScript is compiled in the builder, then only the
# static bundle and the nginx config ship in the runtime image.

FROM node:22-alpine AS builder
WORKDIR /app

# Install dependencies from the lockfile for reproducible builds.
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY tsconfig.json vite.config.ts tailwind.config.js postcss.config.js index.html ./
COPY public ./public
COPY src ./src

RUN npm run build


FROM nginx:1.31-alpine AS runtime

RUN rm -rf /usr/share/nginx/html/*

COPY nginx.conf /etc/nginx/nginx.conf
COPY --from=builder /app/dist /usr/share/nginx/html

# nginx needs to write its pid and temp files; the worker runs as the nginx user.
RUN chown -R nginx:nginx /usr/share/nginx/html /var/cache/nginx /var/log/nginx

EXPOSE 8080
HEALTHCHECK --interval=20s --timeout=5s --start-period=10s --retries=5 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1

# nginx:alpine's entrypoint reads these; the master process needs root to bind
# and then drops to the worker user declared in nginx.conf defaults.
USER root
CMD ["nginx", "-g", "daemon off;"]
