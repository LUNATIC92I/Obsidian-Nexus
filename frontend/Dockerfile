# Build the SPA, serve it with Nginx (TLS termination and API proxy are in infrastructure/nginx)
FROM node:22-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# Official nginx image (updated sooner than the unprivileged variant), run as its unprivileged user:
# port 8080, pid file and caches under /tmp and /var/cache/nginx, so the root filesystem can be read-only.
FROM nginx:1.30-alpine
RUN apk upgrade --no-cache \
    && rm -f /etc/nginx/conf.d/*.conf /docker-entrypoint.d/10-listen-on-ipv6-by-default.sh \
    && sed -i -e 's#^pid .*#pid /tmp/nginx.pid;#' -e '/^user /d' /etc/nginx/nginx.conf \
    && chown -R nginx:nginx /var/cache/nginx
COPY --from=build /src/dist /usr/share/nginx/html
COPY nginx-spa.conf /etc/nginx/conf.d/default.conf
USER nginx
EXPOSE 8080
