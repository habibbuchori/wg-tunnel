# Stage 1: Build Frontend SPA
FROM docker.io/library/node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm ci || npm install
COPY web/ ./
RUN npm run build

# Stage 2: Build Static Go Binary with Embedded SPA
FROM docker.io/library/golang:1.26-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-builder /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=linux GOGC=50 GOMEMLIMIT=384MiB go build -p 1 -v -trimpath -ldflags="-s -w" -o /out/wg-panel ./cmd/wg-panel

# Stage 3: Minimal Hardened Runtime
FROM docker.io/library/alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && \
    adduser -D -u 10001 -H wgpanel && \
    mkdir -p /data && chown -R wgpanel:wgpanel /data

WORKDIR /app
COPY --from=go-builder /out/wg-panel /usr/local/bin/wg-panel
USER wgpanel

ENV WGP_LISTEN_ADDR=":8443" \
    WGP_DATA_DIR="/data" \
    WGP_BLOCK_LOCALHOST="true" \
    WGP_RELAY_BIND_IP="0.0.0.0" \
    WGP_RELAY_PORT_MIN="40000" \
    WGP_RELAY_PORT_MAX="49999"

EXPOSE 8443/tcp
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/wg-panel"]
CMD ["serve"]
