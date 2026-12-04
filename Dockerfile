# ---- Frontend build ----
FROM --platform=$BUILDPLATFORM node:26.13.1-alpine@sha256:6bd9ab43c0ec0190ca7b2d193906cb8b7edf6e7f4afa43ddeccd6452710bffb5 AS frontend

USER root

WORKDIR /app
COPY web/package.json web/package-lock.json ./
# Optional build-only trust for dependency registries behind a private CA.
RUN --mount=type=secret,id=npmrc --mount=type=secret,id=build_ca \
    if [ -s /run/secrets/build_ca ]; then \
      NODE_EXTRA_CA_CERTS=/run/secrets/build_ca NPM_CONFIG_USERCONFIG=/run/secrets/npmrc npm ci; \
    else NPM_CONFIG_USERCONFIG=/run/secrets/npmrc npm ci; fi
COPY web/ .
RUN npm run build
USER 65532:65532

# ---- Go build stage ----
FROM --platform=$BUILDPLATFORM golang:1.26.10-alpine@sha256:9ce231b28998b32e116927c61aa5c406183061d4f3f2d61b292c88e7f6bdf7ca AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
ARG POSTHOG_API_KEY=

WORKDIR /src
COPY go.mod go.sum ./
# Private builds supply the Go mirrors through secrets. Public exports use Go's defaults.
RUN --mount=type=secret,id=build_ca \
    --mount=type=secret,id=goproxy,env=GOPROXY \
    --mount=type=secret,id=gosumdb,env=GOSUMDB \
    if [ -s /run/secrets/build_ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/build_ca > /tmp/build-ca.pem \
      && SSL_CERT_FILE=/tmp/build-ca.pem go mod download \
      && rm /tmp/build-ca.pem; \
    else go mod download; fi
COPY . .
COPY --from=frontend /internal/server/webdist /src/internal/server/webdist
RUN --mount=type=secret,id=goproxy,env=GOPROXY \
    --mount=type=secret,id=gosumdb,env=GOSUMDB \
    mkdir -p /rootfs/usr/local/bin /rootfs/data/.agent-vault \
    && chown -R 65532:65532 /rootfs/data \
    && GOFIPS140=v1.0.0 CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w \
    -X github.com/trmlabs/trm-gatehouse/cmd.version=${VERSION} \
    -X github.com/trmlabs/trm-gatehouse/cmd.commit=${COMMIT} \
    -X github.com/trmlabs/trm-gatehouse/cmd.date=${BUILD_DATE} \
    -X github.com/trmlabs/trm-gatehouse/cmd.posthogAPIKey=${POSTHOG_API_KEY}" \
    -o /rootfs/usr/local/bin/agent-vault .

# ---- CA bundle source ----
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS certs

# ---- Runtime stage ----
FROM busybox:1.38.0@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4

COPY --from=builder /rootfs/ /
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --chmod=0755 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

ENV HOME=/data
VOLUME /data
EXPOSE 14321

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -qO- http://localhost:14321/health || exit 1

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["server", "--host", "0.0.0.0", "--port", "14321"]
USER 65532:65532
