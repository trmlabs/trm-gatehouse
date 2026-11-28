# ---- Frontend build ----
FROM --platform=$BUILDPLATFORM node:26.12.1-alpine@sha256:9bd229b644e391df00fb989efa732335aefc6170a05d8c163c5c8ca9870da401 AS frontend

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
RUN --mount=type=secret,id=build_ca \
    if [ -s /run/secrets/build_ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/build_ca > /tmp/build-ca.pem \
      && SSL_CERT_FILE=/tmp/build-ca.pem go mod download \
      && rm /tmp/build-ca.pem; \
    else go mod download; fi
COPY . .
COPY --from=frontend /internal/server/webdist /src/internal/server/webdist
RUN mkdir -p /rootfs/usr/local/bin /rootfs/data/.agent-vault \
    && chown -R 65532:65532 /rootfs/data \
    && GOFIPS140=v1.0.0 CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w \
    -X github.com/Infisical/agent-vault/cmd.version=${VERSION} \
    -X github.com/Infisical/agent-vault/cmd.commit=${COMMIT} \
    -X github.com/Infisical/agent-vault/cmd.date=${BUILD_DATE} \
    -X github.com/Infisical/agent-vault/cmd.posthogAPIKey=${POSTHOG_API_KEY}" \
    -o /rootfs/usr/local/bin/agent-vault .

# ---- CA bundle source ----
FROM alpine:3.24.1@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b AS certs

# ---- Runtime stage ----
FROM busybox:1.37.0@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e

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
