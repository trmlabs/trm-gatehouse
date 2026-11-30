FROM golang:1.26.10-alpine@sha256:9ce231b28998b32e116927c61aa5c406183061d4f3f2d61b292c88e7f6bdf7ca AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=secret,id=demo_ca \
    if [ -s /run/secrets/demo_ca ]; then cat /run/secrets/demo_ca >> /etc/ssl/certs/ca-certificates.crt; fi \
    && go mod download

FROM hashicorp/vault:1.19.4@sha256:b5f675b0bf681568cd7354c697fe4ce953024312d6d23ee7216deda60c192bad AS vault
# The fixture holds the toolchains and the module cache but no source, so CI builds and caches it once per dependency change.
FROM postgres:16-bookworm@sha256:bb3e1a57e5407e0a5280b4211980a5e537f4abd234a87014ac979849a78dd825 AS fixture
COPY --from=vault /bin/vault /usr/local/bin/vault
COPY --from=build /usr/local/go /usr/local/go
COPY --from=build --chown=postgres:postgres /go/pkg/mod /go/pkg/mod
COPY --from=build --chown=postgres:postgres /src /src
ENV PATH="/usr/local/go/bin:${PATH}" GOMODCACHE=/go/pkg/mod GOCACHE=/tmp/go-build GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local CGO_ENABLED=0
USER postgres
WORKDIR /src

# The default target stays self-contained: the fixture plus the source it verifies.
FROM fixture
USER postgres
COPY --chown=postgres:postgres main.go ./
COPY --chown=postgres:postgres cmd/ cmd/
COPY --chown=postgres:postgres internal/ internal/
COPY --chown=postgres:postgres examples/ /src/examples/
ENTRYPOINT ["bash", "/src/examples/credential-proxy/demo.sh"]
