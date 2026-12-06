# syntax=docker/dockerfile:1.7
#
# One image, one binary, two commands:
#   web:    osg-inventory serve    (default CMD; UI, JSON API, export, MCP over HTTP on :3000)
#   worker: osg-inventory worker
# plus `osg-inventory mcp --db /data/inventory.db`, a read-only stdio MCP server, run on demand.
# The `test` target runs the Go tests and lints the web UI (docker compose --profile test run --rm test).
#
# The binary is static (CGO_ENABLED=0) and embeds the web UI's static export. The runtime image is
# Alpine with CA certificates and git: the kustomize library clones remote bases
# (github.com/...?ref=) by running git. No ssh, kustomize, helm, syft or crane: the worker does
# the rest with Go libraries (go-git speaks SSH to GitHub itself).
#
# It runs as uid/gid 1000, the owner of the production volume's files. HOME is /data/home, on the
# data volume, so the known_hosts file the worker writes on its first SSH contact with GitHub
# survives restarts (a changed host key is then refused rather than accepted again).
#
# Multi-arch: the build stages run on the build platform and cross-compile for TARGETARCH
# (linux/amd64, linux/arm64).
ARG GO_VERSION=1.27.3
ARG NODE_VERSION=24

# ---------- web UI: static export (next/font downloads the fonts here) ----------
FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-alpine AS web-deps
WORKDIR /web
ENV NEXT_TELEMETRY_DISABLED=1
COPY web/package.json web/package-lock.json ./
RUN npm ci

FROM web-deps AS web
COPY web/ ./
RUN npm run build

FROM web-deps AS web-lint
COPY web/ ./
RUN npm run lint && npm run typecheck && touch /web/.checked

# ---------- Go modules ----------
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS go-deps
# make runs the same build-embedded step as `make build-prod`.
RUN apk add --no-cache make
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download

# ---------- binary: `make build-prod` with the export from the web stage ----------
FROM go-deps AS build
ARG TARGETOS
ARG TARGETARCH
# Reported by the MCP server (main.version) and logged by serve with the commit.
ARG VERSION=dev
ARG COMMIT=unknown
COPY Makefile ./
COPY cmd ./cmd
COPY internal ./internal
COPY --from=web /web/out ./web/out
RUN --mount=type=cache,target=/root/.cache/go-build \
    GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
      make build-embedded VERSION="$VERSION" COMMIT="$COMMIT" BIN=/out/osg-inventory \
 && mkdir -p /out/data

# ---------- test suite (docker compose --profile test run --rm test) ----------
# Building this target vets and compiles every package, and lints, type-checks and builds the web
# UI; running it runs the Go tests, including the embed_frontend ones against that build. As uid
# 1000, so the permission tests are not skipped as root.
FROM go-deps AS test
# The checkout tests compare go-git against the git CLI when it is installed.
RUN apk add --no-cache git
COPY --from=web-lint /web/.checked /tmp/web-checked
COPY --chown=1000:1000 . .
COPY --from=web --chown=1000:1000 /web/out ./internal/server/webui/dist
ENV GOCACHE=/tmp/go-build HOME=/tmp
USER 1000:1000
RUN go vet ./... && go vet -tags embed_frontend ./... && go test -run '^$' ./... >/dev/null
# The unit tests, then the embedded-UI tests (.github/scripts/embedded-assets-tests.sh in CI).
CMD ["sh", "-c", "go test ./... && go test -count=1 -tags embed_frontend -run '^TestEmbedded_' -v ./internal/server/webui/"]

# ---------- runtime ----------
FROM alpine:3.23 AS runtime
RUN apk add --no-cache ca-certificates git tzdata
COPY --from=build /out/osg-inventory /usr/local/bin/osg-inventory
COPY config /app/config
# Named volumes inherit this ownership, so uid 1000 can write the database.
COPY --from=build --chown=1000:1000 /out/data /data
ENV HOME=/data/home \
    DB_PATH=/data/inventory.db \
    WORK_DIR=/data/work \
    AUTH_DB_PATH=/data/auth.db \
    GIT_TERMINAL_PROMPT=0
WORKDIR /data
USER 1000:1000
EXPOSE 3000
CMD ["osg-inventory", "serve"]
