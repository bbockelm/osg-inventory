# OSG Inventory: one Go binary (cmd/osg-inventory) with the web UI (web/) embedded.
#
#   make build          bin/osg-inventory without the UI (serve answers the API only)
#   make test lint      Go tests (race) and linters
#   make dev            serve on :8080 against data/inventory.db, for `make dev-frontend`
#   make dev-frontend   next dev on :3000, proxying /api and /export to :8080
#   make build-prod     bin/osg-inventory with the UI embedded (what the image ships)
#   make e2e            build-prod, then browser tests of every page against fixture databases

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -X main.version=$(VERSION) \
           -X main.commit=$(COMMIT)

BIN ?= bin/osg-inventory

.DEFAULT_GOAL := help

.PHONY: help
help: ## List the targets
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  %-16s %s\n", $$1, $$2}'

.PHONY: build
build: ## Build bin/osg-inventory (no embedded UI; serve uses WEB_DIR if set)
	@mkdir -p $(dir $(BIN))
	go build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/osg-inventory

.PHONY: test
test: ## Run the Go tests with the race detector
	go test -race ./...

.PHONY: test-embedded
test-embedded: build-frontend ## Run the TestEmbedded_* tests against a fresh export
	bash .github/scripts/embedded-assets-tests.sh

.PHONY: lint
lint: ## gofmt, go vet and golangci-lint, then the web UI's eslint
	@test -z "$$(gofmt -l cmd internal)" || { echo "gofmt needed:"; gofmt -l cmd internal; exit 1; }
	go vet ./...
	golangci-lint run ./cmd/... ./internal/...
	cd $(FRONTEND_DIR) && npm run lint

# --- Local servers ---
#
# serve listens on :3000 by default, which `next dev` takes in development,
# so dev moves it to :8080, where web/next.config.ts forwards /api and /export.

DEV_LISTEN ?= :8080
DB_PATH    ?= data/inventory.db

.PHONY: dev
dev: ## Run osg-inventory serve on :8080 (the API for dev-frontend) against DB_PATH
	LISTEN_ADDR=$(DEV_LISTEN) DB_PATH=$(DB_PATH) go run -ldflags "$(LDFLAGS)" ./cmd/osg-inventory serve

.PHONY: dev-worker
dev-worker: ## Sync a checkout into DB_PATH, no scanning: make dev-worker REPO_PATH=~/git/tiger-osg-config
	@test -n "$(REPO_PATH)" || { echo "set REPO_PATH to a tiger-osg-config checkout"; exit 2; }
	REPO_PATH=$(REPO_PATH) INVENTORY_CONFIG=$${INVENTORY_CONFIG:-config/inventory.yaml} DB_PATH=$(DB_PATH) \
		go run -ldflags "$(LDFLAGS)" ./cmd/osg-inventory worker

# --- Frontend (Web UI) ---
#
# The Next.js app lives under web/ and is built into a static export
# (web/out). For production we copy that into internal/server/webui/dist
# and build the Go binary with -tags embed_frontend so the UI is embedded
# into the binary.

FRONTEND_DIR := web
WEBUI_DIST   := internal/server/webui/dist

.PHONY: frontend-install
frontend-install: ## Install frontend npm dependencies
	cd $(FRONTEND_DIR) && npm install

.PHONY: dev-frontend
dev-frontend: ## Run Next.js dev server (proxies /api and /export to Go on :8080)
	cd $(FRONTEND_DIR) && npm run dev

.PHONY: build-frontend
build-frontend: ## Build Next.js static export into web/out
	cd $(FRONTEND_DIR) && NODE_ENV=production npm run build

.PHONY: build-prod
build-prod: build-frontend ## Build bin/osg-inventory with the web UI embedded
	@$(MAKE) --no-print-directory build-embedded

# The second half of build-prod, for a web/out that is already built (the
# Dockerfile builds it in its own stage). rm first: cp -r into an existing
# dist nests the export at dist/out and the server finds no index.html.
# .keep goes back so the tracked placeholder does not show up as deleted.
.PHONY: build-embedded
build-embedded: ## Stage an existing web/out into the embed directory and build with -tags embed_frontend
	@test -f $(FRONTEND_DIR)/out/index.html || { echo "$(FRONTEND_DIR)/out has no export: run make build-frontend"; exit 1; }
	@echo "Staging frontend export into $(WEBUI_DIST)..."
	rm -rf $(WEBUI_DIST)
	cp -r $(FRONTEND_DIR)/out $(WEBUI_DIST)
	@touch $(WEBUI_DIST)/.keep
	@echo "Building $(BIN) with -tags embed_frontend..."
	@mkdir -p $(dir $(BIN))
	CGO_ENABLED=0 go build -tags embed_frontend -trimpath -ldflags "-s -w $(LDFLAGS)" -o $(BIN) ./cmd/osg-inventory
	@echo "Built $(BIN)"

.PHONY: clean-frontend
clean-frontend: ## Remove frontend build artifacts
	rm -rf $(FRONTEND_DIR)/out $(FRONTEND_DIR)/.next $(WEBUI_DIST)/*
	rm -rf $(FRONTEND_DIR)/e2e-shots $(FRONTEND_DIR)/test-results $(FRONTEND_DIR)/playwright-report
	@touch $(WEBUI_DIST)/.keep

# --- Browser tests ---
#
# web/e2e (Playwright, Chromium) opens every page at desktop and phone width, light and dark,
# against four servers of bin/osg-inventory: a full fixture database, one with only a GitOps
# sync, one of a multi-repository inventory, and none (503s). The fixtures are synthetic (example.org hosts) and written without
# network access. Screenshots go to web/e2e-shots. Needs `make frontend-install` first.

E2E_DATA ?= data/e2e

.PHONY: e2e-fixtures
e2e-fixtures: ## Write the browser tests' databases (full.db, bare.db, repos.db) into E2E_DATA
	@mkdir -p $(E2E_DATA)
	go run ./internal/dbtest/cmd/fixturedb -out $(E2E_DATA)/full.db
	go run ./internal/dbtest/cmd/fixturedb -out $(E2E_DATA)/bare.db -bare
	go run ./internal/dbtest/cmd/fixturedb -out $(E2E_DATA)/repos.db -repos

.PHONY: e2e
e2e: build-prod e2e-fixtures ## Browser tests of every page against the embedded UI (screenshots in web/e2e-shots)
	cd $(FRONTEND_DIR) && npx playwright install --only-shell chromium
	cd $(FRONTEND_DIR) && E2E_BIN=$(abspath $(BIN)) E2E_DATA=$(abspath $(E2E_DATA)) npx playwright test

.PHONY: clean
clean: clean-frontend ## Remove bin/ and the frontend build artifacts
	rm -rf bin
