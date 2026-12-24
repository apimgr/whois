PROJECT_NAME := $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_NAME),)
PROJECT_NAME := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)\.git$$|\1|; s|.*/([^/]+)$$|\1|' || basename "$(PWD)")
endif
PROJECT_ORG := $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_ORG),)
PROJECT_ORG := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*[:/]([^/]+)/[^/]+(\.git)?$$|\1|' || basename "$(shell dirname "$(PWD)")")
endif
INTERNAL_NAME := $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(INTERNAL_NAME),)
INTERNAL_NAME := $(PROJECT_NAME)
endif

VERSION ?= $(shell v=; [ ! -r release.txt ] || v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then printf '%s' "$$v"; else git rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)
ifeq ($(strip $(VERSION)),)
VERSION := $(shell v=; [ ! -r release.txt ] || v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then printf '%s' "$$v"; else git rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)
endif
COMMIT_ID := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo N/A)
BUILD_EPOCH := $(shell date -u +%s)
BUILD_DATE := $(shell date -u -d @$(BUILD_EPOCH) +%Y-%m-%dT%H:%M:%SZ)
OFFICIAL_SITE := $(shell if [ -s site.txt ]; then cat site.txt; else printf '%s' "$(OFFICIAL_SITE)"; fi)

PROJECT_TMP_ROOT := $(if $(strip $(TMPDIR)),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR ?= $(PROJECT_TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)
BINDIR ?= $(PROJECT_TMP_DIR)/go/bin
RELDIR ?= $(PROJECT_TMP_DIR)/go/release
GO_CACHE ?= $(HOME)/go/pkg/mod
GO_BUILD ?= $(HOME)/.cache/go-build/$(PROJECT_NAME)
REGISTRY ?= ghcr.io/$(PROJECT_ORG)/$(INTERNAL_NAME)
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64
DOCKER_MEM ?= 4g
DOCKER_CPUS ?= 2
DOCKER_CPU_SHARES ?= 256
DOCKER_TIMEOUT ?= 3600
DOCKER_NETWORK ?=
INCUS_MODE ?= all
LDFLAGS := -s -w -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)'
GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name $(PROJECT_NAME)-$$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8) \
	$(if $(strip $(DOCKER_NETWORK)),--network $(DOCKER_NETWORK),) \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	-v "$(PWD)":/app -v "$(abspath $(BINDIR))":/output -v "$(GO_CACHE)":/usr/local/share/go/pkg/mod \
	-v "$(GO_BUILD)":/usr/local/share/go/cache -w /app \
	-e CGO_ENABLED=0 -e "GOFLAGS=-buildvcs=false -mod=mod" \
	-e "APIMGR_TEST_LIBSQL_URL=$(APIMGR_TEST_LIBSQL_URL)" -e "APIMGR_TEST_LIBSQL_TOKEN=$(APIMGR_TEST_LIBSQL_TOKEN)" \
	-e "APIMGR_TEST_POSTGRES_URL=$(APIMGR_TEST_POSTGRES_URL)" -e "APIMGR_TEST_MYSQL_URL=$(APIMGR_TEST_MYSQL_URL)" \
	-e "APIMGR_TEST_MSSQL_URL=$(APIMGR_TEST_MSSQL_URL)"
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest
GRAPHQL_SCHEMA_RUN ?= $(GO_DOCKER) go run ./src/tools/graphql-schema

.PHONY: build local release release-check beta docker test dev clean check-graphql-schema check-openapi-schema update-graphql-schema update-openapi-schema

build: clean check-graphql-schema check-openapi-schema
	@mkdir -p "$(BINDIR)" "$(GO_CACHE)" "$(GO_BUILD)"
	@$(GO_DOCKER) bash -c 'set -eu; go mod tidy; go mod download; \
	  go build -trimpath -ldflags "$(LDFLAGS)" -o /output/$(INTERNAL_NAME) ./src; \
	  for platform in $(PLATFORMS); do \
	    GOOS=$${platform%/*}; GOARCH=$${platform#*/}; ext=; \
	    [ "$$GOOS" = windows ] && ext=.exe || true; \
	    GOOS=$$GOOS GOARCH=$$GOARCH go build -trimpath -ldflags "$(LDFLAGS)" -o /output/$(INTERNAL_NAME)-$$GOOS-$$GOARCH$$ext ./src; \
	    if [ -d src/client ]; then GOOS=$$GOOS GOARCH=$$GOARCH go build -trimpath -ldflags "$(LDFLAGS)" -o /output/$(INTERNAL_NAME)-cli-$$GOOS-$$GOARCH$$ext ./src/client; fi; \
	  done'

local: clean check-graphql-schema check-openapi-schema
	@mkdir -p "$(BINDIR)" "$(GO_CACHE)" "$(GO_BUILD)"
	@$(GO_DOCKER) bash -c 'set -eu; go mod tidy; go mod download; \
	  go build -trimpath -ldflags "$(LDFLAGS)" -o /output/$(INTERNAL_NAME) ./src; \
	  if [ -d src/client ]; then go build -trimpath -ldflags "$(LDFLAGS)" -o /output/$(INTERNAL_NAME)-cli ./src/client; fi'

release: release-check
	@$(MAKE) build
	@mkdir -p "$(RELDIR)"
	@cp "$(BINDIR)"/$(INTERNAL_NAME)-* "$(RELDIR)/"
	@printf '%s\n' "$(VERSION)" > "$(RELDIR)/version.txt"
	@tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' --exclude='binaries' --exclude='releases' -czf "$(RELDIR)/$(INTERNAL_NAME)-$(VERSION)-source.tar.gz" .
	@cd "$(RELDIR)" && sha256sum * > sha256.txt && sha512sum * > sha512.txt
	@gh release create "v$(VERSION)" "$(RELDIR)"/* --title "$(INTERNAL_NAME) $(VERSION)" --notes "Release $(VERSION)" --latest

release-check:
	@printf '%s\n' "$(VERSION)" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$$' || { echo "ERROR: make release requires a stable X.Y.Z version in release.txt" >&2; exit 1; }

beta:
	@[ "$(shell git branch --show-current)" = main ] || { echo "beta: run it on main" >&2; exit 1; }
	@[ -z "$(shell git status --porcelain)" ] || { echo "beta: the working tree is not clean" >&2; exit 1; }
	@TAG=$$(date -u +%Y%m%d%H%M%S)-beta; git tag "$$TAG" && git push origin "refs/tags/$$TAG" && echo "Pushed $$TAG"

docker:
	@docker buildx version >/dev/null 2>&1 || { echo "docker buildx is required" >&2; exit 1; }
	@docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
	@docker buildx build --file docker/Dockerfile \
	  --build-arg VERSION="$(VERSION)" --build-arg BUILD_DATE="$(BUILD_DATE)" \
	  --build-arg BUILD_EPOCH="$(BUILD_EPOCH)" --build-arg COMMIT_ID="$(COMMIT_ID)" \
	  --build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" --tag "$(REGISTRY):$(VERSION)" \
	  --tag "$(REGISTRY):latest" --load .
	@bash tests/docker.sh --image-check "$(REGISTRY):$(VERSION)"

test: check-graphql-schema check-openapi-schema
	@mkdir -p "$(GO_CACHE)" "$(GO_BUILD)"
	@$(GO_DOCKER) bash -c 'set -eu; \
	  mkdir -p "$${TMPDIR:-/tmp}/$(PROJECT_ORG)"; COVDIR=$$(mktemp -d "$${TMPDIR:-/tmp}/$(PROJECT_ORG)/$(INTERNAL_NAME)-XXXXXX"); trap "rm -rf $$COVDIR" EXIT; export TMPDIR=$$COVDIR; \
	  go mod tidy; go mod download; \
	  go fmt ./...; \
	  go vet ./...; staticcheck ./...; govulncheck ./...; \
	  shellcheck tests/*.sh; shfmt -d -i 2 tests/*.sh; \
	  bash scripts/verify-licenses.sh; \
	  mkdir -p "$$COVDIR/data"; \
	  go test -cover ./... -args -test.gocoverdir="$$COVDIR/data"; \
	  go tool covdata textfmt -i="$$COVDIR/data" -o="$$COVDIR/coverage.out"; \
	  COVERAGE=$$(go tool cover -func=$$COVDIR/coverage.out | awk "/^total:/ {gsub(/%/, \"\", \$$NF); print \$$NF}"); \
	  awk -v coverage="$$COVERAGE" "BEGIN { exit !(coverage >= 60) }" || { echo "Coverage $$COVERAGE% is below 60%" >&2; exit 1; }; \
	  go run ./src/tools/i18n-validate src/common/i18n/locales; \
	  echo "Coverage: $$COVERAGE% (minimum 60%)"'
	@bash tests/run_tests.sh
	@if [ "$(INTEGRATION)" = "1" ]; then bash tests/incus.sh "$(INCUS_MODE)"; fi

check-graphql-schema:
	@set -eu; \
	  project_tmp_dir="$${PROJECT_TMP_DIR:-}"; owned_project_tmp=0; \
	  if [ -z "$$project_tmp_dir" ]; then \
	    mkdir -p "$${TMPDIR:-/tmp}/$(PROJECT_ORG)"; \
	    project_tmp_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/$(PROJECT_ORG)/$(INTERNAL_NAME)-XXXXXX"); \
	    owned_project_tmp=1; \
	  fi; \
	  run_id=$$(date -u +%Y%m%dT%H%M%S.%N); \
	  run_dir="$$project_tmp_dir/runs/$$run_id"; candidate_dir="$$run_dir/generated-api"; \
	  mkdir -p "$$candidate_dir"; \
	  cleanup() { rm -r -- "$$run_dir"; if [ "$$owned_project_tmp" -eq 1 ]; then rm -r -- "$$project_tmp_dir"; fi; }; \
	  trap cleanup EXIT; \
	  $(GRAPHQL_SCHEMA_RUN) > "$$candidate_dir/schema.graphql"; \
	  cmp src/graphql/schema.graphql "$$candidate_dir/schema.graphql"

check-openapi-schema:
	@$(GO_DOCKER) go run ./src/tools/openapi-schema -check

update-graphql-schema:
	@set -eu; \
	  project_tmp_dir="$${PROJECT_TMP_DIR:-}"; owned_project_tmp=0; \
	  if [ -z "$$project_tmp_dir" ]; then \
	    mkdir -p "$${TMPDIR:-/tmp}/$(PROJECT_ORG)"; \
	    project_tmp_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/$(PROJECT_ORG)/$(INTERNAL_NAME)-XXXXXX"); \
	    owned_project_tmp=1; \
	  fi; \
	  run_id=$$(date -u +%Y%m%dT%H%M%S.%N); \
	  run_dir="$$project_tmp_dir/runs/$$run_id"; candidate_dir="$$run_dir/generated-api"; \
	  mkdir -p "$$candidate_dir"; \
	  snapshot_candidate=$$(mktemp src/graphql/.schema.graphql.XXXXXX); \
	  cleanup() { \
	    if [ -e "$$snapshot_candidate" ]; then rm -- "$$snapshot_candidate"; fi; \
	    if [ -e "$$run_dir" ]; then rm -r -- "$$run_dir"; fi; \
	    if [ "$$owned_project_tmp" -eq 1 ] && [ -e "$$project_tmp_dir" ]; then rm -r -- "$$project_tmp_dir"; fi; \
	  }; \
	  trap cleanup EXIT; \
	  $(GRAPHQL_SCHEMA_RUN) > "$$candidate_dir/schema.graphql"; \
	  cp "$$candidate_dir/schema.graphql" "$$snapshot_candidate"; \
	  mv -- "$$snapshot_candidate" src/graphql/schema.graphql

update-openapi-schema:
	@set -eu; \
	  project_tmp_dir="$${PROJECT_TMP_DIR:-}"; owned_project_tmp=0; \
	  if [ -z "$$project_tmp_dir" ]; then \
	    mkdir -p "$${TMPDIR:-/tmp}/$(PROJECT_ORG)"; \
	    project_tmp_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/$(PROJECT_ORG)/$(INTERNAL_NAME)-XXXXXX"); \
	    owned_project_tmp=1; \
	  fi; \
	  run_id=$$(date -u +%Y%m%dT%H%M%S.%N); \
	  run_dir="$$project_tmp_dir/runs/$$run_id"; candidate_dir="$$run_dir/generated-api"; \
	  mkdir -p "$$candidate_dir"; \
	  snapshot_candidate=$$(mktemp src/swagger/.openapi.json.XXXXXX); \
	  cleanup() { \
	    if [ -e "$$snapshot_candidate" ]; then rm -- "$$snapshot_candidate"; fi; \
	    if [ -e "$$run_dir" ]; then rm -r -- "$$run_dir"; fi; \
	    if [ "$$owned_project_tmp" -eq 1 ] && [ -e "$$project_tmp_dir" ]; then rm -r -- "$$project_tmp_dir"; fi; \
	  }; \
	  trap cleanup EXIT; \
	  $(GO_DOCKER) go run ./src/tools/openapi-schema > "$$candidate_dir/openapi.json"; \
	  cp "$$candidate_dir/openapi.json" "$$snapshot_candidate"; \
	  mv -- "$$snapshot_candidate" src/swagger/openapi.json

dev:
	@mkdir -p "$${TMPDIR:-/tmp}/$(PROJECT_ORG)" "$(GO_CACHE)" "$(GO_BUILD)"
	@BUILD_DIR=$$(mktemp -d "$${TMPDIR:-/tmp}/$(PROJECT_ORG)/$(INTERNAL_NAME)-XXXXXX"); \
	  timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck --name $(PROJECT_NAME)-$$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8) \
	    --memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	    -v "$(PWD)":/app -v "$$BUILD_DIR":/output -v "$(GO_CACHE)":/usr/local/share/go/pkg/mod \
	    -v "$(GO_BUILD)":/usr/local/share/go/cache -w /app -e CGO_ENABLED=0 -e "GOFLAGS=-buildvcs=false -mod=mod" \
	    casjaysdev/go:latest sh -c 'go mod tidy && go mod download && go build -o /output/$(INTERNAL_NAME) ./src && if [ -d src/client ]; then go build -o /output/$(INTERNAL_NAME)-cli ./src/client; fi'; \
	  echo "Built binaries in $$BUILD_DIR; run them in Docker or Incus."

clean:
	@rm -rf -- "$(BINDIR)" "$(RELDIR)"
