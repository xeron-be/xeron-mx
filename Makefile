BINARY  := xeronmx
CLI     := xeronmxctl
PKG     := github.com/xeron-be/xeron-mx
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X $(PKG)/internal/version.Version=$(VERSION) \
	-X $(PKG)/internal/version.Commit=$(COMMIT) \
	-X $(PKG)/internal/version.Date=$(DATE)

.PHONY: ui
ui:
	rm -rf internal/ui/dist/assets internal/ui/dist/index.html
	cd web && npm ci --no-audit --no-fund && npm run build

.PHONY: ui-test
ui-test:
	cd web && npm test

.PHONY: build
build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/$(BINARY) ./cmd/$(BINARY)
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/$(CLI) ./cmd/$(CLI)

.PHONY: test
test:
	go test ./...

.PHONY: race
race:
	CGO_ENABLED=1 go test -race ./...

.PHONY: fmt
fmt:
	gofmt -w ./cmd ./internal

.PHONY: vet
vet:
	go vet ./...

.PHONY: check
check:
	@test -z "$$(gofmt -l ./cmd ./internal)" || { echo "gofmt needed:"; gofmt -l ./cmd ./internal; exit 1; }
	go vet ./...
	CGO_ENABLED=1 go test -race ./...

.PHONY: chart
chart:
	helm lint deploy/helm/xeronmx
	helm template t deploy/helm/xeronmx >/dev/null
	helm template t deploy/helm/xeronmx --set replicaCount=3 --set cluster.enabled=true 		--set cluster.secret=aaaaaaaaaaaaaaaa --set submission.enabled=true 		--set submission.relayHost=smtp.example.com >/dev/null

.PHONY: docker
docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t $(BINARY):$(VERSION) .

.PHONY: run
run: build
	./bin/$(BINARY) -config xeronmx.yaml

.PHONY: all
all: ui build

.PHONY: clean
clean:
	rm -rf bin dist web/node_modules internal/ui/dist/assets internal/ui/dist/index.html

.PHONY: drill
drill:
	CGO_ENABLED=0 GOOS=linux go build -trimpath -o bin/xeronmx ./cmd/xeronmx
	bash test/drill/run.sh

OLD_REF ?= v1.1.0
.PHONY: drill-extra
drill-extra:
	CGO_ENABLED=0 GOOS=linux go build -trimpath -o bin/xeronmx ./cmd/xeronmx
	rm -rf bin/old-src && mkdir -p bin/old-src
	git archive $(OLD_REF) | tar -x -C bin/old-src
	cd bin/old-src && CGO_ENABLED=0 GOOS=linux go build -trimpath -o ../xeronmx-old ./cmd/xeronmx
	rm -rf bin/old-src
	bash test/drill/extra.sh
	bash test/drill/replication.sh
