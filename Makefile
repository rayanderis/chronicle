# Project Chronicle — offline build tooling (C02).
# Zero network, zero third-party modules. Go 1.22 + system libsqlite3 via cgo (plan D-1/D-3).
export GOPROXY := off
export CGO_ENABLED := 1

SQLITE_SYS ?= $(shell $(CC) -print-file-name=libsqlite3.so.0)
LINKDIR := $(CURDIR)/build/sqlitedev
export CGO_LDFLAGS := -L$(LINKDIR)

.PHONY: help fmt fmt-check vet test test-race sqlite-link build run bench

help:
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

fmt: ## gofmt all sources
	gofmt -w cmd internal

fmt-check: ## fail if gofmt would change anything
	@out=$$(gofmt -l cmd internal); if [ -n "$$out" ]; then echo "gofmt needed: $$out"; exit 1; fi

vet: sqlite-link ## go vet
	go vet ./...

test: sqlite-link ## run all tests
	go test -count=1 ./...

test-race: sqlite-link ## run tests with -race
	go test -race -count=1 ./...

sqlite-link: $(LINKDIR)/libsqlite3.so ## create local libsqlite3.so symlink (cgo needs the unversioned name)
$(LINKDIR)/libsqlite3.so:
	mkdir -p $(LINKDIR)
	test -f "$(SQLITE_SYS)"
	ln -sf $(SQLITE_SYS) $@

build: sqlite-link ## build the chronicle server binary into dist/
	go build -trimpath -ldflags "-s -w" -o dist/chronicle ./cmd/chronicle

run: build ## build and run the server on 127.0.0.1:8765
	./dist/chronicle

bench: sqlite-link ## run the C10 section-8 performance gate harness (scripts/bench_c10.sh)
	./scripts/bench_c10.sh
