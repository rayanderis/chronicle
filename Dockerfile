# Linux only. Use --network host to reach the loopback listener.
# See docs/training-guide.md for the local-only setup.

FROM golang:1.22 AS build
WORKDIR /src
# Zero third-party modules: go.mod declares only the module path, so
# GOPROXY=off keeps the Go build itself offline apart from the apt packages.
COPY go.mod ./ 
COPY cmd ./cmd
COPY internal ./internal
ENV GOROOT=/usr/local/go \
    PATH=/usr/local/go/bin:$PATH \
    GOPROXY=off \
    CGO_ENABLED=1
# The hand-written cgo driver (internal/sqlite) links -lsqlite3 against the
# system library; libsqlite3-dev provides the unversioned linker name.
# apt-get clean drops the package cache without any delete command.
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libsqlite3-dev \
    && apt-get clean \
    && go build -trimpath -ldflags "-s -w" -o /out/chronicle ./cmd/chronicle

FROM debian:stable-slim AS runtime
# libsqlite3-0 provides the runtime shared object (libsqlite3.so.0) the cgo
# binary links against. The standalone package for bare hosts ships the same
# library next to the binary (scripts/package_standalone.sh, plan D-1).
RUN apt-get update \
    && apt-get install -y --no-install-recommends libsqlite3-0 \
    && apt-get clean \
    && useradd --system --create-home --home-dir /data chronicle
COPY --from=build /out/chronicle /usr/local/bin/chronicle
USER chronicle
VOLUME /data
EXPOSE 8765
ENTRYPOINT ["/usr/local/bin/chronicle"]
CMD ["-addr", "127.0.0.1:8765", "-db", "/data/chronicle.db", "-actor", "container"]
