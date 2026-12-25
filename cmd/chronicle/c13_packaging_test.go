package main

// c13_packaging_test.go — C13 packaging artifacts, checked STRUCTURALLY and
// fully offline. No container daemon is required (docker/podman/buildah are
// optional for development; the image build is deferred per plan.md §13). The Dockerfile
// ships as the packaging artifact; these tests pin its safety-relevant shape:
// stage order, loopback-only bind, non-root user, and the absence of the
// shell force-recursive-remove token pair that the VM safety filter blocks.

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	// Tests run with cwd = the package directory (cmd/chronicle).
	root, err := filepath.Abs(filepath.Join(".", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	return root
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return string(b)
}

func TestC13DockerfileStructure(t *testing.T) {
	dockerfile := readFile(t, filepath.Join(repoRoot(t), "Dockerfile"))

	// Stage order: builder first, runtime second.
	build := strings.Index(dockerfile, "FROM golang:1.22 AS build")
	runtime := strings.Index(dockerfile, "FROM debian:stable-slim AS runtime")
	if build < 0 {
		t.Error("Dockerfile: missing 'FROM golang:1.22 AS build'")
	}
	if runtime < 0 {
		t.Error("Dockerfile: missing 'FROM debian:stable-slim AS runtime'")
	}
	if build >= 0 && runtime >= 0 && build > runtime {
		t.Error("Dockerfile: runtime stage must come after the build stage")
	}

	// Safety filter contract: the literal force-recursive-remove token pair must
	// never appear (VM safety filter blocks it even inside comments/strings).
	if strings.Contains(dockerfile, "rm -rf") {
		t.Error("Dockerfile: contains the blocked force-recursive-remove token pair")
	}

	// Loopback-only posture (plan D-6): the app binds loopback; the container
	// must run as non-root and document the 127.0.0.1 publish contract.
	if !strings.Contains(dockerfile, "EXPOSE 8765") {
		t.Error("Dockerfile: missing EXPOSE 8765")
	}
	if !strings.Contains(dockerfile, "USER chronicle") {
		t.Error("Dockerfile: runtime stage must drop to the non-root 'chronicle' user")
	}
	if !strings.Contains(dockerfile, `-addr", "127.0.0.1:8765"`) {
		t.Error("Dockerfile: CMD must bind 127.0.0.1:8765 (loopback only)")
	}
	if !strings.Contains(dockerfile, "--network host") {
		t.Error("Dockerfile: must document the Linux local networking via --network host")
	}
	// Offline build posture.
	if !strings.Contains(dockerfile, "GOPROXY=off") {
		t.Error("Dockerfile: build stage must set GOPROXY=off")
	}
}

func TestC13Dockerignore(t *testing.T) {
	ign := readFile(t, filepath.Join(repoRoot(t), ".dockerignore"))
	for _, want := range []string{".git", "dist/", "docs/", "fixtures/", "scripts/"} {
		if !strings.Contains(ign, want) {
			t.Errorf(".dockerignore: missing exclusion %q", want)
		}
	}
}

func TestC13StandaloneArtifacts(t *testing.T) {
	root := repoRoot(t)

	// Launcher wiring: run.sh must point LD_LIBRARY_PATH at the bundled lib/
	// and exec the binary with all arguments passed through.
	runSh := readFile(t, filepath.Join(root, "packaging", "run.sh"))
	if !strings.Contains(runSh, "LD_LIBRARY_PATH=") || !strings.Contains(runSh, "$DIR/lib") {
		t.Error("packaging/run.sh: must set LD_LIBRARY_PATH to the bundled lib dir")
	}
	if !strings.Contains(runSh, `exec "$DIR/chronicle" "$@"`) {
		t.Error("packaging/run.sh: must exec the binary with pass-through args")
	}

	// Supporting docs/scripts must exist and be non-empty.
	for _, p := range []string{
		filepath.Join("packaging", "README-standalone.md"),
		filepath.Join("scripts", "package_standalone.sh"),
		filepath.Join("scripts", "standalone_smoke.sh"),
		filepath.Join("scripts", "gen_example_report.sh"),
		filepath.Join("docs", "training-guide.md"),
	} {
		abs := filepath.Join(root, p)
		fi, err := os.Stat(abs)
		if err != nil {
			t.Errorf("missing artifact %s: %v", p, err)
			continue
		}
		if fi.Size() == 0 {
			t.Errorf("artifact %s is empty", p)
		}
	}
}

func TestC13ExampleReportBundle(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "docs", "example-report")
	for _, fmtName := range []string{"html", "json", "csv", "pdf"} {
		p := filepath.Join(dir, "example-report."+fmtName)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("example report missing: %s: %v", p, err)
			continue
		}
		if len(b) == 0 {
			t.Errorf("example report %s is empty", p)
		}
	}
	// PDF magic number, cheap integrity anchor.
	if b, err := os.ReadFile(filepath.Join(dir, "example-report.pdf")); err == nil && len(b) > 5 {
		if string(b[:5]) != "%PDF-" {
			t.Error("example-report.pdf does not start with %PDF- magic")
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "GENERATION-EVIDENCE.txt")); err != nil {
		t.Errorf("missing GENERATION-EVIDENCE.txt: %v", err)
	}
}

// TestC13StandaloneBundleHashes verifies the packaged dist/ bundle when it is
// present (skipped otherwise, so the suite stays green on a clean checkout).
func TestC13StandaloneBundleHashes(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "dist", "chronicle-standalone")
	sumsPath := filepath.Join(dir, "SHA256SUMS")
	if _, err := os.Stat(sumsPath); err != nil {
		t.Skip("dist/chronicle-standalone not packaged on this host; run scripts/package_standalone.sh")
	}
	lines := strings.Split(readFile(t, sumsPath), "\n")
	checked := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			t.Fatalf("malformed SHA256SUMS line: %q", line)
		}
		want, name := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			t.Errorf("SHA256SUMS lists %s but it is missing: %v", name, err)
			continue
		}
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			t.Fatalf("hash %s: %v", name, err)
		}
		f.Close()
		got := hex.EncodeToString(h.Sum(nil))
		if got != want {
			t.Errorf("%s: sha256 mismatch: want %s got %s", name, want, got)
		}
		checked++
	}
	if checked == 0 {
		t.Error("SHA256SUMS had no entries")
	}
	// The bundled runtime library must be present alongside the binary.
	for _, name := range []string{"chronicle", "lib/libsqlite3.so.0", "run.sh"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("bundle missing %s: %v", name, err)
		}
	}
}
