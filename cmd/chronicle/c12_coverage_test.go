// c12_coverage_test.go raises cmd/chronicle statement coverage above the C12
// 90 percent bar by exercising the branches the E2E suite leaves open:
// checkLoopback reject/allow table, the store-open failure branch of run(),
// the airlock-verify flag branches, and the signal-driven shutdown path.
package main

import (
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestC12CoverageCheckLoopbackBranches covers every checkLoopback branch:
// loopback IPs and the literal localhost are allowed; empty host, non-
// loopback IP, non-loopback name and malformed addresses are rejected.
func TestC12CoverageCheckLoopbackBranches(t *testing.T) {
	cases := []struct {
		addr    string
		wantErr bool
	}{
		{"127.0.0.1:0", false},
		{"[::1]:0", false},
		{"localhost:8765", false},
		{":8765", true},
		{"0.0.0.0:8765", true},
		{"example.com:8765", true},
		{"not-an-addr", true},
	}
	for _, c := range cases {
		err := checkLoopback(c.addr)
		if (err != nil) != c.wantErr {
			t.Errorf("checkLoopback(%q) err=%v wantErr=%v", c.addr, err, c.wantErr)
		}
	}
}

// TestC12CoverageRunOpenFails covers the store-open failure branch of run():
// a database path inside a nonexistent directory must fail closed with 1.
func TestC12CoverageRunOpenFails(t *testing.T) {
	code := run([]string{"-db", filepath.Join(t.TempDir(), "no", "such", "dir", "c.db")})
	if code != 1 {
		t.Errorf("run() with unwritable db path = %d, want 1", code)
	}
}

// TestC12CoverageAirlockFlagBranches covers the three runAirlockVerify
// failure/setup branches: unparseable manifest, default root derivation
// from the manifest path, and a root that is a file instead of a directory.
func TestC12CoverageAirlockFlagBranches(t *testing.T) {
	// Missing manifest: ParseFile fails -> exit 1.
	if code := run([]string{"-airlock-manifest", filepath.Join(t.TempDir(), "missing.manifest")}); code != 1 {
		t.Errorf("missing manifest = %d, want 1", code)
	}
	// Valid manifest without -airlock-root: root defaults to the manifest
	// directory and verification passes -> exit 0.
	root, manifest := setupTree(t)
	if code := run([]string{"-airlock-manifest", manifest}); code != 0 {
		t.Errorf("default root = %d, want 0", code)
	}
	// Root pointing at a file, not a directory -> exit 1.
	if code := run([]string{"-airlock-manifest", manifest, "-airlock-root", filepath.Join(root, "file1.txt")}); code != 1 {
		t.Errorf("file as root = %d, want 1", code)
	}
}

// TestC12CoverageRunSignalShutdown covers the signal-driven shutdown path:
// one SIGTERM to the test process cancels the NotifyContext inside run(),
// the server shuts down gracefully and run() returns 0.
func TestC12CoverageRunSignalShutdown(t *testing.T) {
	// Pre-register a SIGTERM catcher so the signal can never reach the
	// process default disposition, even if it races the registration inside
	// run(). signal.Stop in defer restores the default afterwards.
	guard := make(chan os.Signal, 16)
	signal.Notify(guard, syscall.SIGTERM)
	defer signal.Stop(guard)

	buf := &logBuf{}
	old := log.Writer()
	log.SetOutput(buf)
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"-addr", freeAddr(t), "-db", filepath.Join(t.TempDir(), "signal.db")})
	}()

	base := waitListening(t, buf)
	log.SetOutput(old)
	if base == "" {
		t.Fatal("server never started")
	}

	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("run() after SIGTERM = %d, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run() did not return after SIGTERM")
	}

	// The guard must have observed the signal: proves the shutdown path ran
	// via context cancellation, not via the default disposition.
	select {
	case <-guard:
	default:
		t.Error("guard channel did not observe SIGTERM")
	}
}
