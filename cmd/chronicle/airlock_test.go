package main

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// airlock_test.go covers the C11 flag-gated integration end to end:
// exit-code contract of -airlock-manifest mode and the guarantee that the
// default (flag off) still starts and shuts down the HTTP server cleanly.

var testBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "c11e2e")
	if err != nil {
		fmt.Fprintln(os.Stderr, "mkdirtemp:", err)
		os.Exit(1)
	}
	testBin = filepath.Join(dir, "chronicle-c11-testbin")
	build := exec.Command("go", "build", "-o", testBin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "test binary build failed: %v\n%s\n", err, out)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// setupTree builds a synthetic file tree plus a valid coreutils-format
// manifest (sha256, two-space separator) inside the tree root.
func setupTree(t *testing.T) (root, manifestPath string) {
	t.Helper()
	root = t.TempDir()
	files := map[string]string{
		"file1.txt":                   "test payload 1",
		"file2.txt":                   "test payload 2",
		filepath.Join("sub", "b.txt"): "test payload 3",
	}
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	manifestPath = filepath.Join(root, "manifest.txt")
	var sb strings.Builder
	for _, rel := range []string{"file1.txt", "file2.txt", "sub/b.txt"} {
		sum := sha256.Sum256([]byte(files[rel]))
		fmt.Fprintf(&sb, "%x  %s\n", sum, rel)
	}
	if err := os.WriteFile(manifestPath, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, manifestPath
}

func runBin(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(testBin, args...)
	var so, se strings.Builder
	cmd.Stdout = &so
	cmd.Stderr = &se
	err := cmd.Run()
	code = 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("running test binary: %v", err)
		}
		code = ee.ExitCode()
	}
	return so.String(), se.String(), code
}

func TestVerifyModeExitCodes(t *testing.T) {
	root, manifest := setupTree(t)

	// Tampered copy of the manifest: flip the first hex char of line 1.
	tampered := filepath.Join(root, "tampered.txt")
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.SplitN(string(data), "\n", 2)[0]
	parts := strings.SplitN(line, "  ", 2)
	d := []byte(parts[0])
	if d[0] == 0x61 { // a
		d[0] = 0x62 // b
	} else {
		d[0] = 0x61
	}
	parts[0] = string(d)
	rest := strings.TrimPrefix(string(data), line+"\n")
	if err := os.WriteFile(tampered, []byte(strings.Join(parts, "  ")+"\n"+rest), 0o644); err != nil {
		t.Fatal(err)
	}

	malformed := filepath.Join(root, "malformed.txt")
	if err := os.WriteFile(malformed, []byte("garbage  x.txt\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	traversal := filepath.Join(root, "traversal.txt")
	firstLine := strings.SplitN(string(data), "\n", 2)[0]
	digest := strings.SplitN(firstLine, "  ", 2)[0]
	if err := os.WriteFile(traversal, []byte(digest+"  ../escape.txt\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	emptyManifest := filepath.Join(root, "empty.txt")
	if err := os.WriteFile(emptyManifest, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	absPath := filepath.Join(root, "abspath.txt")
	if err := os.WriteFile(absPath, []byte(digest+"  /etc/hostname\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
		wantErr  string
	}{
		{"valid manifest, default root", []string{"-airlock-manifest", manifest}, 0, "verification: PASS", ""},
		{"valid manifest, explicit root", []string{"-airlock-manifest", manifest, "-airlock-root", root}, 0, "verification: PASS", ""},
		{"tampered digest fails", []string{"-airlock-manifest", tampered}, 1, "verification: FAIL", "FAIL sha256 file1.txt"},
		{"missing manifest file", []string{"-airlock-manifest", filepath.Join(root, "nope.txt")}, 1, "", "rejected"},
		{"malformed manifest", []string{"-airlock-manifest", malformed}, 1, "", "rejected"},
		{"traversal manifest", []string{"-airlock-manifest", traversal}, 1, "", "rejected"},
		{"missing root dir", []string{"-airlock-manifest", manifest, "-airlock-root", filepath.Join(root, "missing")}, 1, "", "not a directory"},
		{"empty manifest exits 1", []string{"-airlock-manifest", emptyManifest}, 1, "", "rejected"},
		{"absolute path entry exits 1", []string{"-airlock-manifest", absPath}, 1, "", "absolute path"},
		{"unknown flag exits 2", []string{"-nosuchflag"}, 2, "", ""},
		{"missing flag value exits 2", []string{"-airlock-manifest"}, 2, "", "flag needs an argument"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, code := runBin(t, tc.args...)
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, stdout, stderr)
			}
			if tc.wantOut != "" && !strings.Contains(stdout, tc.wantOut) {
				t.Fatalf("stdout missing %q: %q", tc.wantOut, stdout)
			}
			if tc.wantErr != "" && !strings.Contains(stderr, tc.wantErr) {
				t.Fatalf("stderr missing %q: %q", tc.wantErr, stderr)
			}
		})
	}
}

// TestDefaultOffServerStartsAndShutsDown proves the flag stays off by
// default: without -airlock-manifest the binary still starts the HTTP
// server, serves a request, and exits 0 on SIGTERM (pre-C11 behaviour
// preserved).
func TestDefaultOffServerStartsAndShutsDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "chronicle.db")

	cmd := exec.Command(testBin, "-addr", fmt.Sprintf("127.0.0.1:%d", port), "-db", db)
	stdoutPipe, stdoutWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderrPipe, stderrWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = stdoutWrite
	cmd.Stderr = stderrWrite
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	var outBuf, errBuf strings.Builder
	doneErr := make(chan struct{})
	_ = doneErr

	// The startup log goes through the standard logger, i.e. stderr.
	listening := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		for sc.Scan() {
			outBuf.WriteString(sc.Text() + "\n")
		}
	}()
	go func() {
		sc := bufio.NewScanner(stderrPipe)
		for sc.Scan() {
			line := sc.Text()
			errBuf.WriteString(line + "\n")
			if strings.Contains(line, "listening") {
				select {
				case listening <- line:
				default:
				}
			}
		}
		close(doneErr)
	}()

	select {
	case <-listening:
	case <-doneErr:
		t.Fatalf("server exited before listening: %s", errBuf.String())
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("timed out waiting for server startup")
	}

	// The server must answer HTTP while running (flag off => normal mode).
	client := &http.Client{Timeout: 5 * time.Second}
	var resp *http.Response
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var err error
		resp, err = client.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if resp == nil {
		_ = cmd.Process.Kill()
		t.Fatal("server did not answer HTTP")
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		_ = cmd.Process.Kill()
		t.Fatalf("server returned %d: %s", resp.StatusCode, body)
	}

	// SIGTERM => graceful shutdown, exit 0.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("server exit = %v, want 0", err)
		}
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("server did not exit after SIGTERM")
	}
	_ = stdoutWrite.Close()
	_ = stderrWrite.Close()
	<-doneErr
	if !strings.Contains(errBuf.String(), "shutting down") {
		t.Fatalf("stderr missing shutdown log: %q", errBuf.String())
	}
}
