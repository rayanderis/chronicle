package airlockadapter

import (
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// writeTree creates a synthetic file tree under a temp dir and returns its root.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// contentDigest computes the hex digest of content with the entry algorithm.
func contentDigest(algo Algorithm, content string) string {
	if algo == AlgorithmSHA512 {
		sum := sha512.Sum512([]byte(content))
		return fmt.Sprintf("%x", sum)
	}
	sum := sha256.Sum256([]byte(content))
	return fmt.Sprintf("%x", sum)
}

func TestVerifyOKMixedAlgorithms(t *testing.T) {
	files := map[string]string{
		"a.txt":          "test payload 1",
		"sub/b.txt":      "test payload 2",
		"sub/deep/c.bin": strings.Repeat("x", 300*1024), // > one hash buffer
	}
	root := writeTree(t, files)
	manifestPath := filepath.Join(filepath.Dir(root), "manifest.txt")
	var sb strings.Builder
	for _, e := range []Entry{
		{Digest: contentDigest(AlgorithmSHA256, files["a.txt"]), Path: "a.txt", Algorithm: AlgorithmSHA256},
		{Digest: contentDigest(AlgorithmSHA512, files["sub/b.txt"]), Path: "sub/b.txt", Algorithm: AlgorithmSHA512},
		{Digest: contentDigest(AlgorithmSHA256, files["sub/deep/c.bin"]), Path: "sub/deep/c.bin", Algorithm: AlgorithmSHA256},
	} {
		fmt.Fprintf(&sb, "%s  %s\n", e.Digest, e.Path)
	}
	if err := os.WriteFile(manifestPath, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := ParseFile(manifestPath)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	rep := Verify(root, m)
	if !rep.OK() {
		t.Fatalf("verify failed: %+v", rep.Failures())
	}
	if counts := rep.Counts(); counts[StatusOK] != 3 {
		t.Fatalf("counts = %v, want 3 ok", counts)
	}
}

func TestVerifyDetectsTamperAndMissing(t *testing.T) {
	root := writeTree(t, map[string]string{
		"a.txt": "alpha",
		"b.txt": "beta",
	})
	// Build a manifest struct directly (verifier must not trust the parser here).
	m := &Manifest{Entries: []Entry{
		{Digest: contentDigest(AlgorithmSHA256, "alpha"), Path: "a.txt", Algorithm: AlgorithmSHA256},
		{Digest: contentDigest(AlgorithmSHA256, "beta"), Path: "b.txt", Algorithm: AlgorithmSHA256},
		{Digest: contentDigest(AlgorithmSHA256, "gamma"), Path: "c.txt", Algorithm: AlgorithmSHA256},
	}}
	rep := Verify(root, m)
	if rep.OK() {
		t.Fatal("verify accepted a manifest with a missing file")
	}
	failures := rep.Failures()
	if len(failures) != 1 || failures[0].Entry.Path != "c.txt" || failures[0].Status != StatusMissing {
		t.Fatalf("failures = %+v, want exactly c.txt missing", failures)
	}

	// Tamper: flip one hex char of the a.txt digest.
	tampered := m.Entries[0]
	b := []byte(tampered.Digest)
	if b[0] == 'a' {
		b[0] = 'b'
	} else {
		b[0] = 'a'
	}
	tampered.Digest = string(b)
	m.Entries[0] = tampered
	rep = Verify(root, m)
	if rep.OK() {
		t.Fatal("verify accepted a tampered digest")
	}
	failures = rep.Failures()
	if len(failures) != 2 {
		t.Fatalf("failures = %+v, want tampered a.txt + missing c.txt", failures)
	}
	if failures[0].Entry.Path != "a.txt" || failures[0].Status != StatusMismatch {
		t.Fatalf("first failure = %+v, want a.txt mismatch", failures[0])
	}
}

func TestVerifyRejectsEscapingPaths(t *testing.T) {
	root := writeTree(t, map[string]string{"a.txt": "alpha"})
	// The parser rejects traversal, but Verify must defend in depth even if a
	// Manifest is constructed programmatically.
	m := &Manifest{Entries: []Entry{
		{Digest: contentDigest(AlgorithmSHA256, "alpha"), Path: "../escape.txt", Algorithm: AlgorithmSHA256},
		{Digest: contentDigest(AlgorithmSHA256, "alpha"), Path: "/etc/hostname", Algorithm: AlgorithmSHA256},
	}}
	rep := Verify(root, m)
	if rep.OK() {
		t.Fatal("verify accepted escaping paths")
	}
	for _, f := range rep.Failures() {
		if f.Status != StatusOutsideRoot {
			t.Errorf("path %q status = %v, want outside-root", f.Entry.Path, f.Status)
		}
	}
}

func TestVerifyUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: chmod 000 does not deny access")
	}
	root := writeTree(t, map[string]string{"secret.txt": "classified"})
	target := filepath.Join(root, "secret.txt")
	if err := os.Chmod(target, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(target, 0o644) })
	m := &Manifest{Entries: []Entry{
		{Digest: contentDigest(AlgorithmSHA256, "classified"), Path: "secret.txt", Algorithm: AlgorithmSHA256},
	}}
	rep := Verify(root, m)
	if rep.OK() {
		t.Fatal("verify accepted an unreadable file")
	}
	f := rep.Failures()
	if len(f) != 1 || f[0].Status != StatusUnreadable {
		t.Fatalf("failures = %+v, want secret.txt unreadable", f)
	}
}

// TestCoreutilsInterop proves bidirectional compatibility with the real GNU
// coreutils sha256sum/sha512sum binaries on this host: manifests produced by
// coreutils parse and verify cleanly, and a manifest Chronicle understands is
// accepted by coreutils -c (exit 0), while a tampered one fails (exit 1).
// The test FAILS (not skips) when neither tool is present, so the interop
// proof can never pass vacuously.
func TestCoreutilsInterop(t *testing.T) {
	haveTool := func(name string) bool { _, err := exec.LookPath(name); return err == nil }
	if !haveTool("sha256sum") && !haveTool("sha512sum") {
		t.Fatal("neither sha256sum nor sha512sum is available: interop proof would be vacuous")
	}
	files := map[string]string{
		"file1.txt": "test payload 1",
		"file2.txt": "test payload 2",
		"file3.txt": "test payload 3",
	}
	root := writeTree(t, files)

	// 1. coreutils -> Chronicle: sha256sum output parses and verifies.
	for _, tool := range []string{"sha256sum", "sha512sum"} {
		if !haveTool(tool) {
			continue
		}
		var cmd *exec.Cmd
		if tool == "sha256sum" {
			cmd = exec.Command("sha256sum", "file1.txt", "file2.txt", "file3.txt")
		} else {
			cmd = exec.Command("sha512sum", "file1.txt", "file2.txt", "file3.txt")
		}
		cmd.Dir = root
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s failed: %v", tool, err)
		}
		m, err := Parse(strings.NewReader(string(out)))
		if err != nil {
			t.Fatalf("%s output failed to parse: %v", tool, err)
		}
		if len(m.Entries) != 3 {
			t.Fatalf("%s produced %d entries, want 3", tool, len(m.Entries))
		}
		rep := Verify(root, m)
		if !rep.OK() {
			t.Fatalf("%s manifest failed verification: %+v", tool, rep.Failures())
		}
	}

	// 2. Chronicle -> coreutils: a manifest Chronicle can verify is accepted
	//    by coreutils -c (exit 0), and a tampered digest makes it fail (exit 1).
	sha256Manifest := filepath.Join(root, "chronicle-sha256.txt")
	sha512Manifest := filepath.Join(root, "chronicle-sha512.txt")
	writeManifest := func(path string, algo Algorithm) {
		var b strings.Builder
		for _, name := range []string{"file1.txt", "file2.txt", "file3.txt"} {
			data, err := os.ReadFile(filepath.Join(root, name))
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%s  %s\n", contentDigest(algo, string(data)), name)
		}
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeManifest(sha256Manifest, AlgorithmSHA256)
	writeManifest(sha512Manifest, AlgorithmSHA512)
	for _, tc := range []struct {
		tool     string
		manifest string
	}{
		{"sha256sum", sha256Manifest},
		{"sha512sum", sha512Manifest},
	} {
		if !haveTool(tc.tool) {
			continue
		}
		cmd := exec.Command(tc.tool, "-c", tc.manifest)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s -c failed on a valid manifest: %v\n%s", tc.tool, err, out)
		}
		// coreutils -c prints "OK" per line for a passing manifest.
		if n := strings.Count(string(out), "OK"); n != 3 {
			t.Fatalf("%s -c reported %d OK lines, want 3: %s", tc.tool, n, out)
		}
	}

	// 3. Tampered digest must make coreutils -c fail (exit 1).
	tamperTool := "sha256sum"
	if !haveTool("sha256sum") {
		tamperTool = "sha512sum"
	}
	tampered := filepath.Join(root, "tampered-"+tamperTool+".txt")
	srcManifest := sha256Manifest
	if tamperTool == "sha512sum" {
		srcManifest = sha512Manifest
	}
	data, err := os.ReadFile(srcManifest)
	if err != nil {
		t.Fatal(err)
	}
	firstLine := strings.SplitN(string(data), "\n", 2)[0]
	// Flip the first hex character of the first digest.
	if strings.HasPrefix(firstLine, "a") {
		firstLine = "b" + firstLine[1:]
	} else {
		firstLine = "a" + firstLine[1:]
	}
	tamperedContent := firstLine + "\n" + string(data)[len(firstLine):]
	if err := os.WriteFile(tampered, []byte(tamperedContent), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(tamperTool, "-c", tampered)
	cmd.Dir = root
	runErr := cmd.Run()
	if runErr == nil {
		t.Fatal(tamperTool + " -c accepted a tampered digest")
	}
	var ee *exec.ExitError
	if !errors.As(runErr, &ee) || ee.ExitCode() != 1 {
		t.Fatalf("%s -c exit = %v, want exit 1", tamperTool, runErr)
	}
}

// TestVerifySymlinkEscape proves a symlink inside the root cannot be used to
// verify files outside the root (file symlink and directory symlink), and
// that the failure is reported as StatusOutsideRoot, not silently accepted.
func TestVerifySymlinkEscape(t *testing.T) {
	root := writeTree(t, map[string]string{"inside.txt": "inside"})
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Fatal(err)
	}
	d := contentDigest(AlgorithmSHA256, "outside")
	m := &Manifest{Entries: []Entry{
		{Digest: d, Path: "link.txt", Algorithm: AlgorithmSHA256},
		{Digest: d, Path: "linkdir/outside.txt", Algorithm: AlgorithmSHA256},
	}}
	rep := Verify(root, m)
	if rep.OK() {
		t.Fatal("symlink escape was verified as ok")
	}
	failures := rep.Failures()
	if len(failures) != 2 {
		t.Fatalf("failures = %+v, want 2 outside-root failures", failures)
	}
	for _, f := range failures {
		if f.Status != StatusOutsideRoot {
			t.Fatalf("entry %q: status = %v (%s), want StatusOutsideRoot", f.Entry.Path, f.Status, f.Detail)
		}
	}
}

// TestVerifyFifoDoesNotHang proves a FIFO inside the root fails fast with
// StatusUnreadable instead of blocking forever on open (open must not wait
// for a writer).
func TestVerifyFifoDoesNotHang(t *testing.T) {
	root := writeTree(t, map[string]string{"real.txt": "real"})
	if err := syscall.Mkfifo(filepath.Join(root, "pipe.txt"), 0o644); err != nil {
		t.Fatalf("mkfifo failed: %v", err)
	}
	done := make(chan *Report, 1)
	go func() {
		done <- Verify(root, &Manifest{Entries: []Entry{
			{Digest: contentDigest(AlgorithmSHA256, "real"), Path: "pipe.txt", Algorithm: AlgorithmSHA256},
		}})
	}()
	select {
	case rep := <-done:
		failures := rep.Failures()
		if len(failures) != 1 || failures[0].Status != StatusUnreadable {
			t.Fatalf("failures = %+v, want 1 unreadable failure for pipe.txt", failures)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Verify blocked on a FIFO instead of failing fast")
	}
}

func TestVerifyNilAndEmptyManifest(t *testing.T) {
	root := t.TempDir()
	for _, m := range []*Manifest{nil, {Entries: nil}} {
		rep := Verify(root, m)
		if rep.OK() {
			t.Fatal("empty manifest reported OK")
		}
		if len(rep.Results) != 1 || rep.Results[0].Status != StatusUnreadable || rep.Results[0].Detail != "no entries" {
			t.Fatalf("results = %+v, want one no-entries unreadable result", rep.Results)
		}
	}
}

func TestVerifyRevalidatesProgrammaticPaths(t *testing.T) {
	root := writeTree(t, map[string]string{"a.txt": "alpha"})
	d := contentDigest(AlgorithmSHA256, "alpha")
	backslash := string([]byte{0x5c})
	m := &Manifest{Entries: []Entry{
		{Digest: d, Path: "a/../a.txt", Algorithm: AlgorithmSHA256},
		{Digest: d, Path: "dir" + backslash + "file.txt", Algorithm: AlgorithmSHA256},
		{Digest: d, Path: "./a.txt", Algorithm: AlgorithmSHA256},
	}}
	rep := Verify(root, m)
	if rep.OK() {
		t.Fatal("non-canonical/unsafe programmatic paths reported OK")
	}
	failures := rep.Failures()
	if len(failures) != 3 {
		t.Fatalf("failures = %+v, want 3", failures)
	}
	for _, f := range failures {
		if f.Status != StatusOutsideRoot {
			t.Errorf("path %q status = %v, want outside-root", f.Entry.Path, f.Status)
		}
	}
}

func TestCoreutilsEscapedNewlineInterop(t *testing.T) {
	tool := ""
	for _, cand := range []string{"sha256sum", "sha512sum"} {
		if _, err := exec.LookPath(cand); err == nil {
			tool = cand
			break
		}
	}
	if tool == "" {
		t.Fatal("neither sha256sum nor sha512sum is available: interop proof would be vacuous")
	}
	root := t.TempDir()
	name := "a" + string([]byte{0x0a}) + "b.txt"
	if err := os.WriteFile(filepath.Join(root, name), []byte("payload-a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(tool, name)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("running %s: %v", tool, err)
	}
	mf := filepath.Join(root, "manifest.txt")
	if err := os.WriteFile(mf, out, 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := ParseFile(mf)
	if err != nil {
		t.Fatalf("ParseFile of coreutils escaped manifest: %v", err)
	}
	if len(m.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(m.Entries))
	}
	if m.Entries[0].Path != name {
		t.Fatalf("path = %q, want %q", m.Entries[0].Path, name)
	}
	if rep := Verify(root, m); !rep.OK() {
		t.Fatalf("Verify failed: %+v", rep.Failures())
	}
	// Coreutils checks its own escaped manifest, including the escaped name.
	cmd2 := exec.Command(tool, "-c", "manifest.txt")
	cmd2.Dir = root
	if err := cmd2.Run(); err != nil {
		t.Fatalf("%s -c failed: %v", tool, err)
	}
}
