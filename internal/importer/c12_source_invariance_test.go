package importer

// C12 preservation milestone: importing must never mutate the source file.
// Hash invariance is proven explicitly across the import boundary (Oracle
// finding C12-6): source hash before == after, the recorded result hash
// matches the source, the source inode is not replaced, and the preserved
// original equals the source bytes.

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestC12SourceUnchangedAcrossImport(t *testing.T) {
	s := openStore(t)
	dir := t.TempDir()
	src := writeC12Fixture(t, dir, "source.jsonl",
		`{"detail":"synthetic c12","event":"login","src_ip":"198.51.100.7","ts":"2026-01-01T00:00:00Z","user":"alice"}`+"\n")
	before, err := fileSHA256(src)
	if err != nil {
		t.Fatalf("hash before: %v", err)
	}
	fiBefore, err := os.Stat(src)
	if err != nil {
		t.Fatalf("stat before: %v", err)
	}
	res, err := Import(s, src, Options{EvidenceDir: filepath.Join(dir, "evidence")})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	after, err := fileSHA256(src)
	if err != nil {
		t.Fatalf("hash after: %v", err)
	}
	if before != after {
		t.Errorf("source hash changed across import: %s -> %s", before, after)
	}
	if res.SourceSHA256 != before && res.SourceSHA256 != "sha256:"+before {
		t.Errorf("result SourceSHA256 = %q, want source hash %s", res.SourceSHA256, before)
	}
	fiAfter, err := os.Stat(src)
	if err != nil {
		t.Fatalf("stat after: %v", err)
	}
	if !os.SameFile(fiBefore, fiAfter) {
		t.Errorf("source file was replaced (inode changed)")
	}
	stored, err := os.ReadFile(res.StoredPath)
	if err != nil {
		t.Fatalf("read stored original: %v", err)
	}
	srcBytes, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read source: %v", err)
	}
	if !bytes.Equal(stored, srcBytes) {
		t.Errorf("stored original differs from source bytes")
	}
	if _, err := Import(s, src, Options{EvidenceDir: filepath.Join(dir, "evidence2")}); err != nil {
		t.Logf("second import returned err=%v (dedupe path); source must still be intact", err)
	}
	second, err := fileSHA256(src)
	if err != nil {
		t.Fatalf("hash after second import: %v", err)
	}
	if second != before {
		t.Errorf("source hash changed after second import: %s -> %s", before, second)
	}
}
