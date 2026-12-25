package airlockadapter

import (
	"errors"
	"strings"
	"testing"
)

func validDigestHex(algo Algorithm) string {
	if algo == AlgorithmSHA512 {
		return strings.Repeat("ab", 64) // 128 hex chars
	}
	return strings.Repeat("cd", 32) // 64 hex chars
}

func TestParseLineAcceptsValid(t *testing.T) {
	d64 := validDigestHex(AlgorithmSHA256)
	d128 := validDigestHex(AlgorithmSHA512)
	cases := []struct {
		name     string
		line     string
		wantPath string
		wantAlgo Algorithm
	}{
		{"two-space sha256", d64 + "  docs/file.txt", "docs/file.txt", AlgorithmSHA256},
		{"two-space sha512", d128 + "  docs/file.txt", "docs/file.txt", AlgorithmSHA512},
		{"single space", d64 + " docs/file.txt", "docs/file.txt", AlgorithmSHA256},
		{"tab separator", d64 + "\tdocs/file.txt", "docs/file.txt", AlgorithmSHA256},
		{"binary marker", d64 + " *docs/file.txt", "docs/file.txt", AlgorithmSHA256},
		{"path with spaces", d64 + "  my docs/file name.txt", "my docs/file name.txt", AlgorithmSHA256},
		{"absolute posix path", d64 + "  /home/analyst/file.txt", "/home/analyst/file.txt", AlgorithmSHA256},
		{"nested path", d64 + "  a/b/c.txt", "a/b/c.txt", AlgorithmSHA256},
		{"deep path", d64 + "  a/b/c/d/e/f.txt", "a/b/c/d/e/f.txt", AlgorithmSHA256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, err := parseLine(tc.line)
			if err != nil {
				t.Fatalf("parseLine(%q) unexpected error: %v", tc.line, err)
			}
			if e.Path != tc.wantPath {
				t.Errorf("path = %q, want %q", e.Path, tc.wantPath)
			}
			if e.Algorithm != tc.wantAlgo {
				t.Errorf("algorithm = %q, want %q", e.Algorithm, tc.wantAlgo)
			}
			if e.Digest != strings.ToLower(e.Digest) {
				t.Errorf("digest is not lowercase: %q", e.Digest)
			}
		})
	}
}

func TestParseLineRejectsHostile(t *testing.T) {
	d64 := validDigestHex(AlgorithmSHA256)
	cases := []struct {
		name       string
		line       string
		wantReason string
	}{
		{"empty line", "", "missing path"},
		{"whitespace only", "   ", "invalid digest"},
		{"digest only", d64, "missing path"},
		{"short digest", strings.Repeat("ab", 31) + "  f.txt", "invalid digest"},
		{"digest 63+1", strings.Repeat("ab", 32) + "a  f.txt", "invalid digest"},
		{"digest 127", strings.Repeat("ab", 63) + "a  f.txt", "invalid digest"},
		{"non-hex digest", strings.Repeat("ab", 31) + "g  f.txt", "invalid digest"},
		{"uppercase digest", strings.ToUpper(d64) + "  f.txt", "invalid digest"},
		{"garbage digest", "not-a-digest-at-all  f.txt", "invalid digest"},
		{"parent traversal", d64 + "  ../escape.txt", "parent traversal"},
		{"trailing dotdot", d64 + "  a/..", "not a canonical path"},
		{"nested traversal", d64 + "  a/../b.txt", "not a canonical path"},
		{"double slash", d64 + "  a//b.txt", "not a canonical path"},
		{"dot component", d64 + "  a/./b.txt", "not a canonical path"},
		{"dot-slash prefix", d64 + "  ./a.txt", "not a canonical path"},
		{"windows unc", d64 + "  \\\\server\\share\\f.txt", "backslashes are not supported"},
		{"control char in path", d64 + "  a\x01b.txt", "control character"},
		{"newline-ish control", d64 + "  a\x7fb.txt", "control character"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseLine(tc.line)
			if err == nil {
				t.Fatalf("parseLine(%q) accepted a hostile line", tc.line)
			}
			if !strings.Contains(err.Error(), tc.wantReason) {
				t.Errorf("error = %v, want it to contain %q", err, tc.wantReason)
			}
		})
	}
}

func TestParseAggregatesAndRejects(t *testing.T) {
	d64 := validDigestHex(AlgorithmSHA256)
	d128 := validDigestHex(AlgorithmSHA512)

	t.Run("empty input", func(t *testing.T) {
		_, err := Parse(strings.NewReader(""))
		if err == nil || !strings.Contains(err.Error(), "no entries") {
			t.Fatalf("empty input: got %v, want no-entries error", err)
		}
	})

	t.Run("blank lines only", func(t *testing.T) {
		_, err := Parse(strings.NewReader("\n\n   \n"))
		if err == nil || !strings.Contains(err.Error(), "empty line") {
			t.Fatalf("blank input: got %v, want empty-line error", err)
		}
	})

	t.Run("mixed manifest with bad lines", func(t *testing.T) {
		input := strings.Join([]string{
			d64 + "  a.txt",     // line 1: valid
			"garbage  b.txt",    // line 2: invalid digest
			d128 + "  c.txt",    // line 3: valid sha512
			d64 + "  ../escape", // line 4: traversal
			d64 + "  a.txt",     // line 5: duplicate path
		}, "\n")
		_, err := Parse(strings.NewReader(input))
		if err == nil {
			t.Fatal("hostile manifest accepted")
		}
		var pe *ParseError
		if !errors.As(err, &pe) {
			t.Fatalf("error is not *ParseError: %T", err)
		}
		if len(pe.Errors) != 3 {
			t.Fatalf("got %d entry errors, want 3: %v", len(pe.Errors), pe.Errors)
		}
		wantLines := map[int]bool{2: true, 4: true, 5: true}
		for _, e := range pe.Errors {
			if !wantLines[e.Line] {
				t.Errorf("unexpected error line %d: %v", e.Line, e.Reason)
			}
		}
	})

	t.Run("crlf tolerated", func(t *testing.T) {
		m, err := Parse(strings.NewReader(d64 + "  a.txt\r\n" + d64 + "  b.txt\r\n"))
		if err != nil {
			t.Fatalf("CRLF input rejected: %v", err)
		}
		if len(m.Entries) != 2 {
			t.Fatalf("got %d entries, want 2", len(m.Entries))
		}
	})

	t.Run("mixed algorithms in one manifest", func(t *testing.T) {
		input := d64 + "  a.txt\n" + d128 + "  b.txt\n"
		m, err := Parse(strings.NewReader(input))
		if err != nil {
			t.Fatalf("mixed manifest rejected: %v", err)
		}
		if m.Entries[0].Algorithm != AlgorithmSHA256 || m.Entries[1].Algorithm != AlgorithmSHA512 {
			t.Fatalf("algorithms = %q,%q", m.Entries[0].Algorithm, m.Entries[1].Algorithm)
		}
	})
}

func TestSortedDoesNotMutateOriginal(t *testing.T) {
	d64 := validDigestHex(AlgorithmSHA256)
	m := &Manifest{Entries: []Entry{
		{Digest: d64, Path: "z.txt", Algorithm: AlgorithmSHA256},
		{Digest: d64, Path: "a.txt", Algorithm: AlgorithmSHA256},
		{Digest: d64, Path: "m.txt", Algorithm: AlgorithmSHA256},
	}}
	sorted := m.Sorted()
	if sorted[0].Path != "a.txt" || sorted[1].Path != "m.txt" || sorted[2].Path != "z.txt" {
		t.Fatalf("Sorted order wrong: %v", sorted)
	}
	if m.Entries[0].Path != "z.txt" {
		t.Fatal("Sorted mutated the original manifest")
	}
}

// TestValidatePathRejectsWindowsForms pins the tightened policy: any
// backslash or drive-letter form is rejected at parse time (Oracle finding
// C11-R1-3), so the package doc claim is literally true.
func TestValidatePathRejectsWindowsForms(t *testing.T) {
	reject := []string{
		`\\server\share\f.txt`,
		`\server\share\f.txt`,
		`C:\Windows\x.txt`,
		`C:/x.txt`,
		`c:/x.txt`,
		`dir\file.txt`,
	}
	for _, p := range reject {
		if err := validatePath(p); err == nil {
			t.Errorf("validatePath(%q) = nil, want rejection", p)
		}
	}
	accept := []string{"file.txt", "a/b/c.txt", "/etc/hostname"}
	for _, p := range accept {
		if err := validatePath(p); err != nil {
			t.Errorf("validatePath(%q) = %v, want nil", p, err)
		}
	}
}

func TestParseCoreutilsEscapedLines(t *testing.T) {
	d64 := validDigestHex(AlgorithmSHA256)
	backslash := string([]byte{0x5c})
	escaped := func(field string) string { return backslash + d64 + "  " + field }

	// The newline escape becomes a real newline in the path: a legal Linux
	// filename character, accepted by the path policy.
	m, err := Parse(strings.NewReader(escaped("a"+backslash+"n"+"b.txt") + "\n"))
	if err != nil {
		t.Fatalf("Parse escaped newline line: %v", err)
	}
	if len(m.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(m.Entries))
	}
	if got, want := m.Entries[0].Path, "a"+string([]byte{0x0a})+"b.txt"; got != want {
		t.Fatalf("path = %q, want %q", got, want)
	}
	if m.Entries[0].Algorithm != AlgorithmSHA256 || m.Entries[0].Digest != d64 {
		t.Fatalf("entry = %+v", m.Entries[0])
	}

	// The backslash escape unescapes to a literal backslash, which the path
	// policy rejects fail-closed (decision D-C11-4).
	if _, err := Parse(strings.NewReader(escaped("c"+backslash+backslash+"d.txt") + "\n")); err == nil || !strings.Contains(err.Error(), "backslashes are not supported") {
		t.Fatalf("escaped backslash path: err = %v, want backslash policy rejection", err)
	}
	// Unknown escapes and trailing backslashes are refused.
	if _, err := Parse(strings.NewReader(escaped("a"+backslash+"q"+"b.txt") + "\n")); err == nil {
		t.Fatal("unknown escape accepted")
	}
	if _, err := Parse(strings.NewReader(escaped("ab"+backslash) + "\n")); err == nil {
		t.Fatal("trailing backslash accepted")
	}
	// Raw (unescaped) backslash paths remain rejected by policy.
	if _, err := Parse(strings.NewReader(d64 + "  dir" + backslash + "file.txt" + "\n")); err == nil || !strings.Contains(err.Error(), "backslashes are not supported") {
		t.Fatalf("raw backslash path: err = %v, want backslash policy rejection", err)
	}
}

func TestParseTrailingCRFailClosed(t *testing.T) {
	d := validDigestHex(AlgorithmSHA256)
	// A single trailing CR is the CRLF terminator: tolerated.
	m, err := Parse(strings.NewReader(d + "  ok.txt\r\n"))
	if err != nil {
		t.Fatalf("CRLF manifest should parse: %v", err)
	}
	if len(m.Entries) != 1 || m.Entries[0].Path != "ok.txt" {
		t.Fatalf("entries = %+v", m.Entries)
	}
	// Doubled trailing CR is not a line terminator: the extra CR is a control
	// character and must fail closed, not be silently stripped.
	if _, err := Parse(strings.NewReader(d + "  bad.txt\r\r\n")); err == nil {
		t.Fatal("expected parse error for doubled trailing CR, got nil")
	}
}

// TestParseErrorMessageSinglePrefix guards Oracle C11 round-2 finding C11-2:
// the aggregated ParseError message must carry the "airlock manifest:" prefix
// exactly once, not duplicated per constituent EntryError.
func TestParseErrorMessageSinglePrefix(t *testing.T) {
	d64 := strings.Repeat("a", 64)
	input := strings.Join([]string{
		d64 + "  a.txt",
		"garbage  b.txt",
		d64 + "  ../escape",
	}, "\n")
	_, err := Parse(strings.NewReader(input))
	if err == nil {
		t.Fatal("hostile manifest accepted")
	}
	if n := strings.Count(err.Error(), "airlock manifest:"); n != 1 {
		t.Fatalf("aggregate message has %d airlock-manifest prefixes, want 1: %v", n, err)
	}
}
