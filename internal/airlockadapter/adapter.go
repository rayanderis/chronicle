// Package airlockadapter is the Chronicle read-only reader and verifier for the
// checksum-manifest format produced by the sibling Airlock project (its
// internal/manifest package). Milestone C11: optional integration WITHOUT
// modifying Airlock.

// Format (coreutils-compatible, one entry per line):
//
//	<64-char lowercase hex sha256>  <relative-path>
//	<128-char lowercase hex sha512>  <relative-path>

// The two-space separator matches GNU coreutils sha256sum/sha512sum output; a
// single space or a " *" binary marker is also accepted. The digest algorithm is
// identified unambiguously by hex length (64 -> SHA-256, 128 -> SHA-512), so a
// manifest may mix algorithms; each entry is verified against its own algorithm.
// Manifests are treated as potentially hostile input: entries with Windows-style
// paths, parent-directory traversal, non-canonical paths, control characters,
// malformed digests, duplicate paths or empty lines are rejected in full - a
// manifest with any invalid line never parses (no partial acceptance).
//
// Coreutils escaped form: when a filename contains a backslash or a newline,
// GNU coreutils prefixes the whole line with a single backslash and escapes
// those characters in the filename field (a newline becomes the two-character
// sequence backslash-n; a backslash becomes backslash-backslash). Chronicle
// accepts that form and unescapes the newline sequence - a real newline is a
// legal Linux filename character; the backslash escape is refused fail-closed
// by the path policy (validatePath rejects backslashes), so escaped-backslash
// filenames cannot enter verification.
//
// The package is deliberately self-contained: it does not import the airlock
// module and there is no go.mod replace directive, so both projects stay
// independently buildable offline (plan section 11, decision D-C11-1).
package airlockadapter

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Algorithm identifies the digest algorithm of an entry, derived from the hex
// length of the digest field (64 hex chars -> SHA-256, 128 -> SHA-512).
type Algorithm string

const (
	AlgorithmSHA256 Algorithm = "sha256"
	AlgorithmSHA512 Algorithm = "sha512"
)

// Entry is one manifest line: an expected digest and a relative path.
type Entry struct {
	Digest    string    // lowercase hex, 64 (sha256) or 128 (sha512) chars
	Path      string    // slash-separated, relative, canonical
	Algorithm Algorithm // derived from Digest length
}

// Manifest is a validated, deduplicated set of entries.
type Manifest struct {
	Entries []Entry
}

// EntryError describes why one manifest line could not be parsed. Line numbers
// are 1-based for operator-friendly diagnostics.
type EntryError struct {
	Line   int
	Reason string
}

func (e EntryError) Error() string {
	return fmt.Sprintf("airlock manifest: line %d: %s", e.Line, e.Reason)
}

// ParseError aggregates per-line parse failures. A manifest with any invalid
// line is rejected in full; partial acceptance is never permitted because a
// failed verification must never silently produce a successful assessment.
type ParseError struct {
	Errors []EntryError
}

func (p *ParseError) Error() string {
	if len(p.Errors) == 0 {
		return "airlock manifest: parse failed"
	}
	parts := make([]string, len(p.Errors))
	for i, e := range p.Errors {
		parts[i] = fmt.Sprintf("line %d: %s", e.Line, e.Reason)
	}
	return "airlock manifest: " + strings.Join(parts, "; ")
}

// Parse reads and validates a manifest from r. Any invalid line rejects the
// whole manifest; an empty input is also an error ("no entries").
func Parse(r io.Reader) (*Manifest, error) {
	scanner := bufio.NewScanner(r)
	// Guard against absurdly long lines (resource exhaustion).
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var m Manifest
	seen := make(map[string]int, 256) // path -> first line number
	var entryErrors []EntryError
	lineNo := 0

	for scanner.Scan() {
		lineNo++
		raw := scanner.Text()
		// ScanLines already strips one trailing CR (CRLF tolerance); stripping more here would mask hostile trailing-CR control characters, which must fail closed in parseLine.
		trimmed := raw
		if strings.TrimSpace(trimmed) == "" {
			entryErrors = append(entryErrors, EntryError{Line: lineNo, Reason: "empty line"})
			continue
		}
		e, err := parseLine(trimmed)
		if err != nil {
			entryErrors = append(entryErrors, EntryError{Line: lineNo, Reason: err.Error()})
			continue
		}
		if first, dup := seen[e.Path]; dup {
			entryErrors = append(entryErrors, EntryError{Line: lineNo,
				Reason: fmt.Sprintf("duplicate path %q (first seen on line %d)", e.Path, first)})
			continue
		}
		seen[e.Path] = lineNo
		m.Entries = append(m.Entries, e)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("airlock manifest: reading input: %w", err)
	}
	if len(entryErrors) > 0 {
		return nil, &ParseError{Errors: entryErrors}
	}
	if len(m.Entries) == 0 {
		return nil, &ParseError{Errors: []EntryError{{Line: 0, Reason: "no entries"}}}
	}
	return &m, nil
}

// parseLine validates one manifest line and derives its algorithm.
// Coreutils escaped form: when a filename contains a backslash or a newline,
// GNU coreutils prefixes the whole line with a single backslash and escapes
// those two characters inside the filename field (a newline becomes the
// two-character sequence backslash-n; a backslash becomes backslash-backslash).
// Chronicle detects the leading-backslash marker, strips it, and unescapes the
// field with unescapeCoreutils; the path policy in validatePath then decides
// what is safe: the newline escape yields a legal Linux filename character and
// is accepted, while the backslash escape is refused fail-closed (decision
// D-C11-4). A raw (unescaped) coreutils line always begins with a hex digest,
// so the leading backslash is an unambiguous format marker.
func parseLine(line string) (Entry, error) {
	escaped := false
	body := line
	if len(body) > 0 && body[0] == 0x5c {
		escaped = true
		body = body[1:]
	}
	// Split on the first run of two spaces (coreutils format). The remainder is
	// the path, which may itself contain spaces but must not contain control
	// characters.
	digestPart, pathPart, ok := strings.Cut(body, "  ")
	if !ok {
		// Fall back to single-space or tab separators; a leading " *" binary
		// marker (coreutils binary mode) is tolerated.
		idx := strings.IndexAny(body, " \t")
		if idx < 0 {
			return Entry{}, errors.New("malformed entry: missing path")
		}
		digestPart = body[:idx]
		pathPart = strings.TrimLeft(body[idx:], " \t")
		pathPart = strings.TrimPrefix(pathPart, "*")
	}
	if !validDigest(digestPart) {
		return Entry{}, fmt.Errorf("malformed entry: invalid digest %q", truncate(digestPart, 80))
	}
	if pathPart == "" {
		return Entry{}, errors.New("malformed entry: missing path")
	}
	for _, r := range pathPart {
		if r < 0x20 || r == 0x7f {
			return Entry{}, errors.New("malformed entry: control character in path")
		}
	}
	if escaped {
		// The control-character check above ran on the raw escaped field;
		// unescaping can only introduce a newline (0x0a) or a backslash
		// (0x5c), and validatePath applies the path policy to the result.
		unescaped, err := unescapeCoreutils(pathPart)
		pathPart = unescaped
		if err != nil {
			return Entry{}, err
		}
		if err := validatePath(pathPart); err != nil {
			return Entry{}, err
		}
	} else if err := validatePath(pathPart); err != nil {
		return Entry{}, err
	}
	algo := AlgorithmSHA256
	if len(digestPart) == 128 {
		algo = AlgorithmSHA512
	}
	return Entry{Digest: strings.ToLower(digestPart), Path: pathPart, Algorithm: algo}, nil
}

// unescapeCoreutils converts the escape sequences GNU coreutils uses in
// escaped manifest lines: the two-character sequence backslash-n becomes a
// newline (0x0a) and backslash-backslash becomes a single backslash (0x5c).
// Any other sequence after a backslash is refused. This is a pure format step;
// the path policy (validatePath) then rejects backslash-containing paths
// fail-closed, so escaped-backslash filenames cannot enter verification.
func unescapeCoreutils(s string) (string, error) {
	if !strings.ContainsRune(s, 0x5c) {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != 0x5c {
			b.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			return "", errors.New("malformed entry: trailing backslash in path")
		}
		switch s[i+1] {
		case 0x6e: // newline escape
			b.WriteByte(0x0a)
			i++
		case 0x5c: // backslash escape
			b.WriteByte(0x5c)
			i++
		default:
			return "", errors.New("malformed entry: unknown escape sequence in path")
		}
	}
	return b.String(), nil
}

// validDigest reports whether s is a lowercase-hex digest of a supported
// length. Uppercase hex is rejected deliberately: it mirrors the Airlock
// parser (checksum.DetectAlgorithm requires lowercase) so interop semantics
// match byte for byte (decision D-C11-2).
func validDigest(s string) bool {
	if len(s) != 64 && len(s) != 128 {
		return false
	}
	const hexdigits = "0123456789abcdef"
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(hexdigits, s[i]) < 0 {
			return false
		}
	}
	return true
}

// validatePath rejects Windows-style paths (any backslash or drive-letter
// form), parent traversal and non-canonical paths. Absolute POSIX paths
// are allowed by the parser (sha256sum-compatible, matching the Airlock
// parser); the verifier additionally requires them to resolve under the
// configured root (decision D-C11-4).
func validatePath(p string) error {
	if p == "" {
		return errors.New("unsafe path: empty")
	}
	if strings.ContainsRune(p, '\\') {
		return fmt.Errorf("unsafe path %q: backslashes are not supported", p)
	}
	if len(p) >= 2 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' {
		return fmt.Errorf("unsafe path %q: drive-letter paths are not supported", p)
	}
	cleaned := filepath.ToSlash(filepath.Clean(filepath.FromSlash(p)))
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") ||
		strings.HasSuffix(cleaned, "/..") || strings.Contains(cleaned, "/../") {
		return fmt.Errorf("unsafe path %q: parent traversal is not allowed", p)
	}
	// Reject non-canonical forms (e.g. "a/./b", "a//b", "./a") so verification
	// stays deterministic and hostile ambiguity cannot slip through.
	if filepath.FromSlash(cleaned) != p {
		return fmt.Errorf("unsafe path %q: not a canonical path", p)
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// ParseFile reads and validates a manifest from disk. The file is opened
// read-only; nothing is ever written by this package.
func ParseFile(path string) (*Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening manifest: %w", err)
	}
	defer f.Close()
	return Parse(f)
}

// Sorted returns a copy of the entries ordered by path for deterministic
// output. The original manifest is not modified.
func (m *Manifest) Sorted() []Entry {
	out := make([]Entry, len(m.Entries))
	copy(out, m.Entries)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
