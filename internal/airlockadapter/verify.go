// verify.go implements read-only verification of a parsed manifest against a
// file tree (C11). The verifier only ever opens files for reading; it never
// writes, creates, renames or removes anything under the verified root.
package airlockadapter

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// Status classifies one verified entry.
type Status int

const (
	StatusOK Status = iota
	StatusMismatch
	StatusMissing
	StatusUnreadable
	StatusOutsideRoot
)

func (s Status) String() string {
	switch s {
	case StatusOK:
		return "ok"
	case StatusMismatch:
		return "mismatch"
	case StatusMissing:
		return "missing"
	case StatusUnreadable:
		return "unreadable"
	case StatusOutsideRoot:
		return "outside-root"
	}
	return "unknown"
}

// EntryResult is the verification outcome for one manifest entry.
type EntryResult struct {
	Entry  Entry
	Status Status
	Detail string // human-readable explanation on failure
}

// Report aggregates verification of a whole manifest. Results are ordered by
// entry path (deterministic).
type Report struct {
	Root    string
	Results []EntryResult
}

// OK reports whether the report is non-empty and every entry verified. An
// empty report is never OK: a manifest with zero entries is malformed and
// must not verify vacuously.
func (r *Report) OK() bool {
	if len(r.Results) == 0 {
		return false
	}
	for _, res := range r.Results {
		if res.Status != StatusOK {
			return false
		}
	}
	return true
}

// Counts returns how many entries landed in each status.
func (r *Report) Counts() map[Status]int {
	out := make(map[Status]int)
	for _, res := range r.Results {
		out[res.Status]++
	}
	return out
}

// Failures returns the non-OK results, ordered by path.
func (r *Report) Failures() []EntryResult {
	var out []EntryResult
	for _, res := range r.Results {
		if res.Status != StatusOK {
			out = append(out, res)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entry.Path < out[j].Entry.Path })
	return out
}

// Verify checks every manifest entry against the file tree rooted at root.
// Relative entry paths resolve under root; absolute entry paths are rejected
// (decision D-C11-4: the parser accepts them for coreutils format fidelity,
// but verification requires root containment). Every resolved path is
// re-checked to stay under root as defence in depth, even though the parser
// already rejects traversal forms.
func Verify(root string, m *Manifest) *Report {
	rep := &Report{Root: root}
	if m == nil || len(m.Entries) == 0 {
		// A manifest with zero entries is malformed, not vacuously OK.
		// Parse already rejects empty input; this guard covers programmatic
		// callers.
		rep.Results = append(rep.Results, EntryResult{
			Status: StatusUnreadable,
			Detail: "no entries",
		})
		return rep
	}
	cleanRoot := filepath.Clean(root)
	resolvedRoot, rootErr := filepath.EvalSymlinks(cleanRoot)
	for _, e := range m.Sorted() {
		rep.Results = append(rep.Results, verifyEntry(cleanRoot, resolvedRoot, rootErr, e))
	}
	return rep
}

func verifyEntry(cleanRoot string, resolvedRoot string, rootErr error, e Entry) EntryResult {
	res := EntryResult{Entry: e, Status: StatusOK}
	if rootErr != nil {
		res.Status = StatusUnreadable
		res.Detail = fmt.Sprintf("verification root %q is not resolvable: %v", cleanRoot, rootErr)
		return res
	}
	// Re-apply the parser path policy: Verify must not trust
	// programmatically constructed manifests either.
	if err := validatePath(e.Path); err != nil {
		res.Status = StatusOutsideRoot
		res.Detail = err.Error()
		return res
	}
	full, err := resolveUnder(cleanRoot, e.Path)
	if err != nil {
		res.Status = StatusOutsideRoot
		res.Detail = err.Error()
		return res
	}
	// Resolve symlinks before hashing so a link inside the root cannot
	// attest to a file outside it (mirrors the Airlock EvalSymlinks walk).
	// Known limitation: a residual symlink-swap window remains between this
	// EvalSymlinks check and the OpenFile in hashFile; eliminating it fully
	// requires openat(2)-style resolution that Go does not expose (userspace
	// verifiers incl. coreutils sha256sum share this race).
	resolvedFull, err := filepath.EvalSymlinks(full)
	if err != nil {
		res.Status = StatusMissing
		res.Detail = err.Error()
		return res
	}
	if err := checkUnderRoot(resolvedRoot, resolvedFull, e.Path); err != nil {
		res.Status = StatusOutsideRoot
		res.Detail = err.Error()
		return res
	}
	got, err := hashFile(e.Algorithm, resolvedFull)
	switch {
	case err != nil && errors.Is(err, os.ErrNotExist):
		res.Status = StatusMissing
		res.Detail = err.Error()
	case err != nil:
		res.Status = StatusUnreadable
		res.Detail = err.Error()
	case !digestsEqual(got, e.Digest):
		res.Status = StatusMismatch
		res.Detail = fmt.Sprintf("expected %s, got %s", e.Digest, got)
	}
	return res
}

// resolveUnder joins an entry path under the cleaned root and asserts the
// result stays inside the root. Absolute entry paths are rejected here.
func resolveUnder(cleanRoot, path string) (string, error) {
	if filepath.IsAbs(path) {
		return "", fmt.Errorf("absolute path %q is not allowed; regenerate the manifest with root-relative paths", path)
	}
	full := filepath.Join(cleanRoot, filepath.FromSlash(path))
	rel, err := filepath.Rel(cleanRoot, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q escapes root %q", path, cleanRoot)
	}
	return full, nil
}

// checkUnderRoot asserts that resolved stays at or under root after symlink
// resolution. It mirrors the lexical containment rule in resolveUnder but
// operates on fully resolved paths.
func checkUnderRoot(root, resolved, origPath string) error {
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("path %q resolves outside root: %q is not under %q", origPath, resolved, root)
	}
	return nil
}

// hashFile streams the file at path through the entry algorithm and returns
// the lowercase hex digest. The file is never fully buffered in memory.
func hashFile(algo Algorithm, path string) (string, error) {
	// Open the file exactly once and run the regular-file check on the open
	// descriptor: the inode that f.Stat() inspects is the inode that gets
	// hashed, so a path swapped between two separate checks cannot make
	// Chronicle attest to different content. O_NONBLOCK closes the window
	// where a path swapped to a FIFO would block the open forever; the
	// check below then rejects a FIFO with a status instead of a hang.
	// (Linux/Unix; Chronicle targets Linux.)
	f, err := os.OpenFile(path, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return "", err
	} else if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s: not a regular file", path)
	}
	var h hash.Hash
	switch algo {
	case AlgorithmSHA256:
		h = sha256.New()
	case AlgorithmSHA512:
		h = sha512.New()
	default:
		return "", fmt.Errorf("unknown algorithm %q", algo)
	}
	if _, err := io.Copy(h, io.LimitReader(f, 1<<62)); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// digestsEqual compares two hex digests in constant time.
func digestsEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
