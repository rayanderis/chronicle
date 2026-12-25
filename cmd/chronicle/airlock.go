// airlock.go implements the C11 flag-gated Airlock manifest integration:
// verify an Airlock-produced coreutils-format checksum manifest, read-only,
// then exit. The flag is off by default; when -airlock-manifest is set the
// HTTP server never starts (plan section 11).
//
// Exit codes mirror the documented Airlock CLI contract: 0 = every entry
// verified; 1 = verification failure OR bad/unreadable manifest; flag-package
// usage errors exit 2.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"chronicle/internal/airlockadapter"
)

// runAirlockVerify parses the manifest, verifies every entry against root
// (default: the directory containing the manifest), prints a deterministic
// summary and returns the process exit code.
func runAirlockVerify(manifestPath, root string) int {
	m, err := airlockadapter.ParseFile(manifestPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "chronicle: airlock manifest rejected: %v\n", err)
		return 1
	}
	if root == "" {
		root = filepath.Dir(manifestPath)
	}
	st, err := os.Stat(root)
	if err != nil || !st.IsDir() {
		fmt.Fprintf(os.Stderr, "chronicle: airlock root is not a directory: %s\n", root)
		return 1
	}
	rep := airlockadapter.Verify(root, m)
	counts := rep.Counts()
	fmt.Printf("airlock manifest: %s (%d entries, root=%s)\n", manifestPath, len(m.Entries), root)
	fmt.Printf("  ok=%d mismatch=%d missing=%d unreadable=%d outside-root=%d\n",
		counts[airlockadapter.StatusOK], counts[airlockadapter.StatusMismatch],
		counts[airlockadapter.StatusMissing], counts[airlockadapter.StatusUnreadable],
		counts[airlockadapter.StatusOutsideRoot])
	for _, f := range rep.Failures() {
		fmt.Fprintf(os.Stderr, "  FAIL %s %s: %s\n", f.Entry.Algorithm, f.Entry.Path, f.Detail)
	}
	if rep.OK() {
		fmt.Println("airlock manifest verification: PASS")
		return 0
	}
	fmt.Println("airlock manifest verification: FAIL")
	return 1
}
