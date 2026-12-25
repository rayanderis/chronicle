package web

// C16 independent-verification tests. Oracle review round 1
// finding 6: normalizeRedactAllowlist scans for control code points BEFORE
// TrimSpace, so a tab- or newline-padded name is rejected (400) rather than
// trimmed. That is fail-closed and intentional ("a setting value must stay one
// line"), but nothing pinned it. These tests document the contract; no source
// behaviour changed. Synthetic data only, in-process.

import "testing"

// TestC16AllowlistControlCharsRejectedBeforeTrim pins the stricter-than-
// documented contract: C0/C1/DEL/TAB/LF control code points anywhere in the
// raw submission make the whole value invalid, even when surrounding spaces
// would otherwise be trimmed away.
func TestC16AllowlistControlCharsRejectedBeforeTrim(t *testing.T) {
	// space padding (0x20) is NOT a control code point: trimmed and accepted.
	if got, ok := normalizeRedactAllowlist("  bob , alice  "); !ok || got != "bob,alice" {
		t.Errorf("space-padded: got (%q, %v), want (bob,alice, true)", got, ok)
	}
	for name, in := range map[string]string{
		"tab-padded":   "\tbob\t",
		"newline":      "bob\nalice",
		"CR":           "bob\ralice",
		"DEL":          "bob\x7f",
		"C1":           "bob\xc2\x9dalice",
		"NUL-adjacent": "bob\x01",
	} {
		if _, ok := normalizeRedactAllowlist(in); ok {
			t.Errorf("%s: normalizeRedactAllowlist accepted a control-code-point value %q", name, in)
		}
	}
}

// TestC16AllowlistEmptySubmissionValid pins the documented clear semantics:
// an empty (or all-empty-parts) submission is valid and yields "".
func TestC16AllowlistEmptySubmissionValid(t *testing.T) {
	for _, in := range []string{"", ",,", " , , "} {
		if got, ok := normalizeRedactAllowlist(in); !ok || got != "" {
			t.Errorf("empty submission %q: got (%q, %v), want (\"\", true)", in, got, ok)
		}
	}
}
