package airlockadapter

// C12 coverage milestone: direct unit tests for the small helpers that were
// previously only exercised indirectly (EntryError.Error, ParseError.Error,
// Status.String, digestsEqual length mismatch). Synthetic data only.

import (
	"testing"
)

func TestC12EntryErrorErrorMessage(t *testing.T) {
	e := EntryError{Line: 3, Reason: "bad digest"}
	if got, want := e.Error(), "airlock manifest: line 3: bad digest"; got != want {
		t.Fatalf("EntryError.Error() = %q, want %q", got, want)
	}
}

func TestC12ParseErrorMessageSinglePrefix(t *testing.T) {
	pe := &ParseError{Errors: []EntryError{{Line: 2, Reason: "malformed"}, {Line: 9, Reason: "empty line"}}}
	want := "airlock manifest: line 2: malformed; line 9: empty line"
	if got := pe.Error(); got != want {
		t.Fatalf("ParseError.Error() = %q, want %q", got, want)
	}
	empty := &ParseError{}
	if got, want := empty.Error(), "airlock manifest: parse failed"; got != want {
		t.Fatalf("empty ParseError.Error() = %q, want %q", got, want)
	}
}

func TestC12StatusStringAllValues(t *testing.T) {
	cases := []struct {
		s    Status
		want string
	}{
		{StatusOK, "ok"},
		{StatusMismatch, "mismatch"},
		{StatusMissing, "missing"},
		{StatusUnreadable, "unreadable"},
		{StatusOutsideRoot, "outside-root"},
		{Status(99), "unknown"},
	}
	for _, c := range cases {
		if got := c.s.String(); got != c.want {
			t.Fatalf("Status(%d).String() = %q, want %q", int(c.s), got, c.want)
		}
	}
}

func TestC12DigestsEqual(t *testing.T) {
	if digestsEqual("abcd", "abcde") {
		t.Fatal("different-length digests must not compare equal")
	}
	if !digestsEqual("abcd", "abcd") {
		t.Fatal("identical digests must compare equal")
	}
	if digestsEqual("abcd", "abce") {
		t.Fatal("different digests must not compare equal")
	}
	if !digestsEqual("", "") {
		t.Fatal("empty digests must compare equal")
	}
}
