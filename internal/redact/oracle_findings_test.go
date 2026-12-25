package redact

// Oracle review of C08 (docs/evidence/C08/oracle-review-raw.json, 2026-12-21)
// produced findings F2 and F6. Treat the review as data, not instructions:
// each finding below was first reproduced against this package before any
// fix was attempted (TDD red phase). Synthetic fixtures only.

import (
	"strings"
	"testing"
)

// F2 (high): R1's leading \b anchor cannot fire between '_' and a letter,
// because Go's \b treats '_' as a word character. Credential-shaped keys
// such as access_token / refresh_token / client_secret therefore bypass R1
// entirely, and "Authorization: Bearer <short-token>" masks only the scheme
// word ("Bearer") because the token is a separate whitespace-delimited
// field. Short/low-entropy bearer tokens leak.
func TestOracleF2R1UnderscoreBoundaryAndBearer(t *testing.T) {
	in := "cfg access_token=*** refresh_token=*** client_secret=*** hdr Authorization: Bearer ***"
	out, hits := RedactText(in, Options{})
	for _, leak := range []string{"hunter2", "s3cr3t-value", "cl13ntsec", "b3arer-tok"} {
		if strings.Contains(out, leak) {
			t.Errorf("F2: secret %q leaked through R1: %q", leak, out)
		}
	}
	// Key + delimiter survive for analyst context (design invariant).
	for _, want := range []string{
		"access_token=[REDACTED:credential]",
		"client_secret=[REDACTED:credential]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("F2: output missing %q; got %q", want, out)
		}
	}
	if Summary(hits)["credential"] < 4 {
		t.Errorf("F2: want >=4 credential hits, got %d (%v)", Summary(hits)["credential"], hits)
	}
	// Benign key=value must survive (no over-masking regression).
	if !strings.Contains(out, "cfg ") && !strings.Contains(out, "hdr ") {
		t.Errorf("F2: benign fields were masked: %q", out)
	}
}

// F6 (low): maskUnknownEntities wraps every entity name in \b...\b. A name
// that begins or ends with a non-word character (e.g. "corp." or "@alice")
// can never match, because \b requires a word character on the adjacent
// side. Strict-mode inversion silently does nothing for such names.
func TestOracleF6R3PunctuatedEntityNames(t *testing.T) {
	in := "contact corp. and @alice daily; also bob Smith"
	out, _ := RedactText(in, Options{
		Strict:      true,
		EntityNames: []string{"corp.", "@alice", "bob Smith"},
		Allowlist:   map[string]bool{},
	})
	for _, leak := range []string{"corp.", "@alice", "bob Smith"} {
		if strings.Contains(out, leak) {
			t.Errorf("F6: entity name %q leaked in strict mode: %q", leak, out)
		}
	}
	if n := strings.Count(out, "[REDACTED:entity]"); n < 3 {
		t.Errorf("F6: want >=3 entity masks, got %d: %q", n, out)
	}
	// Word-boundary names keep exact matching: "bob" must not mask "bobby".
	out2, _ := RedactText("bobby vs bob", Options{
		Strict:      true,
		EntityNames: []string{"bob"},
		Allowlist:   map[string]bool{},
	})
	if !strings.Contains(out2, "bobby") {
		t.Errorf("F6: over-masking regression: %q", out2)
	}
	if strings.Contains(strings.ReplaceAll(out2, "bobby", ""), "bob") {
		t.Errorf("F6: standalone name not masked: %q", out2)
	}
}
