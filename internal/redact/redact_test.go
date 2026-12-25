package redact

// C08 TDD: redaction runs at export/render time only (plan §10). Rules:
//   R1 credential  — key=value style secrets (password=, token=, api_key:, ...)
//   R2 entropy     — high-entropy opaque tokens (>=16 chars, mixed classes)
//   R3 entity      — strict mode: entity names not on the allow-list are masked
// All inputs are synthetic fixtures; nothing here touches live systems.

import (
	"strings"
	"testing"
)

func TestRedactCredentialKV(t *testing.T) {
	in := `login user=bob password=hunter2 token=*** "session_id": "abc123secret", api_key=XYZ789 authorization: Bearer eyJhbGciOi`
	out, hits := RedactText(in, Options{})
	for _, want := range []string{
		`password=[REDACTED:credential]`,
		`token=[REDACTED:credential]`,
		`api_key=[REDACTED:credential]`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("R1: output missing %q; got %q", want, out)
		}
	}
	if strings.Contains(out, "hunter2") || strings.Contains(out, "abc123secret") || strings.Contains(out, "XYZ789") {
		t.Errorf("R1: secret value leaked: %q", out)
	}
	if Summary(hits)["credential"] < 3 {
		t.Errorf("R1: want >=3 credential hits, got %d (%v)", Summary(hits)["credential"], hits)
	}
	// Non-secret fields survive.
	if !strings.Contains(out, "user=bob") {
		t.Errorf("R1: benign key=value was masked: %q", out)
	}
}

func TestRedactEntropyToken(t *testing.T) {
	// 64-hex-char sha256-like token: high entropy, mixed classes -> masked.
	hexTok := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	baseTok := "dGhpcyBpcyBhIHN5bnRoZXRpYyB0b2tlbg==" // base64-ish
	out, hits := RedactText("hash "+hexTok+" and "+baseTok, Options{})
	if strings.Contains(out, hexTok) {
		t.Errorf("R2: hex token leaked: %q", out)
	}
	if Summary(hits)["entropy"] < 1 {
		t.Errorf("R2: want >=1 entropy hit, got %v", hits)
	}
	// Low-entropy repeats and short tokens must NOT be masked (no false positives).
	low := "aaaaaaaaaaaaaaaaaaaaaaaa"
	out2, hits2 := RedactText(low+" short123 2026-12-21T10:00:00Z web-01 10.0.0.5", Options{})
	if !strings.Contains(out2, low) {
		t.Errorf("R2: low-entropy repeat was masked: %q", out2)
	}
	if Summary(hits2)["entropy"] != 0 {
		t.Errorf("R2: false positive entropy hits on benign text: %v (%q)", hits2, out2)
	}
	if !strings.Contains(out2, "2026-12-21T10:00:00Z") || !strings.Contains(out2, "10.0.0.5") {
		t.Errorf("R2: benign timestamps/IPs masked: %q", out2)
	}
}

func TestRedactStrictEntityInversion(t *testing.T) {
	names := []string{"alice.smith", "web-01", "10.0.0.5", "bob"}
	text := `user alice.smith from 10.0.0.5 on web-01; bob denied`
	// Strict mode with empty allow-list masks ALL entity names.
	out, hits := RedactText(text, Options{Strict: true, EntityNames: names})
	for _, n := range names {
		if strings.Contains(out, n) {
			t.Errorf("R3: entity %q leaked in strict mode: %q", n, out)
		}
	}
	if Summary(hits)["entity"] < 3 {
		t.Errorf("R3: want >=3 entity hits, got %v", hits)
	}
	// Allow-list inversion: allowlisted names survive, others masked.
	out2, _ := RedactText(text, Options{Strict: true, EntityNames: names,
		Allowlist: map[string]bool{"alice.smith": true, "web-01": true}})
	if !strings.Contains(out2, "alice.smith") || !strings.Contains(out2, "web-01") {
		t.Errorf("R3: allow-listed entity masked: %q", out2)
	}
	if strings.Contains(out2, "bob") {
		t.Errorf("R3: non-allow-listed entity leaked: %q", out2)
	}
	// Non-strict mode: entity inversion disabled, credential rules still on.
	out3, hits3 := RedactText(text, Options{})
	if !strings.Contains(out3, "alice.smith") {
		t.Errorf("R3: non-strict mode masked entities: %q", out3)
	}
	_ = hits3
}

func TestRedactDeterministicAndIdempotent(t *testing.T) {
	in := `password=hunter2 token=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 user=alice`
	o := Options{}
	a, ha := RedactText(in, o)
	b, hb := RedactText(in, o)
	if a != b || len(ha) != len(hb) {
		t.Fatalf("redaction not deterministic:\n%q\n%q", a, b)
	}
	// Idempotent: redacting already-redacted text changes nothing further.
	c, hc := RedactText(a, o)
	if c != a || len(hc) != len(ha) {
		t.Errorf("redaction not idempotent:\nfirst:  %q\nsecond: %q", a, c)
	}
}

func TestRedactEmptyAndNil(t *testing.T) {
	out, hits := RedactText("", Options{})
	if out != "" || len(hits) != 0 {
		t.Errorf("empty input: got %q %v", out, hits)
	}
}
