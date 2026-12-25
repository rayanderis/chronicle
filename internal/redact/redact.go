// Package redact implements the C08 export-time redaction pipeline (plan
// §10). Redaction is applied at export/render time ONLY — stored originals
// and database rows keep their original bytes (preservation wins, plan D-5).
//
// Rules (deterministic, zero third-party dependencies):
//
//	R1 credential — key=value style secrets: password=, passwd=, pwd=,
//	                token=, secret=, api_key=/apikey=, access_key=,
//	                session_id=, cookie=, authorization: ... The key and
//	                separator are preserved; the value becomes
//	                [REDACTED:credential].
//	R2 entropy     — opaque tokens of >=16 chars drawn from
//	                [A-Za-z0-9+/_=-] that contain BOTH letters and digits
//	                and Shannon entropy >= 3.0 bits/char become
//	                [REDACTED:entropy]. Low-entropy repeats, short tokens,
//	                timestamps, IPs and hostnames are left untouched.
//	R3 entity      — strict mode only (settings.redact_strict=on): entity
//	                names not on the allow-list (settings.redact_allowlist)
//	                are masked at word boundaries as [REDACTED:entity].
//	                This is the fictional-PII allow-list inversion.
//
// All functions are pure; identical input yields byte-identical output and
// identical hit summaries, and redaction is idempotent.
package redact

import (
	"math"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
)

// Options controls one RedactText pass.
type Options struct {
	// Strict enables R3 entity inversion (mask entity names that are not
	// on the allow-list). Credential and entropy rules are always on.
	Strict      bool
	EntityNames []string        // candidate entity names (R3 candidates)
	Allowlist   map[string]bool // names explicitly allowed through (R3)
}

// Hit counts one redaction rule's occurrences in a single pass.
type Hit struct {
	Rule  string
	Count int
}

const (
	ruleCredential = "credential"
	ruleEntropy    = "entropy"
	ruleEntity     = "entity"

	maskCredential = "[REDACTED:credential]"
	maskEntropy    = "[REDACTED:entropy]"
	maskEntity     = "[REDACTED:entity]"
)

// credentialRE matches R1: a secret-like key, an optional closing quote,
// a = or : separator, then the secret value (quoted or bare). The value is
// replaced; key and separator are preserved for analyst context.
var credentialRE = regexp.MustCompile(`(?i)\b(password|passwd|pwd|(?:access|refresh|auth|oauth|id)[_-]?token|client[_-]?secret|token|secret|api[_-]?key|apikey|access[_-]?key|session[_-]?id|cookie|authorization)\b"?\s*[=:]\s*("[^"]*"|(?:Bearer|Basic)\s+[^\s,;]+|[^\s,;]+)`)

// entropyTokenRE matches candidate opaque tokens: >=16 chars from the
// base64/hex alphabet.
var entropyTokenRE = regexp.MustCompile(`[A-Za-z0-9+/_=-]{16,}`)

// Summary aggregates hits by rule (map form for tests/report sections).
func Summary(hits []Hit) map[string]int {
	m := map[string]int{}
	for _, h := range hits {
		m[h.Rule] += h.Count
	}
	return m
}

// RedactText applies R1/R2 (always) and R3 (strict mode) to s in one
// deterministic pass and returns the redacted text plus per-rule hit counts
// in fixed rule order (credential, entropy, entity; only rules that fired).
func RedactText(s string, o Options) (string, []Hit) {
	return NewRedactor(o)(s)
}

// NewRedactor compiles strict entity patterns once for all fields in a report.
func NewRedactor(o Options) func(string) (string, []Hit) {
	var items []entityPattern
	if o.Strict {
		items = compileEntities(o.EntityNames, o.Allowlist)
	}
	return func(s string) (string, []Hit) { return redactField(s, items) }
}

func redactField(s string, items []entityPattern) (string, []Hit) {
	if s == "" {
		return "", nil
	}
	hits := []Hit{}

	// R1 credential: keep key+separator, mask the value.
	cred := 0
	s = credentialRE.ReplaceAllStringFunc(s, func(m string) string {
		cred++
		idx := credentialRE.FindStringSubmatchIndex(m)
		// Groups: 1=key, 2=value. Value starts at idx[4].
		return m[:idx[4]] + maskCredential
	})
	if cred > 0 {
		hits = append(hits, Hit{ruleCredential, cred})
	}

	// R2 entropy: mask opaque high-entropy tokens.
	ent := 0
	s = entropyTokenRE.ReplaceAllStringFunc(s, func(tok string) string {
		if isHighEntropyToken(tok) {
			ent++
			return maskEntropy
		}
		return tok
	})
	if ent > 0 {
		hits = append(hits, Hit{ruleEntropy, ent})
	}

	// R3 entity inversion (strict mode only).
	if len(items) > 0 {
		var masked string
		var n int
		masked, n = maskUnknownEntities(s, items)
		if n > 0 {
			s = masked
			hits = append(hits, Hit{ruleEntity, n})
		}
	}
	return s, hits
}

// isHighEntropyToken reports whether tok looks like an opaque secret:
// >=16 chars, contains both letters and digits, Shannon entropy >= 3.0.
func isHighEntropyToken(tok string) bool {
	if len(tok) < 16 {
		return false
	}
	var letters, digits int
	freq := map[rune]int{}
	for _, r := range tok {
		freq[r]++
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
			letters++
		case r >= '0' && r <= '9':
			digits++
		}
	}
	if letters == 0 || digits == 0 {
		return false
	}
	n := float64(len(tok))
	h := 0.0
	for _, c := range freq {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h >= 3.0
}

type entityPattern struct {
	name string
	re   *regexp.Regexp
}

func compileEntities(names []string, allow map[string]bool) []entityPattern {
	var items []entityPattern
	for _, name := range names {
		if name == "" || allow[name] {
			continue
		}
		pattern := regexp.QuoteMeta(name)
		if syntax.IsWordChar(rune(name[0])) {
			pattern = `\b` + pattern
		}
		if syntax.IsWordChar(rune(name[len(name)-1])) {
			pattern += `\b`
		}
		items = append(items, entityPattern{name, regexp.MustCompile(pattern)})
	}

	sort.Slice(items, func(i, j int) bool { return len(items[i].name) > len(items[j].name) })
	return items
}

// Mask longer names first so a shorter name cannot fragment a longer one.
func maskUnknownEntities(s string, items []entityPattern) (string, int) {
	count := 0
	for _, it := range items {
		if !strings.Contains(s, it.name) {
			continue
		}
		s = it.re.ReplaceAllStringFunc(s, func(string) string {
			count++
			return maskEntity
		})
	}
	return s, count
}
