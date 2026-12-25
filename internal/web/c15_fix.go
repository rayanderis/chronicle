package web

import "strings"

// c15_fix.go closes F-C14-01 (docs/audit-findings.md): settings.redact_allowlist
// was read at export time (c08.go redactAllowlist) but had no write path — the
// JSON API and HTML settings form accepted only theme/page_size/redact_strict,
// and Go JSON silently dropped the unknown key. C15 adds the missing write
// path with validation, mirroring the existing atomic-validate-then-persist
// pattern (Oracle F1).

// maxAllowlistEntries bounds the comma-separated allow-list so a typo cannot
// inflate the settings KV row without limit. 256 fictional names is generous
// for an audit tool.
const maxAllowlistEntries = 256

// maxAllowlistBytes bounds the total normalized length of the
// comma-joined value (Oracle C15 review): 256 short fictional names fit
// comfortably; a runaway submission cannot inflate the KV row.
const maxAllowlistBytes = 4096

// normalizeRedactAllowlist validates a submitted redact_allowlist value:
// comma-separated names, each trimmed, empties dropped, duplicates removed,
// order preserved, bounded to maxAllowlistEntries entries and
// maxAllowlistBytes total bytes. C0, DEL and C1 control code points are
// rejected (a setting value must stay one line); invalid UTF-8 decodes to
// U+FFFD, which never matches a real entity name. Returns the
// canonical comma-joined form and whether the value was valid. An empty
// submission is valid and yields "" (clears the allow-list).
func normalizeRedactAllowlist(v string) (string, bool) {
	for _, r := range v {
		if r < 0x20 || (r >= 0x80 && r <= 0x9f) || r == 0x7f {
			return "", false
		}
	}
	seen := map[string]bool{}
	out := make([]string, 0, 8)
	for _, part := range strings.Split(v, ",") {
		name := strings.TrimSpace(part)
		if name == "" || seen[name] {
			continue
		}
		if len(out) == maxAllowlistEntries {
			return "", false
		}
		seen[name] = true
		out = append(out, name)
	}
	joined := strings.Join(out, ",")

	if len(joined) > maxAllowlistBytes {
		return "", false
	}
	return joined, true
}
