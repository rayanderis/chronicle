package importer

// C04 D-11 entity extraction (design D-11, docs/plan.md §4-5).
//
// Extraction is FORMAT-DRIVEN with a CLOSED role set mirroring the schema
// vocabulary: types person|host|ip|account (file|org reserved, no C09
// source data) and roles src_ip|dst_ip|host|user|mentioned.
//
// Structured extraction maps known per-format fields (csv: user/src_ip/
// client; jsonl: user/src_ip/host; xml: user/host/src_ip attrs; RFC5424:
// HOSTNAME; auth.log/BSD: HOSTNAME + user heuristic; firewall: SRC/DST +
// head host; web: client IP + remote_user) into typed EntityRefs. A
// uniform generic IPv4 scan over RawText adds role 'mentioned' for IPs
// embedded in free text (the only source for auth.log IPs). In-event
// dedupe is by (type,name): structured roles win over 'mentioned' because
// structured refs are appended first and addEntities is first-wins.
//
// person-vs-account heuristic: a name of >=2 tokens all starting with an
// uppercase letter is a person ("John Smith"); anything else is an account.
//
// entity content_hash = sha256(type \x00 name) — computed in
// store.EntityHash; identity is global per plan ("identical evidence is
// the same evidence regardless of case").

import (
	"regexp"
	"strings"

	"chronicle/internal/store"
)

// reIPv4 matches dotted-quad IPv4 addresses in free text. It does not
// reject leading zeros or >255 octets on purpose: quarantine-free ingestion
// prefers over-detection for the 'mentioned' role (C04; analyzer C06 can
// re-classify later).
var reIPv4 = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// fieldRole maps structured field names to closed role names. Unknown
// fields are ignored (closed set: no free-form roles leak into the store).
var fieldRole = map[string]string{
	"client":    "host",
	"user":      "user",
	"src_ip":    "src_ip",
	"dst_ip":    "dst_ip",
	"client_ip": "src_ip", // web client IP is the source address of the request
	"host":      "host",
}

// extractEntities converts structured per-format fields into typed refs.
// Empty values are skipped; the closed fieldRole map decides roles.
func extractEntities(format string, fields map[string]string) []store.EntityRef {
	// Deterministic order: iterate field names sorted for stable output.
	names := make([]string, 0, len(fields))
	for k := range fields {
		names = append(names, k)
	}
	sortStrings(names)
	var out []store.EntityRef
	for _, name := range names {
		role, ok := fieldRole[name]
		if !ok {
			continue // closed role set
		}
		out = addEntity(out, classifyEntity(name, role, fields[name]))
	}
	return out
}

// classifyEntity decides the type for a (field, role, value) triple.
func classifyEntity(field, role, value string) store.EntityRef {
	value = strings.TrimSpace(value)
	if value == "" || value == "-" {
		return store.EntityRef{} // empty sentinel; addEntity drops it
	}
	switch role {
	case "src_ip", "dst_ip":
		return store.EntityRef{Type: "ip", Name: value, Role: role}
	case "host":
		return store.EntityRef{Type: "host", Name: value, Role: "host"}
	case "user":
		return store.EntityRef{Type: classifyUserName(value), Name: value, Role: "user"}
	}
	return store.EntityRef{Type: "account", Name: value, Role: role}
}

// classifyUserName applies the person-vs-account heuristic: >=2 tokens
// each starting with an uppercase letter => person, else account.
func classifyUserName(name string) string {
	tokens := strings.Fields(name)
	if len(tokens) >= 2 {
		allCaps := true
		for _, tok := range tokens {
			r := []rune(tok)
			if len(r) == 0 || !(r[0] >= 'A' && r[0] <= 'Z') {
				allCaps = false
				break
			}
		}
		if allCaps {
			return "person"
		}
	}
	return "account"
}

// addEntity appends ref unless an identical (type,name) already exists
// (in-event dedupe, first-wins: structured roles precede 'mentioned').
func addEntity(refs []store.EntityRef, ref store.EntityRef) []store.EntityRef {
	if ref.Name == "" {
		return refs
	}
	for _, existing := range refs {
		if existing.Type == ref.Type && existing.Name == ref.Name {
			return refs // first wins
		}
	}
	return append(refs, ref)
}

// addEntities appends multiple refs with in-event (type,name) dedupe.
func addEntities(refs []store.EntityRef, more ...store.EntityRef) []store.EntityRef {
	for _, ref := range more {
		refs = addEntity(refs, ref)
	}
	return refs
}

// scanIPv4InText extracts IPv4 addresses from free text as 'mentioned'
// entities (role mentioned; type ip). Bounded: the caller has already
// enforced MaxLineBytes per record.
func scanIPv4InText(text string) []store.EntityRef {
	if text == "" {
		return nil
	}
	matches := reIPv4.FindAllString(text, -1)
	var out []store.EntityRef
	for _, ip := range matches {
		out = addEntity(out, store.EntityRef{Type: "ip", Name: ip, Role: "mentioned"})
	}
	return out
}

// bsdAuthUser extracts the user from classic BSD auth.log message text
// (dataset 06). Heuristics cover the two shapes in the fixtures:
//   - "Failed password for invalid user X from IP port N ..."
//   - "session opened for user X by ..."
//
// Returns "" when no user can be identified (quarantine-free: the event
// still loads; the generic IPv4 scan still extracts IPs from the message).
func bsdAuthUser(msg string) string {
	const invalid = "Failed password for invalid user "
	if i := strings.Index(msg, invalid); i >= 0 {
		rest := msg[i+len(invalid):]
		if f := strings.Fields(rest); len(f) > 0 {
			return f[0]
		}
	}
	const opened = "session opened for user "
	if i := strings.Index(msg, opened); i >= 0 {
		rest := msg[i+len(opened):]
		if f := strings.Fields(rest); len(f) > 0 {
			return f[0]
		}
	}
	const login = "LOGIN: USER "
	if i := strings.Index(msg, login); i >= 0 {
		rest := msg[i+len(login):]
		if f := strings.Fields(rest); len(f) > 0 {
			return f[0]
		}
	}
	return ""
}

// sortStrings is a tiny insertion sort (extraction sets are small).
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
