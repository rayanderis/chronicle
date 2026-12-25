package web

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"chronicle/internal/importer"
	"chronicle/internal/sqlite"
	"chronicle/internal/store"
)

// C07: accessible light/dark UI. Every page renders through one skeleton
// (document.html.tmpl "page-doc") that provides the skip link, landmark
// header/nav/main/footer, aria-current navigation, CSP and the theme tokens.
// The theme preference is persisted server-side via the settings KV store
// (light | dark | auto); "auto" follows the OS prefers-color-scheme via CSS.

const (
	themeSettingKey = "theme"
	pageSizeKey     = "page_size"

	themeLight = "light"
	themeDark  = "dark"
	themeAuto  = "auto"

	defaultPageSize = 100
	minPageSize     = 10
	maxPageSize     = 500
)

// pageCommon is embedded by every page data struct; the skeleton template
// consumes these fields directly (Go template promotion through embedding).
type pageCommon struct {
	Title     string // document <title>
	H1        string // page heading
	PageName  string // name of the page fragment template
	Theme     string // resolved html[data-theme] value ("" = follow OS)
	NavActive string // nav key highlighted with aria-current
	ReadOnly  bool
	SQLiteVer string
}

// csp is the conservative content-security policy applied to every page.
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; " +
	"img-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; " +
	"frame-ancestors 'none'"

// resolvedTheme maps a stored theme setting onto the html[data-theme] value.
// Unknown or "auto" values resolve to "" so the CSS media query decides.
func resolvedTheme(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case themeLight:
		return themeLight
	case themeDark:
		return themeDark
	default:
		return ""
	}
}

// normalizeTheme validates a user-supplied theme value, returning the
// canonical setting value or ok=false when the value is not one of
// light/dark/auto (empty maps to auto).
func normalizeTheme(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		v = themeAuto
	}
	switch v {
	case themeLight, themeDark, themeAuto:
		return v, true
	}
	return "", false
}

// clampPageSize bounds a page-size preference to [minPageSize, maxPageSize];
// non-positive values fall back to the default.
func clampPageSize(n int) int {
	if n <= 0 {
		return defaultPageSize
	}
	if n < minPageSize {
		return minPageSize
	}
	if n > maxPageSize {
		return maxPageSize
	}
	return n
}

// basePage builds the shared page context for nav key nav. Theme read failures
// degrade to the OS preference rather than failing the page.
func (sv *Server) basePage(nav, title, h1, frag string) pageCommon {
	themeVal, _, err := sv.st.GetSetting(themeSettingKey)
	if err != nil {
		log.Printf("c07: settings read failed, using OS theme: %v", err)
		themeVal = ""
	}
	return pageCommon{
		Title:     title,
		H1:        h1,
		PageName:  frag,
		Theme:     resolvedTheme(themeVal),
		NavActive: nav,
		ReadOnly:  sv.st.ReadOnly(),
		SQLiteVer: sqlite.Version(),
	}
}

// pageContext is satisfied by every page view struct (each embeds pageCommon),
// letting renderPage lift the common fields into the skeleton context next to
// the pre-rendered fragment body.
type pageContext interface{ pageCommonValue() pageCommon }

// pageCommonValue implements pageContext; the embedded pageCommon in each page
// struct promotes it, so any page data satisfies the interface.
func (pc pageCommon) pageCommonValue() pageCommon { return pc }

// renderPage executes the named page fragment, then renders the shared
// document skeleton around it. The fragment is rendered to a buffer first so a
// template failure yields a clean 500 instead of a truncated body.
func (sv *Server) renderPage(w http.ResponseWriter, status int, name string, data any) {
	var buf bytes.Buffer
	if err := sv.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		log.Printf("template %s: %v", name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	pcv, ok := data.(pageContext)
	if !ok {
		log.Printf("template %s: page data does not embed pageCommon", name)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	ctx := struct {
		pageCommon
		Body template.HTML
	}{pcv.pageCommonValue(), template.HTML(buf.String())}
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := sv.tmpl.ExecuteTemplate(w, "page-doc", ctx); err != nil {
		log.Printf("skeleton page-doc: %v", err)
	}
}

// getPageSize returns the persisted page-size preference, clamped.
func (sv *Server) getPageSize() int {
	v, _, err := sv.st.GetSetting(pageSizeKey)
	if err != nil {
		return defaultPageSize
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return defaultPageSize
	}
	return clampPageSize(n)
}

// ---- /import ---------------------------------------------------------

type importPageData struct {
	pageCommon
	Cases   []store.Case
	Batches []store.ImportBatch
	Notice  string
	Failure string
	Path    string // echo of the submitted source path on failure (Oracle F3)
}

func (sv *Server) handlePageImport(w http.ResponseWriter, r *http.Request) {
	cases, err := sv.st.ListCases(false)
	if err != nil {
		storeError(w, err)
		return
	}
	if cases == nil {
		cases = []store.Case{}
	}
	batches, err := sv.st.ListBatches()
	if err != nil {
		storeError(w, err)
		return
	}
	if batches == nil {
		batches = []store.ImportBatch{}
	}
	q := r.URL.Query()
	notice := ""
	if v := q.Get("imported"); v != "" {
		notice = "Import finished — batch " + v + " recorded below."
	}
	failure := q.Get("error")
	pc := sv.basePage("import", "import", "Import evidence", "page-import")
	sv.renderPage(w, http.StatusOK, "page-import", importPageData{
		pageCommon: pc, Cases: cases, Batches: batches,
		Notice: notice, Failure: failure,
	})
}

// ---- /timeline -------------------------------------------------------

// queryParam is one name/value pair of the timeline page query string,
// rendered in sorted order by the template.
type queryParam struct {
	Name  string
	Value string
}

type timelinePageData struct {
	pageCommon
	Q           string
	Kind        string
	Actor       string
	Outcome     string
	From        string
	To          string
	Limit       int
	Rows        []store.EventRow
	NextCursor  string
	QueryParams []queryParam
	Cases       []store.Case
}

func (sv *Server) handlePageTimeline(w http.ResponseWriter, r *http.Request) {
	f, ok := sv.c05FillFilter(w, r)
	if !ok {
		return
	}
	if f.Limit == 0 {
		f.Limit = sv.getPageSize()
	}
	rows, next, err := sv.st.SearchEvents(f)
	// The next-page link must survive html/template's URL-context escaping:
	// injecting one pre-encoded query blob gets the structural '=' and '&'
	// percent-escaped and the link breaks. Render the pairs individually so
	// only the values are escaped (and decoded back by the server).
	qv := r.URL.Query()
	if next != "" {
		qv.Set("cursor", next)
	}
	qparams := make([]queryParam, 0, len(qv))
	for k, vs := range qv {
		for _, v := range vs {
			qparams = append(qparams, queryParam{Name: k, Value: v})
		}
	}
	sort.Slice(qparams, func(i, j int) bool { return qparams[i].Name < qparams[j].Name })
	if err != nil {
		storeError(w, err)
		return
	}
	if rows == nil {
		rows = []store.EventRow{}
	}
	cases, err := sv.st.ListCases(false)
	if err != nil {
		storeError(w, err)
		return
	}
	if cases == nil {
		cases = []store.Case{}
	}
	pc := sv.basePage("timeline", "timeline", "Timeline", "page-timeline")
	sv.renderPage(w, http.StatusOK, "page-timeline", timelinePageData{
		pageCommon: pc,
		Q:          f.Q, Kind: f.Kind, Actor: f.Actor, Outcome: f.Outcome,
		From: f.From, To: f.To, Limit: f.Limit,
		Rows: rows, NextCursor: next, QueryParams: qparams, Cases: cases,
	})
}

// ---- /findings -------------------------------------------------------

type findingsPageData struct {
	pageCommon
	Rows         []store.FindingRow
	CaseTitles   map[int64]string
	ByConfidence []chartBar
}

func (sv *Server) handlePageFindings(w http.ResponseWriter, r *http.Request) {
	rows, err := sv.st.ListAllFindings(0)
	if err != nil {
		storeError(w, err)
		return
	}
	if rows == nil {
		rows = []store.FindingRow{}
	}
	titles := sv.caseTitleMap()
	pc := sv.basePage("findings", "findings", "Findings (all cases)", "page-findings")
	sv.renderPage(w, http.StatusOK, "page-findings", findingsPageData{
		pageCommon: pc, Rows: rows, CaseTitles: titles,
		ByConfidence: confidenceBars(rows),
	})
}

// caseTitleMap maps case ID → title for cross-case list pages.
func (sv *Server) caseTitleMap() map[int64]string {
	cases, err := sv.st.ListCases(false)
	if err != nil {
		log.Printf("c07: case title map unavailable: %v", err)
		return map[int64]string{}
	}
	m := make(map[int64]string, len(cases))
	for _, c := range cases {
		m[c.ID] = c.Title
	}
	return m
}

// confidenceBars aggregates findings by confidence level in a fixed order.
func confidenceBars(rows []store.FindingRow) []chartBar {
	counts := map[string]int64{"high": 0, "medium": 0, "low": 0}
	for _, f := range rows {
		counts[f.Confidence]++
	}
	order := []string{"high", "medium", "low"}
	return barsFromCounts(order, counts, "findings")
}

// barsFromCounts turns a fixed-order count map into chart bars with a
// percentage of the total (0 when empty).
func barsFromCounts(order []string, counts map[string]int64, unit string) []chartBar {
	var total int64
	for _, k := range order {
		total += counts[k]
	}
	out := make([]chartBar, 0, len(order))
	for _, k := range order {
		n := counts[k]
		pct := 0.0
		if total > 0 {
			pct = float64(n) / float64(total) * 100
		}
		out = append(out, chartBar{Label: k, Count: n, Pct: pct, Unit: unit})
	}
	return out
}

// ---- /entities -------------------------------------------------------

type entitiesPageData struct {
	pageCommon
	Rows   []store.Entity
	ByType []chartBar
}

func (sv *Server) handlePageEntities(w http.ResponseWriter, r *http.Request) {
	rows, err := sv.st.ListEntities(nil, 0)
	if err != nil {
		storeError(w, err)
		return
	}
	if rows == nil {
		rows = []store.Entity{}
	}
	counts := map[string]int64{}
	for _, e := range rows {
		counts[e.Type]++
	}
	types := make([]string, 0, len(counts))
	for t := range counts {
		types = append(types, t)
	}
	sort.Strings(types)
	pc := sv.basePage("entities", "entities", "Entities (all cases)", "page-entities")
	sv.renderPage(w, http.StatusOK, "page-entities", entitiesPageData{
		pageCommon: pc, Rows: rows, ByType: barsFromCounts(types, counts, "entities"),
	})
}

// ---- /charts ---------------------------------------------------------

type chartBar struct {
	Label string
	Count int64
	Pct   float64
	// Unit names the measurement in the meter aria-label
	// (events|entities|findings) — Oracle F5: never hard-code "events".
	Unit string
}

type chartBlock struct {
	Title string
	Bars  []chartBar
}

type chartsPageData struct {
	pageCommon
	Blocks []chartBlock
}

func (sv *Server) handlePageCharts(w http.ResponseWriter, r *http.Request) {
	blocks := make([]chartBlock, 0, 4)

	// Optional ?by= selects a single timeline grouping; the store whitelist
	// (day/hour/kind/actor/outcome) is enforced here so a bogus value is a
	// loud 400 instead of a silently ignored parameter.
	by := strings.TrimSpace(r.URL.Query().Get("by"))
	groupBys := []string{"kind", "outcome", "actor"}
	if by != "" {
		switch by {
		case "day", "hour", "kind", "actor", "outcome":
			groupBys = []string{by}
		default:
			storeError(w, fmt.Errorf("%w: unsupported group_by %q", store.ErrInvalid, by))
			return
		}
	}

	// Events by kind / outcome / actor come from the indexed timeline groups.
	for _, groupBy := range groupBys {
		groups, err := sv.st.GroupTimeline(store.TimelineFilter{}, groupBy)
		if err != nil {
			storeError(w, err)
			return
		}
		bars := make([]chartBar, 0, len(groups))
		var total int64
		for _, g := range groups {
			total += g.Count
		}
		for _, g := range groups {
			label := g.Key
			if label == "" {
				label = "(unset)"
			}
			pct := 0.0
			if total > 0 {
				pct = float64(g.Count) / float64(total) * 100
			}
			bars = append(bars, chartBar{Label: label, Count: g.Count, Pct: pct, Unit: "events"})
		}
		blocks = append(blocks, chartBlock{Title: "Timeline events by " + groupBy, Bars: bars})
	}

	// Entities by type.
	ents, err := sv.st.ListEntitiesWithCounts(0)
	if err != nil {
		storeError(w, err)
		return
	}
	counts := map[string]int64{}
	for _, e := range ents {
		counts[e.Type]++
	}
	types := make([]string, 0, len(counts))
	for t := range counts {
		types = append(types, t)
	}
	sort.Strings(types)
	blocks = append(blocks, chartBlock{Title: "Entities by type", Bars: barsFromCounts(types, counts, "entities")})

	pc := sv.basePage("charts", "charts", "Charts", "page-charts")
	sv.renderPage(w, http.StatusOK, "page-charts", chartsPageData{
		pageCommon: pc, Blocks: blocks,
	})
}

// ---- /notes ----------------------------------------------------------

type notesPageData struct {
	pageCommon
	Rows       []store.Note
	CaseTitles map[int64]string
}

func (sv *Server) handlePageNotes(w http.ResponseWriter, r *http.Request) {
	rows, err := sv.st.ListAllNotes(0)
	if err != nil {
		storeError(w, err)
		return
	}
	if rows == nil {
		rows = []store.Note{}
	}
	pc := sv.basePage("notes", "notes", "Notes (all cases)", "page-notes")
	sv.renderPage(w, http.StatusOK, "page-notes", notesPageData{
		pageCommon: pc, Rows: rows, CaseTitles: sv.caseTitleMap(),
	})
}

// ---- /settings -------------------------------------------------------

type settingsPageData struct {
	pageCommon
	Theme     string // current theme setting (light|dark|auto)
	PageSize  int
	StrictVal bool   // settings.redact_strict == "on" (C08 export redaction)
	Allowlist string // settings.redact_allowlist CSV (C15: F-C14-01 fix)
	Saved     bool
	Failure   string
}

func (sv *Server) handlePageSettings(w http.ResponseWriter, r *http.Request) {
	themeVal, _, err := sv.st.GetSetting(themeSettingKey)
	if err != nil {
		storeError(w, err)
		return
	}
	theme, ok := normalizeTheme(themeVal)
	if !ok {
		theme = themeAuto
	}
	strictVal, _, err := sv.st.GetSetting(redactStrictKey)
	if err != nil {
		storeError(w, err)
		return
	}
	strict, valid := normalizeRedactStrict(strictVal)
	if !valid {
		strict = "off"
	}

	// C15 (F-C14-01): echo the stored allow-list into the form so the
	// export-redaction setting is visible and editable.
	allowlistVal, _, err := sv.st.GetSetting(redactAllowlistKey)
	if err != nil {
		storeError(w, err)
		return
	}
	pc := sv.basePage("settings", "settings", "Settings", "page-settings")
	sv.renderPage(w, http.StatusOK, "page-settings", settingsPageData{
		pageCommon: pc,
		Theme:      theme,
		PageSize:   sv.getPageSize(),
		StrictVal:  strict == "on",
		Allowlist:  allowlistVal,
		Saved:      r.URL.Query().Get("saved") != "",
	})
}

// handleSettingsForm serves POST /settings (no-JS theme/page-size updates).
// The read-only guard in Handler() covers this path as well.
func (sv *Server) handleSettingsForm(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form encoding", http.StatusBadRequest)
		return
	}
	// Validate every field before persisting any (Oracle F1: atomic writes —
	// a request carrying one invalid value must not store the other).
	theme, themeOK := normalizeTheme(r.Form.Get("theme"))
	psRaw := strings.TrimSpace(r.Form.Get("page_size"))
	psOK, ps := true, 0
	if psRaw != "" {
		n, err := strconv.Atoi(psRaw)
		psOK, ps = err == nil && n >= minPageSize && n <= maxPageSize, n
	}
	// C08: strict export redaction checkbox. Absent submission means
	// unchecked -> "off"; any submitted value must be "on".
	strictVal, strictOK := "off", true
	if raw := strings.TrimSpace(r.Form.Get("redact_strict")); raw != "" {
		strictVal, strictOK = normalizeRedactStrict(raw)
	}

	// C15 (F-C14-01): redact_allowlist write path. An absent field means
	// "no change"; a submitted value (even empty) replaces the stored list.
	// Oracle C15 round-1 finding 4 (nit): r.Form also carries URL query
	// values, so a query param can supply the field, matching how the other
	// settings form fields (theme, page_size) already behave; JSON null on
	// the API path decodes to a nil *string and is likewise treated as
	// absent (no write). Both behaviors are intentional.
	allowlistVals, allowlistPresent := r.Form["redact_allowlist"]
	allowlistVal, allowlistOK := "", true
	if allowlistPresent {
		allowlistVal, allowlistOK = normalizeRedactAllowlist(strings.Join(allowlistVals, ","))
	}
	if !themeOK || !psOK || !strictOK || !allowlistOK {
		msg := "theme must be one of: light, dark, auto"
		switch {
		case !themeOK:
			msg = "theme must be one of: light, dark, auto"
		case !strictOK:
			msg = "redact_strict must be on or off"
		case !allowlistOK:
			msg = "redact_allowlist must be a comma-separated list of at most " + strconv.Itoa(maxAllowlistEntries) + " names, " + strconv.Itoa(maxAllowlistBytes) + " bytes total"
		case !psOK:
			msg = "page size must be an integer between " +
				strconv.Itoa(minPageSize) + " and " + strconv.Itoa(maxPageSize)
		}
		// Echo the submitted page size back so the user can correct it (F3).
		echo := sv.getPageSize()
		// Echo the rejected allow-list (control chars stripped) so the user
		// can correct it (C15: F-C14-01).
		echoAllow := strings.Map(func(r rune) rune {
			if r < 0x20 || (r >= 0x80 && r <= 0x9f) || r == 0x7f {
				return -1
			}
			return r
		}, strings.Join(allowlistVals, ","))
		if !allowlistPresent {
			if v, _, gerr := sv.st.GetSetting(redactAllowlistKey); gerr == nil {
				echoAllow = v
			}
		}
		if n, err := strconv.Atoi(psRaw); err == nil {
			echo = n
		}
		pc := sv.basePage("settings", "settings", "Settings", "page-settings")
		sv.renderPage(w, http.StatusBadRequest, "page-settings", settingsPageData{
			pageCommon: pc,
			Theme:      pc.Theme,
			PageSize:   echo,
			StrictVal:  strictVal == "on",
			Allowlist:  echoAllow,
			Failure:    msg,
		})
		return
	}
	if err := sv.st.SetSetting(themeSettingKey, theme); err != nil {
		storeError(w, err)
		return
	}
	if psRaw != "" {
		if err := sv.st.SetSetting(pageSizeKey, strconv.Itoa(clampPageSize(ps))); err != nil {
			storeError(w, err)
			return
		}
	}
	if err := sv.st.SetSetting(redactStrictKey, strictVal); err != nil {
		storeError(w, err)
		return
	}
	if allowlistPresent {
		if err := sv.st.SetSetting(redactAllowlistKey, allowlistVal); err != nil {
			storeError(w, err)
			return
		}
	}
	http.Redirect(w, r, "/settings?saved=1", http.StatusSeeOther)
}

// handleAPISettingsGet serves GET /api/settings.
func (sv *Server) handleAPISettingsGet(w http.ResponseWriter, r *http.Request) {
	m, err := sv.st.ListSettings()
	if err != nil {
		storeError(w, err)
		return
	}
	if m == nil {
		m = map[string]string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": m})
}

// handleAPISettingsPost serves POST /api/settings (JSON theme/page-size
// updates; blocked with 405 by the read-only guard).
func (sv *Server) handleAPISettingsPost(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Theme           *string `json:"theme"`
		PageSize        *int64  `json:"page_size"`
		RedactStrict    *string `json:"redact_strict"`
		RedactAllowlist *string `json:"redact_allowlist"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	// Validate every field before persisting any (Oracle F1: atomic writes).
	theme := ""
	if body.Theme != nil {
		var ok bool
		theme, ok = normalizeTheme(*body.Theme)
		if !ok {
			writeError(w, http.StatusBadRequest, "theme must be one of: light, dark, auto")
			return
		}
	}
	if body.PageSize != nil && (*body.PageSize < minPageSize || *body.PageSize > maxPageSize) {
		writeError(w, http.StatusBadRequest, "page_size must be between "+
			strconv.Itoa(minPageSize)+" and "+strconv.Itoa(maxPageSize))
		return
	}
	strictVal := ""
	if body.RedactStrict != nil {
		s, ok := normalizeRedactStrict(*body.RedactStrict)
		if !ok {
			writeError(w, http.StatusBadRequest, "redact_strict must be one of: on, off")
			return
		}
		strictVal = s
	}

	// C15 (F-C14-01): allow-list write path, validated before any persist.
	allowlistVal := ""
	if body.RedactAllowlist != nil {
		s, ok := normalizeRedactAllowlist(*body.RedactAllowlist)
		if !ok {
			writeError(w, http.StatusBadRequest, "redact_allowlist must be a comma-separated list of at most "+strconv.Itoa(maxAllowlistEntries)+" names, "+strconv.Itoa(maxAllowlistBytes)+" bytes total")
			return
		}
		allowlistVal = s
	}
	if body.Theme != nil {
		if err := sv.st.SetSetting(themeSettingKey, theme); err != nil {
			storeError(w, err)
			return
		}
	}
	if body.PageSize != nil {
		if err := sv.st.SetSetting(pageSizeKey, strconv.FormatInt(*body.PageSize, 10)); err != nil {
			storeError(w, err)
			return
		}
	}
	if body.RedactStrict != nil {
		if err := sv.st.SetSetting(redactStrictKey, strictVal); err != nil {
			storeError(w, err)
			return
		}
	}
	if body.RedactAllowlist != nil {
		if err := sv.st.SetSetting(redactAllowlistKey, allowlistVal); err != nil {
			storeError(w, err)
			return
		}
	}
	m, err := sv.st.ListSettings()
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": m})
}

// handleStylesCSS serves the compiled stylesheet (no build step: the CSS is
// embedded verbatim and uses custom properties for the theme tokens).
func (sv *Server) handleStylesCSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Write(stylesCSS)
}

// casesOrEmpty lists open cases, substituting an empty slice on error/nil so
// page fragments never iterate a nil slice.
func (sv *Server) casesOrEmpty() []store.Case {
	cases, err := sv.st.ListCases(false)
	if err != nil {
		log.Printf("c07: case list unavailable: %v", err)
		return []store.Case{}
	}
	if cases == nil {
		return []store.Case{}
	}
	return cases
}

// handleImportForm serves POST /import (no-JS import submission). The
// read-only guard in Handler() covers this path as well.
func (sv *Server) handleImportForm(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form encoding", http.StatusBadRequest)
		return
	}
	path := strings.TrimSpace(r.Form.Get("path"))
	if path == "" {
		pc := sv.basePage("import", "import", "Import evidence", "page-import")
		sv.renderPage(w, http.StatusBadRequest, "page-import", importPageData{
			pageCommon: pc, Cases: sv.casesOrEmpty(), Failure: "path is required",
		})
		return
	}
	if sv.evidenceDir == "" {
		pc := sv.basePage("import", "import", "Import evidence", "page-import")
		sv.renderPage(w, http.StatusServiceUnavailable, "page-import", importPageData{
			pageCommon: pc, Cases: sv.casesOrEmpty(), Failure: "evidence dir not configured", Path: path,
		})
		return
	}
	caseID := int64(0)
	if v := strings.TrimSpace(r.Form.Get("case_id")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			pc := sv.basePage("import", "import", "Import evidence", "page-import")
			sv.renderPage(w, http.StatusBadRequest, "page-import", importPageData{
				pageCommon: pc, Cases: sv.casesOrEmpty(), Failure: "case_id must be >= 0", Path: path,
			})
			return
		}
		caseID = n
	}
	res, err := importer.Import(sv.st, path, importer.Options{
		EvidenceDir: sv.evidenceDir, CaseID: caseID,
	})
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			pc := sv.basePage("import", "import", "Import evidence", "page-import")
			sv.renderPage(w, http.StatusNotFound, "page-import", importPageData{
				pageCommon: pc, Cases: sv.casesOrEmpty(), Failure: "source file not found", Path: path,
			})
			return
		}
		storeError(w, err)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/import?imported=%d", res.BatchID), http.StatusSeeOther)
}

// maxCount returns the largest group count, used to scale chart bar widths.
func maxCount(groups []store.TimelineGroup) int64 {
	var m int64
	for _, g := range groups {
		if g.Count > m {
			m = g.Count
		}
	}
	return m
}
