// Package web exposes the Chronicle HTTP API (JSON) and a minimal
// server-rendered UI. The listener is bound to loopback by the caller
// (cmd/chronicle) per plan D-6; this package never dials outbound.
//
// Read-only mode is enforced here as HTTP 405 on every mutating /api route,
// on top of the library-level guard (store.ErrReadOnly) and the SQLite-level
// SQLITE_OPEN_READONLY handle. Three layers, cheapest first.
package web

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"chronicle/internal/sqlite"
	"chronicle/internal/store"
)

//go:embed templates/*.tmpl
var tmplFS embed.FS

//go:embed static/app.js
var appJS []byte

// stylesCSS is the C07 stylesheet; theme tokens are CSS custom properties.
//
//go:embed static/styles.css
var stylesCSS []byte

// MaxBodyBytes caps JSON request bodies at 1 MiB.
const MaxBodyBytes = 1 << 20

// Server bundles the store with the HTTP handler.
type Server struct {
	st          *store.Store
	tmpl        *template.Template
	mux         *http.ServeMux
	evidenceDir string
}

// New builds the handler tree. The returned handler is safe for concurrent
// use; SQLite serialises writers internally (one-writer policy, plan D-8).
func New(st *store.Store) (*Server, error) {
	tmpl, err := template.ParseFS(tmplFS, "templates/*.tmpl")
	if err != nil {
		return nil, fmt.Errorf("web: parse templates: %w", err)
	}
	sv := &Server{st: st, tmpl: tmpl}
	mux := http.NewServeMux()

	// JSON API.
	mux.HandleFunc("GET /api/healthz", sv.handleHealthz)
	mux.HandleFunc("GET /api/cases", sv.handleListCases)
	mux.HandleFunc("POST /api/cases", sv.handleCreateCase)
	mux.HandleFunc("GET /api/cases/{id}", sv.handleGetCase)
	mux.HandleFunc("PATCH /api/cases/{id}", sv.handleUpdateCase)
	mux.HandleFunc("DELETE /api/cases/{id}", sv.handleDeleteCase)
	mux.HandleFunc("GET /api/cases/{id}/notes", sv.handleListNotes)
	mux.HandleFunc("POST /api/cases/{id}/notes", sv.handleCreateNote)
	mux.HandleFunc("PATCH /api/cases/{id}/notes/{noteID}", sv.handleUpdateNote)
	mux.HandleFunc("DELETE /api/cases/{id}/notes/{noteID}", sv.handleDeleteNote)
	mux.HandleFunc("GET /api/audit", sv.handleAudit)
	mux.HandleFunc("POST /api/imports", sv.handleImport)
	mux.HandleFunc("GET /api/imports", sv.handleListImports)
	mux.HandleFunc("GET /api/imports/running", sv.handleListRunningImports)
	mux.HandleFunc("GET /api/imports/{id}", sv.handleGetImport)
	mux.HandleFunc("POST /api/cases/{id}/associate", sv.handleAssociate)
	mux.HandleFunc("GET /api/events", sv.handleListEvents)
	mux.HandleFunc("GET /api/entities", sv.handleListEntities)
	mux.HandleFunc("GET /api/events/{id}/entities", sv.handleEventEntities)
	// C05: indexed timeline search, grouping, bookmarks, tombstone.
	mux.HandleFunc("GET /api/timeline/search", sv.handleTimelineSearch)
	mux.HandleFunc("GET /api/timeline/groups", sv.handleTimelineGroups)
	mux.HandleFunc("GET /api/bookmarks", sv.handleListBookmarks)
	mux.HandleFunc("POST /api/bookmarks", sv.handleCreateBookmark)
	mux.HandleFunc("DELETE /api/bookmarks/{id}", sv.handleDeleteBookmark)

	// C06 explainable correlations (plan §8): recompute + list derived rows,
	// plus the live findings list. Read-only mode 405s the POST via the C02
	// middleware (isMutating); the GETs pass through.
	mux.HandleFunc("POST /api/cases/{id}/correlations", sv.handleRecomputeCorrelations)
	mux.HandleFunc("GET /api/cases/{id}/correlations", sv.handleListCorrelations)
	mux.HandleFunc("GET /api/cases/{id}/findings", sv.handleListFindings)
	mux.HandleFunc("DELETE /api/events/{id}", sv.handleTombstoneEvent)

	// Server-rendered UI (Phase 1; React/TS migration deferred per plan §9).
	mux.HandleFunc("GET /{$}", sv.handleIndex)
	mux.HandleFunc("GET /cases/{id}", sv.handleCasePage)
	mux.HandleFunc("GET /static/app.js", sv.handleAppJS)

	// C07: accessible light/dark UI pages (cases, import, timeline,
	// findings, entities, charts, notes, settings).
	mux.HandleFunc("GET /import", sv.handlePageImport)
	mux.HandleFunc("POST /import", sv.handleImportForm)
	mux.HandleFunc("GET /timeline", sv.handlePageTimeline)
	mux.HandleFunc("GET /findings", sv.handlePageFindings)
	mux.HandleFunc("GET /entities", sv.handlePageEntities)
	mux.HandleFunc("GET /charts", sv.handlePageCharts)
	mux.HandleFunc("GET /notes", sv.handlePageNotes)
	mux.HandleFunc("GET /settings", sv.handlePageSettings)
	mux.HandleFunc("POST /settings", sv.handleSettingsForm)
	mux.HandleFunc("GET /static/styles.css", sv.handleStylesCSS)
	mux.HandleFunc("GET /api/settings", sv.handleAPISettingsGet)
	mux.HandleFunc("POST /api/settings", sv.handleAPISettingsPost)
	mux.HandleFunc("GET /api/export", sv.handleExport)

	sv.mux = mux
	return sv, nil
}

// Handler returns the root HTTP handler with the read-only guard applied.
func (sv *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Security headers ride every response class (Oracle F7): pages, JSON
		// endpoints, 404s and static assets all pass through this middleware.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", csp)
		if sv.st.ReadOnly() && isMutating(r.Method) && (strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/settings" || r.URL.Path == "/import") {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, "read-only mode: writes are disabled")
			return
		}
		sv.mux.ServeHTTP(w, r)
	})
}

func isMutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
		return true
	}
	return false
}

// ---- JSON plumbing ----------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// storeError maps store errors onto HTTP status codes.
func storeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, store.ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrReadOnly):
		// Defence in depth: the middleware should have caught this already.
		writeError(w, http.StatusMethodNotAllowed, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	// Strict parse: reject trailing data after the first JSON value.
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "trailing data after JSON body")
		return false
	}
	return true
}

func pathID(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id < 0 {
		writeError(w, http.StatusBadRequest, "invalid "+name)
		return 0, false
	}
	return id, true
}

// ---- API handlers -----------------------------------------------------

type caseReq struct {
	Title   *string `json:"title"`
	Summary *string `json:"summary"`
	Status  *string `json:"status"`
}

type noteReq struct {
	Author *string `json:"author"`
	Body   *string `json:"body"`
}

func (sv *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"sqlite":     sqlite.Version(),
		"read_only":  sv.st.ReadOnly(),
		"body_limit": MaxBodyBytes,
	})
}

func (sv *Server) handleListCases(w http.ResponseWriter, r *http.Request) {
	cases, err := sv.st.ListCases(false)
	if err != nil {
		storeError(w, err)
		return
	}
	if cases == nil {
		cases = []store.Case{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"cases": cases})
}

func (sv *Server) handleCreateCase(w http.ResponseWriter, r *http.Request) {
	var req caseReq
	if !decodeJSON(w, r, &req) {
		return
	}
	var title, summary string
	if req.Title != nil {
		title = *req.Title
	}
	if req.Summary != nil {
		summary = *req.Summary
	}
	c, err := sv.st.CreateCase(title, summary)
	if err != nil {
		storeError(w, err)
		return
	}
	w.Header().Set("Location", "/api/cases/"+strconv.FormatInt(c.ID, 10))
	writeJSON(w, http.StatusCreated, map[string]any{"case": c})
}

func (sv *Server) handleGetCase(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	c, err := sv.st.GetCase(id, false)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"case": c})
}

func (sv *Server) handleUpdateCase(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req caseReq
	if !decodeJSON(w, r, &req) {
		return
	}
	var upd store.CaseUpdate
	if req.Title != nil {
		upd.Title = req.Title
	}
	if req.Summary != nil {
		upd.Summary = req.Summary
	}
	if req.Status != nil {
		upd.Status = req.Status
	}
	c, err := sv.st.UpdateCase(id, upd)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"case": c})
}

func (sv *Server) handleDeleteCase(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if err := sv.st.DeleteCase(id); err != nil {
		storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (sv *Server) handleListNotes(w http.ResponseWriter, r *http.Request) {
	caseID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, err := sv.st.GetCase(caseID, false); err != nil {
		storeError(w, err)
		return
	}
	notes, err := sv.st.ListNotes(caseID, false)
	if err != nil {
		storeError(w, err)
		return
	}
	if notes == nil {
		notes = []store.Note{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"notes": notes})
}

func (sv *Server) handleCreateNote(w http.ResponseWriter, r *http.Request) {
	caseID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req noteReq
	if !decodeJSON(w, r, &req) {
		return
	}
	var author, body string
	if req.Author != nil {
		author = *req.Author
	}
	if req.Body != nil {
		body = *req.Body
	}
	n, err := sv.st.CreateNote(caseID, author, body)
	if err != nil {
		storeError(w, err)
		return
	}
	w.Header().Set("Location", "/api/cases/"+strconv.FormatInt(caseID, 10)+
		"/notes/"+strconv.FormatInt(n.ID, 10))
	writeJSON(w, http.StatusCreated, map[string]any{"note": n})
}

func (sv *Server) handleUpdateNote(w http.ResponseWriter, r *http.Request) {
	caseID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	noteID, ok := pathID(w, r, "noteID")
	if !ok {
		return
	}
	// Ownership check BEFORE mutation: a note id that exists but belongs
	// to another case must 404 without touching the row.
	n, err := sv.st.GetNote(noteID, false)
	if err != nil {
		storeError(w, err)
		return
	}
	if n.CaseID != caseID {
		writeError(w, http.StatusNotFound, "note not in this case")
		return
	}
	var req noteReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Body == nil {
		writeError(w, http.StatusBadRequest, "body is required")
		return
	}
	updated, err := sv.st.UpdateNote(noteID, *req.Body)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"note": updated})
}

func (sv *Server) handleDeleteNote(w http.ResponseWriter, r *http.Request) {
	caseID, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	noteID, ok := pathID(w, r, "noteID")
	if !ok {
		return
	}
	// Ownership check BEFORE mutation (see handleUpdateNote).
	n, err := sv.st.GetNote(noteID, false)
	if err != nil {
		storeError(w, err)
		return
	}
	if n.CaseID != caseID {
		writeError(w, http.StatusNotFound, "note not in this case")
		return
	}
	if err := sv.st.DeleteNote(noteID); err != nil {
		storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (sv *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if q := r.URL.Query().Get("limit"); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		if n > 10000 {
			n = 10000
		}
		limit = n
	}
	entries, err := sv.st.ListAudit(limit)
	if err != nil {
		storeError(w, err)
		return
	}
	if entries == nil {
		entries = []store.AuditEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// ---- UI handlers ------------------------------------------------------

type indexData struct {
	pageCommon
	Cases     []store.Case
	CaseCount int
}

type casePageData struct {
	pageCommon
	Case         store.Case
	Notes        []store.Note
	History      []store.NoteHistoryEntry
	CaseCount    int
	Correlations []correlationView
	Findings     []findingView
}

func (sv *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	cases, err := sv.st.ListCases(false)
	if err != nil {
		storeError(w, err)
		return
	}
	if cases == nil {
		cases = []store.Case{}
	}
	sv.renderPage(w, http.StatusOK, "page-index", indexData{
		pageCommon: sv.basePage("cases", "cases", "Chronicle", "page-index"),
		Cases:      cases, CaseCount: len(cases),
	})
}

func (sv *Server) handleCasePage(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		http.Error(w, "bad case id", http.StatusBadRequest)
		return
	}
	c, err := sv.st.GetCase(id, false)
	if err != nil {
		storeError(w, err)
		return
	}
	notes, err := sv.st.ListNotes(id, false)
	if err != nil {
		storeError(w, err)
		return
	}
	if notes == nil {
		notes = []store.Note{}
	}
	var hist []store.NoteHistoryEntry
	for _, n := range notes {
		h, err := sv.st.NoteHistory(n.ID)
		if err != nil {
			storeError(w, err)
			return
		}
		hist = append(hist, h...)
	}
	cases, _ := sv.st.ListCases(false)
	corrRows, err := sv.st.ListCorrelations(id)
	if err != nil {
		storeError(w, err)
		return
	}
	findRows, err := sv.st.ListFindings(id)
	if err != nil {
		storeError(w, err)
		return
	}
	sv.renderPage(w, http.StatusOK, "page-case", casePageData{
		pageCommon: sv.basePage("cases", fmt.Sprintf("case %d", c.ID), fmt.Sprintf("Case %d: %s", c.ID, c.Title), "page-case"),
		Case:       c, Notes: notes, History: hist, CaseCount: len(cases),
		Correlations: correlationViews(corrRows), Findings: findingViews(findRows),
	})
}

func (sv *Server) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := sv.tmpl.ExecuteTemplate(w, name, data); err != nil {
		// Headers may already be out; log-only fallback.
		log.Printf("template %s: %v", name, err)
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

func (sv *Server) handleAppJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Write(appJS)
}
