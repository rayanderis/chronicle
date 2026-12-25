package web

// C05 indexed timeline search endpoints (plan §8 C05):
//   GET   /api/timeline/search   FTS5 search + filters + keyset paging
//   GET   /api/timeline/groups   bucket counts (day/hour/kind/actor/outcome)
//   GET   /api/bookmarks         list live bookmarks (optional filters)
//   POST  /api/bookmarks         bookmark a live event (201)
//   DELETE /api/bookmarks/{id}   soft-delete a bookmark (204)
//   DELETE /api/events/{id}      tombstone an event (soft delete, D-5)
//
// The JSON API is the seam the C07 timeline UI renders against (plan §4);
// no HTML page is added for C05. Read-only mode passes the GETs through and
// 405s the mutations via the C02 middleware (isMutating).

import (
	"net/http"
	"net/url"
	"strconv"

	"chronicle/internal/store"
)

// c05IntParam parses an optional positive-integer query parameter.
// present is false when the parameter is absent; errMsg is non-empty when
// the value is present but malformed or non-positive.
func c05IntParam(q url.Values, key string) (val int64, present bool, errMsg string) {
	v := q.Get(key)
	if v == "" {
		return 0, false, ""
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0, false, key + " must be a positive integer"
	}
	return n, true, ""
}

// c05FillFilter maps the shared timeline query parameters onto a
// store.TimelineFilter. It reports false (and writes a 400) on bad input.
func (sv *Server) c05FillFilter(w http.ResponseWriter, r *http.Request) (store.TimelineFilter, bool) {
	q := r.URL.Query()
	var f store.TimelineFilter
	f.Q = q.Get("q")
	f.Kind = q.Get("kind")
	f.Actor = q.Get("actor")
	f.Outcome = q.Get("outcome")
	f.From = q.Get("from")
	f.To = q.Get("to")
	if v, present, bad := c05IntParam(q, "case_id"); bad != "" {
		writeError(w, http.StatusBadRequest, bad)
		return f, false
	} else if present {
		f.CaseID = &v
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "limit must be a positive integer")
			return f, false
		}
		f.Limit = n
	}
	f.Cursor = q.Get("cursor")
	return f, true
}

// handleTimelineSearch implements GET /api/timeline/search. The q parameter
// is sanitized in the store (literal tokens ANDed; glob characters cannot
// reach the index) and every row is joined back to events so tombstoned
// events never surface. Response: {"events": [...], "count": n,
// "next_cursor": "..."} — next_cursor is "" when the result set is
// exhausted.
func (sv *Server) handleTimelineSearch(w http.ResponseWriter, r *http.Request) {
	f, ok := sv.c05FillFilter(w, r)
	if !ok {
		return
	}
	rows, next, err := sv.st.SearchEvents(f)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events":      rows,
		"count":       len(rows),
		"next_cursor": next,
	})
}

// handleTimelineGroups implements GET /api/timeline/groups. The by
// parameter is whitelisted in the store (day/hour/kind/actor/outcome);
// anything else is ErrInvalid → 400. Response: {"groups": [...], "count": n}.
func (sv *Server) handleTimelineGroups(w http.ResponseWriter, r *http.Request) {
	by := r.URL.Query().Get("by")
	if by == "" {
		writeError(w, http.StatusBadRequest, "by is required")
		return
	}
	f, ok := sv.c05FillFilter(w, r)
	if !ok {
		return
	}
	groups, err := sv.st.GroupTimeline(f, by)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups, "count": len(groups)})
}

// handleListBookmarks implements GET /api/bookmarks with optional event_id
// and case_id filters. Only bookmarks whose event is live are returned
// (the store joins events and filters deleted_at IS NULL).
func (sv *Server) handleListBookmarks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f store.BookmarkFilter
	if v, present, bad := c05IntParam(q, "event_id"); bad != "" {
		writeError(w, http.StatusBadRequest, bad)
		return
	} else if present {
		f.EventID = &v
	}
	if v, present, bad := c05IntParam(q, "case_id"); bad != "" {
		writeError(w, http.StatusBadRequest, bad)
		return
	} else if present {
		f.CaseID = &v
	}
	bookmarks, err := sv.st.ListBookmarks(f)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bookmarks": bookmarks, "count": len(bookmarks)})
}

// handleCreateBookmark implements POST /api/bookmarks. Body:
// {"event_id": n, "label": "..."}. The bookmark inherits the event's
// case provenance; the label is trimmed in the store. 201 on success,
// 404 when the event does not exist or is tombstoned.
func (sv *Server) handleCreateBookmark(w http.ResponseWriter, r *http.Request) {
	var body struct {
		EventID int64  `json:"event_id"`
		Label   string `json:"label"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	b, err := sv.st.CreateBookmark(body.EventID, body.Label)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"bookmark": b})
}

// handleDeleteBookmark implements DELETE /api/bookmarks/{id}. Soft delete;
// 404 when the bookmark does not exist or is already tombstoned.
func (sv *Server) handleDeleteBookmark(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if err := sv.st.DeleteBookmark(id); err != nil {
		storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleTombstoneEvent implements DELETE /api/events/{id}. Soft delete per
// D-5: the row is preserved, live reads filter deleted_at IS NULL, and the
// FTS5 index entry is removed so tombstoned events never surface in search.
// 404 when the event does not exist or is already tombstoned.
func (sv *Server) handleTombstoneEvent(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if err := sv.st.TombstoneEvent(id); err != nil {
		storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
