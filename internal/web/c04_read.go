package web

// C04 D-14 read endpoints. The JSON API is the seam the C07 timeline UI
// renders against (plan §4): events with half-open uncertainty intervals,
// entities with live-event counts, and per-event entity links. Read-only
// mode allows these GETs (C02 middleware passes them through).

import (
	"net/http"
	"strconv"

	"chronicle/internal/store"
)

// handleListEvents implements GET /api/events with filters case_id,
// batch_id, kind and limit (default 100, cap 1000). Tombstoned events
// are filtered out in the store query (C04 D-14).
func (sv *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f store.EventFilter
	if v := q.Get("case_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "case_id must be a positive integer")
			return
		}
		f.CaseID = &id
	}
	if v := q.Get("batch_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "batch_id must be a positive integer")
			return
		}
		f.BatchID = id
	}
	f.Kind = q.Get("kind")
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		f.Limit = n
	}
	events, err := sv.st.ListEvents(f)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "count": len(events)})
}

// handleListEntities implements GET /api/entities with live-event counts
// per entity (correlated subquery, C04 D-14).
func (sv *Server) handleListEntities(w http.ResponseWriter, r *http.Request) {
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		limit = n
	}
	entities, err := sv.st.ListEntitiesWithCounts(limit)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entities": entities, "count": len(entities)})
}

// handleEventEntities implements GET /api/events/{id}/entities. Unknown
// OR tombstoned events both yield 404 (C04 D-14: a tombstoned event is
// no longer part of the timeline).
func (sv *Server) handleEventEntities(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	_, err := sv.st.GetEvent(id)
	if err != nil {
		storeError(w, err)
		return
	}
	links, err := sv.st.ListEventEntities(id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entities": links, "count": len(links)})
}
