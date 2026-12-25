package web

// C03 import API: POST /api/imports runs the streaming import pipeline
// over a server-local file, GET /api/imports lists batches, and
// POST /api/cases/{id}/associate links batches (or a time range) to a
// case in one audited transaction (plan §4 case-association flow).
//
// All mutating routes are covered by the read-only middleware in Handler()
// (405) on top of the store-level guard.

import (
	"errors"
	"io/fs"
	"net/http"
	"strings"

	"chronicle/internal/importer"
	"chronicle/internal/store"
)

// SetEvidenceDir configures where byte-preserved originals are stored.
// An empty evidence dir makes POST /api/imports fail closed (503).
func (sv *Server) SetEvidenceDir(dir string) { sv.evidenceDir = dir }

type importReq struct {
	Path   string `json:"path"`
	CaseID *int64 `json:"case_id"`
}

type associateReq struct {
	BatchIDs  []int64 `json:"batch_ids"`
	TimeStart string  `json:"time_start"`
	TimeEnd   string  `json:"time_end"`
}

func (sv *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	var req importReq
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Path = strings.TrimSpace(req.Path)
	if req.Path == "" {
		writeError(w, http.StatusBadRequest, "path is required")
		return
	}
	if sv.evidenceDir == "" {
		writeError(w, http.StatusServiceUnavailable, "evidence dir not configured")
		return
	}
	caseID := int64(0)
	if req.CaseID != nil {
		if *req.CaseID < 0 {
			writeError(w, http.StatusBadRequest, "case_id must be >= 0")
			return
		}
		caseID = *req.CaseID
	}
	res, err := importer.Import(sv.st, req.Path, importer.Options{
		EvidenceDir: sv.evidenceDir,
		CaseID:      caseID,
	})
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			writeError(w, http.StatusNotFound, "source file not found")
			return
		}
		storeError(w, err)
		return
	}
	if res.Reused {
		writeJSON(w, http.StatusOK, res)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (sv *Server) handleListImports(w http.ResponseWriter, r *http.Request) {
	batches, err := sv.st.ListBatches()
	if err != nil {
		storeError(w, err)
		return
	}
	if batches == nil {
		batches = []store.ImportBatch{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"batches": batches})
}

func (sv *Server) handleListRunningImports(w http.ResponseWriter, r *http.Request) {
	batches, err := sv.st.ListRunningBatches()
	if err != nil {
		storeError(w, err)
		return
	}
	if batches == nil {
		batches = []store.ImportBatch{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"batches": batches})
}

func (sv *Server) handleGetImport(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	b, err := sv.st.GetBatch(id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

// handleAssociate implements the plan §4 case-association flow: batch ids
// or an inclusive RFC3339 time range, applied in one audited transaction.
func (sv *Server) handleAssociate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req associateReq
	if !decodeJSON(w, r, &req) {
		return
	}
	var (
		updated int64
		err     error
	)
	switch {
	case len(req.BatchIDs) > 0:
		updated, err = sv.st.AssociateBatchesToCase(id, req.BatchIDs)
	case req.TimeStart != "" && req.TimeEnd != "":
		updated, err = sv.st.AssociateTimeRangeToCase(id, req.TimeStart, req.TimeEnd)
	default:
		writeError(w, http.StatusBadRequest, "batch_ids or time_start+time_end required")
		return
	}
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events_updated": updated})
}
