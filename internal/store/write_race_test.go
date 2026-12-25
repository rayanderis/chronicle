package store

import (
	"fmt"
	"sync"
	"testing"
)

// TestConcurrentWriteIDIntegrity is the C04 M3 regression (independent Oracle
// review, run 20): LastInsertRowID()/Changes() are connection-global reads
// that run in a separate critical section from the write they describe, and
// Transaction does not hold db.mu across fn. Without a store-level write
// mutex, a concurrent writer can slip its INSERT between LoadEvents's INSERT
// and its LastInsertRowID read (and vice versa), mis-linking event IDs and
// note IDs. With the store write mutex every write serializes, so every
// returned ID must resolve to exactly the row that was written.
func TestConcurrentWriteIDIntegrity(t *testing.T) {
	s := openRW(t)
	c, err := s.CreateCase("synthetic race case", "ID integrity regression")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}

	const rounds = 40
	const perWorker = 15
	const loaders = 2
	const noteWriters = 2

	var mu sync.Mutex
	corrupt := ""
	inserted := map[string]bool{}
	recordCorruption := func(format string, args ...any) {
		mu.Lock()
		if corrupt == "" {
			corrupt = fmt.Sprintf(format, args...)
		}
		mu.Unlock()
	}
	corrupted := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return corrupt != ""
	}

	for round := 0; round < rounds && !corrupted(); round++ {
		batchID, err := s.BeginBatch("synthetic", fmt.Sprintf("/synthetic/race-round-%d.csv", round), "sha256synthetic", 1024)
		if err != nil {
			t.Fatalf("round %d: BeginBatch: %v", round, err)
		}
		var wg sync.WaitGroup
		for w := 0; w < loaders; w++ {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				events := make([]Event, perWorker)
				for i := range events {
					raw := fmt.Sprintf("race raw %d w%d e%d", round, worker, i)
					events[i] = Event{
						Kind:          "synthetic",
						RawText:       raw,
						OccurredAt:    "2026-03-01T12:00:00Z",
						SourceLocator: fmt.Sprintf("race-%d-%d-%d", round, worker, i),
						ContentHash:   fmt.Sprintf("race-hash-%d-%d-%d", round, worker, i),
					}
					mu.Lock()
					inserted[raw] = true
					mu.Unlock()
				}
				results, err := s.LoadEvents(batchID, "", events, nil)
				if err != nil {
					t.Errorf("round %d loader %d: LoadEvents: %v", round, worker, err)
					return
				}
				for _, res := range results {
					if res.Status != RecordOK {
						continue
					}
					ev, err := s.GetEvent(res.EventID)
					if err != nil {
						recordCorruption("loader %d: EventID %d does not resolve: %v", worker, res.EventID, err)
						return
					}
					mu.Lock()
					ok := inserted[ev.RawText]
					mu.Unlock()
					if !ok {
						recordCorruption("loader %d: EventID %d resolves to unexpected raw text %q", worker, res.EventID, ev.RawText)
						return
					}
				}
			}(w)
		}
		for w := 0; w < noteWriters; w++ {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				for i := 0; i < perWorker; i++ {
					body := fmt.Sprintf("race note %d w%d n%d", round, worker, i)
					n, err := s.CreateNote(c.ID, "race", body)
					if err != nil {
						t.Errorf("round %d note writer %d: CreateNote: %v", round, worker, err)
						return
					}
					got, err := s.GetNote(n.ID, false)
					if err != nil {
						recordCorruption("note writer %d: note ID %d does not resolve: %v", worker, n.ID, err)
						return
					}
					if got.Body != body {
						recordCorruption("note writer %d: note ID %d has body %q, want %q", worker, n.ID, got.Body, body)
						return
					}
				}
			}(w)
		}
		wg.Wait()
		if err := s.FinishBatch(batchID, BatchDone, "{}"); err != nil {
			t.Fatalf("round %d: FinishBatch: %v", round, err)
		}
	}
	if corrupt != "" {
		t.Fatalf("connection-global ID integrity violated: %s", corrupt)
	}
}
