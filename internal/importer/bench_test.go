package importer

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"chronicle/internal/store"
)

// genBenchCSV writes n synthetic rows with distinct content (so no intra-file
// dedupe) and returns the path. Rows mirror dataset 01's layout.
func genBenchCSV(tb testing.TB, dir string, n int) string {
	tb.Helper()
	path := filepath.Join(dir, "bench.csv")
	f, err := os.Create(path)
	if err != nil {
		tb.Fatal(err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	if _, err := fmt.Fprintf(w, "timestamp,user,src_ip,client,action,result,reason\n"); err != nil {
		tb.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := fmt.Fprintf(w, "2026-12-14T%02d:%02d:%02dZ,user-%d,198.51.100.%d,client-%d,connect,success,\n",
			(i/3600)%24, (i/60)%60, i%60, i, i%256, i); err != nil {
			tb.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		tb.Fatal(err)
	}
	if err := f.Close(); err != nil {
		tb.Fatal(err)
	}
	return path
}

// BenchmarkImportThroughput measures bulk import rate against the plan §8
// gate (>= 5,000 events/s). Run: go test -run=^$ -bench=BenchmarkImportThroughput -benchtime=3x ./internal/importer/
func BenchmarkImportThroughput(b *testing.B) {
	const n = 50000
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		dir := b.TempDir()
		path := genBenchCSV(b, dir, n)
		st, err := store.Open(store.Options{Path: filepath.Join(dir, "bench.db")})
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		start := time.Now()
		res, err := Import(st, path, Options{EvidenceDir: filepath.Join(dir, "evidence")})
		elapsed := time.Since(start)
		b.StopTimer()
		st.Close()
		if err != nil {
			b.Fatal(err)
		}
		if res.Events != n {
			b.Fatalf("loaded %d events, want %d", res.Events, n)
		}
		b.ReportMetric(float64(n)/elapsed.Seconds(), "events/s")
	}
}
