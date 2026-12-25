package importer

// C10 performance gate harness (docs/plan.md §8).
//
// Every benchmark maps 1:1 onto a §8 gate row:
//
//	gate                        benchmark                   target
//	bulk import throughput        BenchmarkC10ImportSweep     >= 5,000 events/s sustained
//	1M import wall time           BenchmarkC10ImportSweep     <= 600 s
//	RSS during 1M import          BenchmarkC10ImportSweep     <= 1.5 GB (VmHWM)
//	timeline query p95            BenchmarkC10TimelineQuery    <= 50 ms @ 1M
//	FTS5 search p95               BenchmarkC10FTSSearch        <= 100 ms @ 1M
//	correlation job 100k          BenchmarkC10Correlate100k    <= 30 s
//	startup open+quick_check      BenchmarkC10Startup           <= 2 s
//
// Fixtures are synthetic and generated in-process (no network, no third-party
// data). Timestamps are strictly monotonic at C10_RATE events/s (default 10)
// so temporal-proximity correlation is meaningful and one-hour timeline windows
// contain a realistic slice of the dataset.
//
// Seeded databases are cached under C10_SEED_DIR (default os.TempDir()) and
// reused across benchmark groups and script runs; C10_FORCE_RESEED=1 rebuilds.
// Run each gate group in its own `go test` process (scripts/bench_c10.sh) so
// VmHWM (peak RSS) attribution stays clean.

import (
	"bufio"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"chronicle/internal/correlate"
	"chronicle/internal/store"
)

const (
	c10BaseTS  = "2026-01-01T00:00:00Z" // fixed synthetic epoch
	c10Actions = "connect deny accept drop"
)

// c10EnvInt reads a positive-integer environment knob with a default.
func c10EnvInt(tb testing.TB, key string, def int) int {
	tb.Helper()
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		tb.Fatalf("invalid %s=%q: want a positive integer", key, v)
	}
	return n
}

// c10EnvSizes parses the comma-separated C10_SIZES knob (ascending order).
func c10EnvSizes(tb testing.TB, def string) []int {
	tb.Helper()
	s := os.Getenv("C10_SIZES")
	if strings.TrimSpace(s) == "" {
		s = def
	}
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n <= 0 {
			tb.Fatalf("invalid C10_SIZES entry %q", part)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		tb.Fatal("C10_SIZES is empty")
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// c10GenCSV writes n synthetic auth-log CSV rows with strictly monotonic
// timestamps at `rate` events/second. Columns match internal/importer/csv.go:
// timestamp,user,src_ip,client,action,result,reason.
func c10GenCSV(tb testing.TB, path string, n, actors, ipPool, clientPool, rate int) {
	tb.Helper()
	if rate <= 0 {
		rate = 10
	}
	base, err := time.Parse(time.RFC3339, c10BaseTS)
	if err != nil {
		tb.Fatalf("c10: bad base timestamp: %v", err)
	}
	actions := strings.Split(c10Actions, " ")
	f, err := os.Create(path)
	if err != nil {
		tb.Fatalf("c10: create %s: %v", path, err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	fmt.Fprintln(w, "timestamp,user,src_ip,client,action,result,reason")
	for i := 0; i < n; i++ {
		ts := base.Add(time.Duration(int64(i)/int64(rate)) * time.Second)
		result := "success"
		if i%2 == 1 {
			result = "failure"
		}
		fmt.Fprintf(w, "%s,user-%d,198.51.%d.%d,client-%d,%s,%s,\n",
			ts.Format(time.RFC3339),
			i%actors,
			(i%ipPool)/256, (i%ipPool)%256,
			i%clientPool,
			actions[i%len(actions)],
			result)
	}
	if err := w.Flush(); err != nil {
		tb.Fatalf("c10: flush %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		tb.Fatalf("c10: close %s: %v", path, err)
	}
}

// c10StatusKB reads a kB field (e.g. VmHWM, VmRSS) from /proc/self/status.
func c10StatusKB(field string) int64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, field+":") {
			fields := strings.Fields(strings.TrimPrefix(line, field+":"))
			if len(fields) > 0 {
				if v, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
					return v
				}
			}
		}
	}
	return 0
}

// c10Pct returns the p* percentile (nearest-rank, ceil) of durs.
func c10Pct(durs []time.Duration, p float64) time.Duration {
	if len(durs) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), durs...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	idx := int(math.Ceil(p*float64(len(s)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(s) {
		idx = len(s) - 1
	}
	return s[idx]
}

// c10Verdict maps a boolean to the canonical PASS/FAIL token.
func c10Verdict(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}

// c10GateLog emits the canonical one-line gate verdict that
// scripts/bench_c10.sh aggregates into the evidence summary.
func c10GateLog(b *testing.B, gate, target string, measured float64, unit, verdict string) {
	b.Logf("C10-GATE gate=%s target=%s measured=%.6g unit=%s result=%s", gate, target, measured, unit, verdict)
}

// c10SeedDir is where seeded databases persist across runs.
func c10SeedDir() string {
	if d := strings.TrimSpace(os.Getenv("C10_SEED_DIR")); d != "" {
		return d
	}
	return os.TempDir()
}

// c10SeedDB returns (dbPath, caseID) for a database seeded with exactly n
// synthetic events in one case. Seeded files persist under C10_SEED_DIR and are
// reused across processes; C10_FORCE_RESEED=1 forces a rebuild.
func c10SeedDB(tb testing.TB, tag string, n, actors, ipPool, clientPool, rate int) (string, int64) {
	tb.Helper()
	key := fmt.Sprintf("%s-n%d-a%d-i%d-c%d-r%d", tag, n, actors, ipPool, clientPool, rate)
	dbPath := filepath.Join(c10SeedDir(), "chronicle-c10-"+key+".db")
	sidecar := dbPath + ".caseid"
	if os.Getenv("C10_FORCE_RESEED") != "1" {
		if _, err := os.Stat(dbPath); err == nil {
			if raw, err := os.ReadFile(sidecar); err == nil {
				if id, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); err == nil && id > 0 {
					tb.Logf("C10 seed reuse: %s (case %d)", dbPath, id)
					return dbPath, id
				}
			}
			tb.Logf("C10 seed %s: db present but sidecar missing/corrupt; reseeding", key)
		}
	}
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm", sidecar, dbPath + ".csv", dbPath + ".evidence"} {
		os.RemoveAll(p)
	}
	csv := dbPath + ".csv"
	genStart := time.Now()
	c10GenCSV(tb, csv, n, actors, ipPool, clientPool, rate)
	tb.Logf("C10 seed %s: generated %d rows in %s", key, n, time.Since(genStart).Round(time.Millisecond))
	st, err := store.Open(store.Options{Path: dbPath})
	if err != nil {
		tb.Fatalf("c10 seed: open %s: %v", dbPath, err)
	}
	c, err := st.CreateCase("C10 seed "+tag, "synthetic seed for plan §8 performance gates")
	if err != nil {
		st.Close()
		tb.Fatalf("c10 seed: create case: %v", err)
	}
	impStart := time.Now()
	res, err := Import(st, csv, Options{EvidenceDir: dbPath + ".evidence", CaseID: c.ID})
	if err != nil {
		st.Close()
		tb.Fatalf("c10 seed: import %s: %v", csv, err)
	}
	if res.Events != int64(n) {
		st.Close()
		tb.Fatalf("c10 seed %s: import loaded %d events, want %d", key, res.Events, n)
	}
	got, err := st.CountEventsByCase(c.ID)
	if err != nil || got != int64(n) {
		st.Close()
		tb.Fatalf("c10 seed %s: CountEventsByCase=%d err=%v want %d", key, got, err, n)
	}
	if err := st.Close(); err != nil {
		tb.Logf("c10 seed: close: %v", err)
	}
	if err := os.WriteFile(sidecar, []byte(strconv.FormatInt(c.ID, 10)), 0o644); err != nil {
		tb.Fatalf("c10 seed: sidecar: %v", err)
	}
	tb.Logf("C10 seed %s: imported %d events in %s", key, n, time.Since(impStart).Round(time.Millisecond))
	return dbPath, c.ID
}

// BenchmarkC10ImportSweep measures §8 bulk-import gates across C10_SIZES.
// Each size runs in a fresh database (b.TempDir) so measurements are
// independent; the script driver gives each size its own process for clean
// VmHWM attribution.
func BenchmarkC10ImportSweep(b *testing.B) {
	actors := c10EnvInt(b, "C10_ACTORS", 500)
	ipPool := c10EnvInt(b, "C10_IP_POOL", 256)
	clientPool := c10EnvInt(b, "C10_CLIENT_POOL", 64)
	rate := c10EnvInt(b, "C10_RATE", 10)
	for _, n := range c10EnvSizes(b, "1000,10000,100000,1000000") {
		n := n
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			dir := b.TempDir()
			csv := filepath.Join(dir, "in.csv")
			genStart := time.Now()
			c10GenCSV(b, csv, n, actors, ipPool, clientPool, rate)
			gen := time.Since(genStart)
			st, err := store.Open(store.Options{Path: filepath.Join(dir, "c10.db")})
			if err != nil {
				b.Fatalf("c10 sweep: open: %v", err)
			}
			defer st.Close()
			c, err := st.CreateCase("import-sweep", "synthetic")
			if err != nil {
				b.Fatalf("c10 sweep: create case: %v", err)
			}
			t0 := time.Now()
			res, err := Import(st, csv, Options{EvidenceDir: filepath.Join(dir, "evidence"), CaseID: c.ID})
			wall := time.Since(t0)
			if err != nil {
				b.Fatalf("c10 sweep: import: %v", err)
			}
			if res.Events != int64(n) {
				b.Fatalf("c10 sweep n=%d: loaded %d events, want %d", n, res.Events, n)
			}
			throughput := float64(n) / wall.Seconds()
			hwmMiB := float64(c10StatusKB("VmHWM")) / 1024.0
			b.ReportMetric(throughput, "events/s")
			b.ReportMetric(wall.Seconds(), "wall-sec")
			b.ReportMetric(gen.Seconds(), "fixture-gen-sec")
			b.ReportMetric(hwmMiB, "peak-rss-MiB")
			b.Logf("C10 import n=%d: %d events in %s (%.0f events/s), peak VmHWM %.0f MiB, fixture gen %s, duplicates=%d quarantined=%d",
				n, n, wall.Round(time.Millisecond), throughput, hwmMiB, gen.Round(time.Millisecond), res.Duplicates, res.Quarantined)
			if n >= 100000 {
				c10GateLog(b, "bulk-import-throughput", ">=5000 events/s sustained", throughput, "events/s", c10Verdict(throughput >= 5000))
			}
			if n >= 1000000 {
				c10GateLog(b, "import-wall-1m", "<=600 s", wall.Seconds(), "seconds", c10Verdict(wall.Seconds() <= 600))
				c10GateLog(b, "import-rss-1m", "<=1536 MiB", hwmMiB, "MiB", c10Verdict(hwmMiB <= 1536))
			}
		})
	}
}

// BenchmarkC10TimelineQuery measures the §8 timeline gate: one-hour windows
// over a case-scoped dataset (C10_QUERY_N events, default 1M), LIMIT 1000,
// p95 <= 50 ms. Windows step through the dataset's time span.
func BenchmarkC10TimelineQuery(b *testing.B) {
	n := c10EnvInt(b, "C10_QUERY_N", 1000000)
	actors := c10EnvInt(b, "C10_ACTORS", 500)
	rate := c10EnvInt(b, "C10_RATE", 10)
	iters := c10EnvInt(b, "C10_QUERY_ITERS", 300)
	dbPath, caseID := c10SeedDB(b, "queries", n, actors, 256, 64, rate)
	st, err := store.Open(store.Options{Path: dbPath})
	if err != nil {
		b.Fatalf("c10 timeline: open seeded db: %v", err)
	}
	defer st.Close()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	spanHours := int64(n) / int64(rate) / 3600
	if spanHours < 1 {
		spanHours = 1
	}
	cid := caseID
	durs := make([]time.Duration, 0, iters)
	empty := 0
	for it := 0; it < iters; it++ {
		wStart := base.Add(time.Duration((it%int(spanHours))*3600) * time.Second)
		f := store.TimelineFilter{
			CaseID: &cid,
			From:   wStart.Format(time.RFC3339),
			To:     wStart.Add(time.Hour).Format(time.RFC3339),
			Limit:  1000,
		}
		t0 := time.Now()
		rows, _, err := st.SearchEvents(f)
		durs = append(durs, time.Since(t0))
		if err != nil {
			b.Fatalf("c10 timeline query %d: %v", it, err)
		}
		if len(rows) == 0 {
			empty++
		}
	}
	b.ReportMetric(c10Pct(durs, 0.50).Seconds(), "p50-sec")
	b.ReportMetric(c10Pct(durs, 0.95).Seconds(), "p95-sec")
	b.ReportMetric(c10Pct(durs, 0.99).Seconds(), "p99-sec")
	b.ReportMetric(durs[len(durs)-1].Seconds(), "max-sec")
	p95ms := float64(c10Pct(durs, 0.95)) / float64(time.Millisecond)
	b.Logf("C10 timeline query: %d iters over n=%d, empty windows=%d, p50=%s p95=%s p99=%s max=%s",
		iters, n, empty,
		c10Pct(durs, 0.50).Round(time.Microsecond), c10Pct(durs, 0.95).Round(time.Microsecond),
		c10Pct(durs, 0.99).Round(time.Microsecond), maxDur(durs))
	c10GateLog(b, "timeline-query-p95", "<=50 ms", p95ms, "ms", c10Verdict(p95ms <= 50))
}

// BenchmarkC10FTSSearch measures the §8 FTS5 gate at scale. Three query
// shapes are measured: two selective (one entity token each) and one broad
// (an action token matching ~25% of rows). The gate is applied per shape.
func BenchmarkC10FTSSearch(b *testing.B) {
	n := c10EnvInt(b, "C10_QUERY_N", 1000000)
	actors := c10EnvInt(b, "C10_ACTORS", 500)
	rate := c10EnvInt(b, "C10_RATE", 10)
	iters := c10EnvInt(b, "C10_FTS_ITERS", 60)
	dbPath, _ := c10SeedDB(b, "queries", n, actors, 256, 64, rate)
	st, err := store.Open(store.Options{Path: dbPath})
	if err != nil {
		b.Fatalf("c10 fts: open seeded db: %v", err)
	}
	defer st.Close()
	queries := []struct{ name, q string }{
		{"selective-user", "user-42"},
		{"selective-ip", "198.51.0.7"},
		{"broad-action", "connect"},
	}
	for _, qc := range queries {
		durs := make([]time.Duration, 0, iters)
		matched := 0
		for it := 0; it < iters; it++ {
			f := store.TimelineFilter{Q: qc.q, Limit: 1000}
			t0 := time.Now()
			rows, _, err := st.SearchEvents(f)
			durs = append(durs, time.Since(t0))
			if err != nil {
				b.Fatalf("c10 fts query %q iter %d: %v", qc.q, it, err)
			}
			if it == 0 {
				matched = len(rows)
			}
		}
		b.ReportMetric(c10Pct(durs, 0.50).Seconds(), "p50-sec")
		b.ReportMetric(c10Pct(durs, 0.95).Seconds(), "p95-sec")
		b.ReportMetric(c10Pct(durs, 0.99).Seconds(), "p99-sec")
		p95ms := float64(c10Pct(durs, 0.95)) / float64(time.Millisecond)
		b.Logf("C10 fts %s: q=%q %d iters, first-iter rows=%d, p50=%s p95=%s p99=%s max=%s",
			qc.name, qc.q, iters, matched,
			c10Pct(durs, 0.50).Round(time.Microsecond), c10Pct(durs, 0.95).Round(time.Microsecond),
			c10Pct(durs, 0.99).Round(time.Microsecond), maxDur(durs))
		c10GateLog(b, "fts-search-p95-"+qc.name, "<=100 ms", p95ms, "ms", c10Verdict(p95ms <= 100))
	}
}

// BenchmarkC10Startup measures the §8 startup gate: open (migrations no-op +
// fail-closed PRAGMA quick_check) on a 1M-event database, p95 <= 2 s.
func BenchmarkC10Startup(b *testing.B) {
	n := c10EnvInt(b, "C10_QUERY_N", 1000000)
	actors := c10EnvInt(b, "C10_ACTORS", 500)
	rate := c10EnvInt(b, "C10_RATE", 10)
	iters := c10EnvInt(b, "C10_STARTUP_ITERS", 10)
	dbPath, caseID := c10SeedDB(b, "queries", n, actors, 256, 64, rate)
	durs := make([]time.Duration, 0, iters)
	for it := 0; it < iters; it++ {
		t0 := time.Now()
		st, err := store.Open(store.Options{Path: dbPath})
		durs = append(durs, time.Since(t0))
		if err != nil {
			b.Fatalf("c10 startup open %d: %v", it, err)
		}
		if _, err := st.CountEventsByCase(caseID); err != nil {
			st.Close()
			b.Fatalf("c10 startup verify %d: %v", it, err)
		}
		st.Close()
	}
	b.ReportMetric(c10Pct(durs, 0.50).Seconds(), "p50-sec")
	b.ReportMetric(c10Pct(durs, 0.95).Seconds(), "p95-sec")
	b.ReportMetric(maxDur(durs).Seconds(), "max-sec")
	p95s := c10Pct(durs, 0.95).Seconds()
	b.Logf("C10 startup: %d opens of n=%d db, p50=%s p95=%s max=%s",
		iters, n, c10Pct(durs, 0.50).Round(time.Millisecond), c10Pct(durs, 0.95).Round(time.Millisecond), maxDur(durs).Round(time.Millisecond))
	c10GateLog(b, "startup-open-quickcheck", "<=2 s", p95s, "seconds", c10Verdict(p95s <= 2))
}

// BenchmarkC10Correlate100k measures the §8 correlation gate on 100k events:
// the full job shape used by internal/web/c06.go — CorrelationInput +
// correlate.Compute + ReplaceCorrelations. Default options (window 60s,
// MaxProximityActors 512, MinProximity 2).
func BenchmarkC10Correlate100k(b *testing.B) {
	n := c10EnvInt(b, "C10_CORR_N", 100000)
	actors := c10EnvInt(b, "C10_ACTORS", 500)
	rate := c10EnvInt(b, "C10_RATE", 10)
	iters := c10EnvInt(b, "C10_CORR_ITERS", 3)
	dbPath, caseID := c10SeedDB(b, "correlate", n, actors, 256, 64, rate)
	st, err := store.Open(store.Options{Path: dbPath})
	if err != nil {
		b.Fatalf("c10 correlate: open seeded db: %v", err)
	}
	defer st.Close()
	totals := make([]time.Duration, 0, iters)
	inputs := make([]time.Duration, 0, iters)
	compares := make([]time.Duration, 0, iters)
	replaces := make([]time.Duration, 0, iters)
	rows := 0
	for it := 0; it < iters; it++ {
		t0 := time.Now()
		events, err := st.CorrelationInput(caseID)
		input := time.Since(t0)
		if err != nil {
			b.Fatalf("c10 correlate input %d: %v", it, err)
		}
		t0 = time.Now()
		crows := correlate.Compute(events, correlate.Options{})
		compute := time.Since(t0)
		t0 = time.Now()
		if err := st.ReplaceCorrelations(caseID, crows); err != nil {
			b.Fatalf("c10 correlate replace %d: %v", it, err)
		}
		replace := time.Since(t0)
		inputs = append(inputs, input)
		compares = append(compares, compute)
		replaces = append(replaces, replace)
		totals = append(totals, input+compute+replace)
		rows = len(crows)
	}
	b.ReportMetric(c10Pct(totals, 0.50).Seconds(), "p50-sec")
	b.ReportMetric(c10Pct(totals, 0.95).Seconds(), "p95-sec")
	b.ReportMetric(maxDur(totals).Seconds(), "max-sec")
	p95s := c10Pct(totals, 0.95).Seconds()
	b.Logf("C10 correlate n=%d actors=%d: %d correlation rows, input p50=%s compute p50=%s replace p50=%s | totals p50=%s p95=%s max=%s",
		n, actors, rows,
		c10Pct(inputs, 0.50).Round(time.Millisecond), c10Pct(compares, 0.50).Round(time.Millisecond), c10Pct(replaces, 0.50).Round(time.Millisecond),
		c10Pct(totals, 0.50).Round(time.Millisecond), c10Pct(totals, 0.95).Round(time.Millisecond), maxDur(totals).Round(time.Millisecond))
	c10GateLog(b, "correlation-job-100k", "<=30 s", p95s, "seconds", c10Verdict(p95s <= 30))
}

// maxDur returns the largest duration in the slice.
func maxDur(durs []time.Duration) time.Duration {
	var max time.Duration
	for _, d := range durs {
		if d > max {
			max = d
		}
	}
	return max
}
