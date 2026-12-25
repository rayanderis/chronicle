// Package correlate computes the explainable correlations of milestone C06.
//
// Design contract (plan.md C06 acceptance, docs/plan.md §4/§8):
//
//   - EVERY emitted row carries at least one evidence source pointer AND at
//     least one benign alternative explanation. The engine guarantees this by
//     construction; the store layer re-validates fail-closed before persisting
//     (defense in depth, C06).
//   - Output is fully deterministic: rows are sorted by (metric, subject_a,
//     subject_b) — a total order because each metric emits each subject pair
//     at most once — and no map iteration order ever reaches the output.
//   - Confidence is a pure, documented function of (metric, value); the
//     rationale string (ConfidenceBasis) is derived, not stored, so the
//     persisted schema stays exactly the plan §4 contract.
//
// All data is synthetic/fictional training data; the package performs no I/O.
package correlate

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Metric names. The schema comment on correlations.metric says "e.g.
// cooccurrence, temporal-proximity"; actor-action-repeat completes the C06 set.
const (
	MetricCooccurrence      = "cooccurrence"
	MetricTemporalProximity = "temporal-proximity"
	MetricActorActionRepeat = "actor-action-repeat"
)

// Confidence levels, matching the schema CHECK constraint.
const (
	ConfidenceLow    = "low"
	ConfidenceMedium = "medium"
	ConfidenceHigh   = "high"
)

// Confidence thresholds per metric (value >= highT => high, >= medT =>
// medium, else low). Exported so tests and docs quote the same numbers.
var (
	thresholdsCooccurrence      = thresholds{high: 8, medium: 3}
	thresholdsTemporalProximity = thresholds{high: 8, medium: 3}
	thresholdsActorActionRepeat = thresholds{high: 10, medium: 4}
)

type thresholds struct{ high, medium float64 }

// Defaults for Options.
const (
	DefaultWindow              = 60 * time.Second
	DefaultMaxSources          = 20
	DefaultMaxProximityActors  = 512
	DefaultMaxEntitiesPerEvent = 64
	DefaultMinCooccurrence     = 2.0
	DefaultMinProximity        = 2.0
	DefaultMinRepeat           = 2.0
)

// EntityRef mirrors store.EntityRef (kept local so this package stays a
// dependency-free leaf; the web layer converts).
type EntityRef struct {
	Type string
	Name string
	Role string
}

// Event is one normalized timeline event as seen by the engine. OccurredAt
// must be RFC3339 UTC (the store guarantees this via C04 normalization).
type Event struct {
	ID         int64
	OccurredAt string
	Kind       string
	Actor      string
	Action     string
	Outcome    string
	Entities   []EntityRef
}

// SourceRef is one evidence pointer into the timeline. EventID lets an
// analyst jump to the underlying row; the denormalized fields make the
// correlation self-explanatory in exports (C08) without a join.
type SourceRef struct {
	EventID    int64  `json:"event_id"`
	OccurredAt string `json:"occurred_at"`
	Actor      string `json:"actor,omitempty"`
	Action     string `json:"action,omitempty"`
	Outcome    string `json:"outcome,omitempty"`
}

// Row is one computed correlation. Sources and Alternatives are always
// non-empty (acceptance criterion); Compute enforces this and the store
// re-validates before INSERT.
type Row struct {
	SubjectA     string      `json:"subject_a"`
	SubjectB     string      `json:"subject_b"`
	Metric       string      `json:"metric"`
	Value        float64     `json:"value"`
	Confidence   string      `json:"confidence"`
	Sources      []SourceRef `json:"sources"`
	Alternatives []string    `json:"alternatives"`
}

// Options tunes Compute. Zero values select the documented defaults; every
// guard is a deterministic function of the input, so identical inputs always
// produce identical outputs.
type Options struct {
	// Window is the temporal-proximity window |Δt| <= Window (default 60s).
	Window time.Duration
	// MaxSources caps evidence pointers per row (default 20, clamped [1,1000]).
	MaxSources int
	// MaxProximityActors skips temporal-proximity when the number of distinct
	// non-empty actors exceeds this cap (default 512). Pairwise actor proximity
	// is O(k·n); the cap keeps the 100k-event perf budget (plan §8) honest.
	// Oracle F8 (accepted + documented): when this cap fires, temporal-
	// proximity is SILENTLY suppressed for the whole case — the response
	// carries no "suppressed metrics" marker. That is deliberate for C06
	// (metrics are advisory; every emitted row stays explainable) and is
	// recorded in docs/evidence/C06/review.md; a suppression marker is a
	// candidate for C07+ if operators need it.
	MaxProximityActors int
	// MaxEntitiesPerEvent caps how many distinct entity names of one event
	// participate in cooccurrence pairing (default 64). Entities are sorted
	// by name first, so the cap is deterministic.
	MaxEntitiesPerEvent int
	// Minimum emission values per metric (default: cooccurrence 2,
	// proximity 2, repeat 2). A pair/metric below the minimum is not emitted.
	MinCooccurrence, MinProximity, MinRepeat float64
}

func (o Options) withDefaults() Options {
	if o.Window <= 0 {
		o.Window = DefaultWindow
	}
	if o.MaxSources <= 0 {
		o.MaxSources = DefaultMaxSources
	}
	if o.MaxSources > 1000 {
		o.MaxSources = 1000
	}
	if o.MaxProximityActors <= 0 {
		o.MaxProximityActors = DefaultMaxProximityActors
	}
	if o.MaxEntitiesPerEvent <= 0 {
		o.MaxEntitiesPerEvent = DefaultMaxEntitiesPerEvent
	}
	if o.MinCooccurrence <= 0 {
		o.MinCooccurrence = DefaultMinCooccurrence
	}
	if o.MinProximity <= 0 {
		o.MinProximity = DefaultMinProximity
	}
	if o.MinRepeat <= 0 {
		o.MinRepeat = DefaultMinRepeat
	}
	return o
}

// ConfidenceFor applies the documented thresholds and returns the level plus
// a human-readable basis string. It is the single source of truth for the
// confidence rule; the web envelope derives confidence_basis from it.
func ConfidenceFor(metric string, value float64) (string, string) {
	var th thresholds
	switch metric {
	case MetricCooccurrence:
		th = thresholdsCooccurrence
	case MetricTemporalProximity:
		th = thresholdsTemporalProximity
	case MetricActorActionRepeat:
		th = thresholdsActorActionRepeat
	default:
		// Unknown metrics get the strictest documented rule: high only at
		// >= 10, medium at >= 4. Deterministic and conservative.
		th = thresholds{high: 10, medium: 4}
	}
	v := formatValue(value)
	level := ConfidenceLow
	switch {
	case value >= th.high:
		level = ConfidenceHigh
	case value >= th.medium:
		level = ConfidenceMedium
	}
	basis := fmt.Sprintf("%s value %s vs thresholds high>=%s medium>=%s -> %s",
		metric, v, formatValue(th.high), formatValue(th.medium), level)
	return level, basis
}

// formatValue renders a count-like float deterministically (no exponent,
// trailing zeros stripped): 12 -> "12", 2.5 -> "2.5".
func formatValue(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "0"
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// Compute runs all three metrics over the given events and returns rows in
// the deterministic order (metric, subject_a, subject_b). The result slice
// is always non-nil.
func Compute(events []Event, opts Options) []Row {
	o := opts.withDefaults()
	rows := make([]Row, 0)
	rows = append(rows, cooccurrence(events, o)...)
	rows = append(rows, temporalProximity(events, o)...)
	rows = append(rows, actorActionRepeat(events, o)...)
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Metric != b.Metric {
			return a.Metric < b.Metric
		}
		if a.SubjectA != b.SubjectA {
			return a.SubjectA < b.SubjectA
		}
		return a.SubjectB < b.SubjectB
	})
	return rows
}

// parseTS parses an event timestamp; the engine only ever compares times,
// it never re-renders them (sources keep the original string verbatim).
func parseTS(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func sourceRef(e Event) SourceRef {
	return SourceRef{
		EventID:    e.ID,
		OccurredAt: e.OccurredAt,
		Actor:      e.Actor,
		Action:     e.Action,
		Outcome:    e.Outcome,
	}
}

// capSources truncates an evidence list to the configured maximum. Inputs
// are already in deterministic order, so the cap keeps the first N.
func capSources(src []SourceRef, max int) []SourceRef {
	if len(src) > max {
		return src[:max]
	}
	return src
}

// cooccurrence counts, per unordered entity-name pair, the number of events
// that reference BOTH names. Only names (not types) identify an entity here:
// the schema's subject columns are TEXT and entity names are globally deduped
// by content hash in C04. Pairs below MinCooccurrence are not emitted.
func cooccurrence(events []Event, o Options) []Row {
	type acc struct {
		count float64
		srcs  []SourceRef
	}
	pairs := make(map[string]*acc)
	for _, ev := range events {
		names := distinctEntityNames(ev.Entities, o.MaxEntitiesPerEvent)
		for i := 0; i < len(names); i++ {
			for j := i + 1; j < len(names); j++ {
				a, b := names[i], names[j]
				if a > b {
					a, b = b, a
				}
				key := a + "\x00" + b
				e := pairs[key]
				if e == nil {
					e = &acc{}
					pairs[key] = e
				}
				e.count++
				e.srcs = append(e.srcs, sourceRef(ev))
			}
		}
	}
	rows := make([]Row, 0, len(pairs))
	for key, e := range pairs {
		if e.count < o.MinCooccurrence {
			continue
		}
		a, b, _ := strings.Cut(key, "\x00")
		level, _ := ConfidenceFor(MetricCooccurrence, e.count)
		rows = append(rows, Row{
			SubjectA:     a,
			SubjectB:     b,
			Metric:       MetricCooccurrence,
			Value:        e.count,
			Confidence:   level,
			Sources:      capSources(sortSources(e.srcs), o.MaxSources),
			Alternatives: benignCooccurrence(a, b),
		})
	}
	return rows
}

// distinctEntityNames returns the sorted, de-duplicated, non-empty entity
// names of one event, capped deterministically (sort first, then truncate).
func distinctEntityNames(entities []EntityRef, cap int) []string {
	seen := make(map[string]bool, len(entities))
	names := make([]string, 0, len(entities))
	for _, ent := range entities {
		n := strings.TrimSpace(ent.Name)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) > cap {
		names = names[:cap]
	}
	return names
}

// temporalProximity counts, per unordered pair of distinct non-empty actors,
// the number of (eventA, eventB) pairs with |Δt| <= Window. Events whose
// timestamp does not parse RFC3339 are skipped for this metric only (they
// still feed cooccurrence and actor-action-repeat). If more than
// MaxProximityActors distinct actors are present the metric is skipped
// entirely (documented perf guard, deterministic per input).
// temporalProximity counts, per unordered pair of distinct non-empty actors,
// the number of event pairs (x from A, y from B) with |t(x)-t(y)| <= Window.
// Events with unparseable timestamps are excluded from the metric entirely:
// they can never contribute to a counted pair, so they are never evidence.
// If more than MaxProximityActors distinct actors are present the metric is
// skipped entirely (documented perf guard, deterministic per input).
func temporalProximity(events []Event, o Options) []Row {
	type tsEvent struct {
		t  time.Time
		ev Event
	}
	byActor := make(map[string][]tsEvent)
	for _, ev := range events {
		actor := strings.TrimSpace(ev.Actor)
		if actor == "" {
			continue
		}
		parsed, ok := parseTS(ev.OccurredAt)
		if !ok {
			continue
		}
		byActor[actor] = append(byActor[actor], tsEvent{t: parsed, ev: ev})
	}
	if len(byActor) > o.MaxProximityActors {
		return nil
	}
	actors := make([]string, 0, len(byActor))
	for a := range byActor {
		actors = append(actors, a)
	}
	sort.Strings(actors)
	// Pre-sort each actor's timeline by (time, id) for the two-pointer scans.
	sortedEv := make(map[string][]Event, len(byActor))
	times := make(map[string][]time.Time, len(byActor))
	for a, list := range byActor {
		sort.Slice(list, func(i, j int) bool {
			if !list[i].t.Equal(list[j].t) {
				return list[i].t.Before(list[j].t)
			}
			return list[i].ev.ID < list[j].ev.ID
		})
		evs := make([]Event, len(list))
		for i, se := range list {
			evs[i] = se.ev
		}
		sortedEv[a] = evs
		ts := make([]time.Time, len(list))
		for i, se := range list {
			ts[i] = se.t
		}
		times[a] = ts
	}
	rows := make([]Row, 0)
	for i := 0; i < len(actors); i++ {
		for j := i + 1; j < len(actors); j++ {
			a, b := actors[i], actors[j]
			cnt := countWithinWindow(times[a], times[b], o.Window)
			if cnt < o.MinProximity {
				continue
			}
			level, _ := ConfidenceFor(MetricTemporalProximity, cnt)
			rows = append(rows, Row{
				SubjectA:     a,
				SubjectB:     b,
				Metric:       MetricTemporalProximity,
				Value:        cnt,
				Confidence:   level,
				Sources:      pairSources(sortedEv[a], sortedEv[b], times[a], times[b], o),
				Alternatives: benignTemporal(a, b),
			})
		}
	}
	return rows
}

// countWithinWindow counts, per unordered pair (a[i], b[j]), pairs with
// |t(a)-t(b)| <= w. Both slices must be sorted ascending by time. Uses two
// monotonic pointers over both slices: O(len(a)+len(b)) total, which is what
// keeps the 100k-event perf budget (plan §8: correlation job <= 30 s) intact.
func countWithinWindow(a, b []time.Time, w time.Duration) float64 {
	total := float64(0)
	lo, hi := 0, 0
	for _, at := range a {
		l := at.Add(-w)
		h := at.Add(w)
		for lo < len(b) && b[lo].Before(l) {
			lo++
		}
		if hi < lo {
			hi = lo
		}
		for hi < len(b) && !b[hi].After(h) {
			hi++
		}
		total += float64(hi - lo)
	}
	return total
}

// pairSources returns the evidence pointers for a contributing actor pair:
// only events that actually took part in a counted pair (i.e. have at least
// one counterpart within the window) are included. Events of an actor that
// never fall inside the window are NOT evidence for the pair and are omitted
// (Oracle review F3). Both event slices must be sorted by (time, id); output
// is sorted by (occurred_at, event_id) — deterministic regardless of input
// or map ordering.
func pairSources(a, b []Event, ta, tb []time.Time, o Options) []SourceRef {
	srcs := make([]SourceRef, 0, len(a)+len(b))
	// Events of a with at least one b within +/-Window: two monotonic
	// pointers over the ascending tb slice (same discipline as countWithinWindow).
	lo, hi := 0, 0
	for i, t := range ta {
		l := t.Add(-o.Window)
		h := t.Add(o.Window)
		for lo < len(tb) && tb[lo].Before(l) {
			lo++
		}
		if hi < lo {
			hi = lo
		}
		for hi < len(tb) && !tb[hi].After(h) {
			hi++
		}
		if hi > lo {
			srcs = append(srcs, sourceRef(a[i]))
		}
	}
	// Symmetric: events of b with at least one a within the window.
	split := len(srcs)
	lo, hi = 0, 0
	for j, t := range tb {
		l := t.Add(-o.Window)
		h := t.Add(o.Window)
		for lo < len(ta) && ta[lo].Before(l) {
			lo++
		}
		if hi < lo {
			hi = lo
		}
		for hi < len(ta) && !ta[hi].After(h) {
			hi++
		}
		if hi > lo {
			srcs = append(srcs, sourceRef(b[j]))
		}
	}
	srcs = mergeSorted(srcs[:split], srcs[split:])
	return capSources(srcs, o.MaxSources)
}

// mergeSorted concatenates two slices that are each already ordered by
// (occurred_at, event_id) into one slice in exactly the order sortSources
// would produce. Event IDs are unique, so the ordering is total and the
// merge is exact. C10 perf: pairSources runs this ~124K times per 1M-event
// correlation job; the reflect-based sortSources path dominated compute.
func mergeSorted(a, b []SourceRef) []SourceRef {
	out := make([]SourceRef, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if !lessSourceRef(b[j], a[i]) {
			out = append(out, a[i])
			i++
		} else {
			out = append(out, b[j])
			j++
		}
	}
	out = append(out, a[i:]...)
	out = append(out, b[j:]...)
	return out
}

// lessSourceRef is the (occurred_at, event_id) ordering sortSources defines.
func lessSourceRef(x, y SourceRef) bool {
	if x.OccurredAt != y.OccurredAt {
		return x.OccurredAt < y.OccurredAt
	}
	return x.EventID < y.EventID
}

// sortSources orders evidence pointers by (occurred_at, event_id) so a row's
// source list is deterministic under any input ordering (Oracle review F4).
// OccurredAt strings are fixed-width RFC3339 UTC at this point, so
// lexicographic order equals chronological order.
func sortSources(srcs []SourceRef) []SourceRef {
	sort.SliceStable(srcs, func(i, j int) bool {
		if srcs[i].OccurredAt != srcs[j].OccurredAt {
			return srcs[i].OccurredAt < srcs[j].OccurredAt
		}
		return srcs[i].EventID < srcs[j].EventID
	})
	return srcs
}

// actorActionRepeat counts events per (actor, action) pair; pairs below
// MinRepeat are not emitted. SubjectA is the actor, SubjectB the action.
func actorActionRepeat(events []Event, o Options) []Row {
	type acc struct {
		count float64
		srcs  []SourceRef
	}
	keyed := make(map[string]*acc)
	for _, ev := range events {
		actor := strings.TrimSpace(ev.Actor)
		action := strings.TrimSpace(ev.Action)
		if actor == "" || action == "" {
			continue
		}
		key := actor + "\x00" + action
		e := keyed[key]
		if e == nil {
			e = &acc{}
			keyed[key] = e
		}
		e.count++
		e.srcs = append(e.srcs, sourceRef(ev))
	}
	rows := make([]Row, 0, len(keyed))
	for key, e := range keyed {
		if e.count < o.MinRepeat {
			continue
		}
		actor, action, _ := strings.Cut(key, "\x00")
		level, _ := ConfidenceFor(MetricActorActionRepeat, e.count)
		rows = append(rows, Row{
			SubjectA:     actor,
			SubjectB:     action,
			Metric:       MetricActorActionRepeat,
			Value:        e.count,
			Confidence:   level,
			Sources:      capSources(sortSources(e.srcs), o.MaxSources),
			Alternatives: benignRepeat(actor, action),
		})
	}
	return rows
}

// benignCooccurrence lists the benign alternatives for an entity pair.
// Every correlation gets >= 1; these templates guarantee >= 2.
func benignCooccurrence(a, b string) []string {
	return []string{
		fmt.Sprintf("shared infrastructure: %q and %q may reference the same host, NAT gateway, proxy or service mesh without any adversarial relationship", a, b),
		"bulk-processing artifact: scheduled jobs, log rotation or batch imports may reference both subjects within the same events",
	}
}

// benignTemporal lists the benign alternatives for an actor pair.
func benignTemporal(a, b string) []string {
	return []string{
		fmt.Sprintf("parallel routine activity: %q and %q may simply both be active during the same scheduled maintenance or backup window", a, b),
		"clock skew or batch ingestion may compress the apparent time differences between the two actors' events",
	}
}

// benignRepeat lists the benign alternatives for an actor-action pair.
func benignRepeat(actor, action string) []string {
	return []string{
		fmt.Sprintf("scheduled task or cron job: %q performing %q on a fixed cadence is routine automation, not lateral movement", actor, action),
		"service accounts and health-check routines commonly produce repetition that mimics targeted behaviour",
	}
}
