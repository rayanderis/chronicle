package importer

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Precision values mirror events.time_precision (plan §4).
// "minute" and "day" are C04 uncertainty precisions derived from the RAW
// timestamp shape (D-10); "hour"/"estimate" are reserved for C06 analyzer
// output and must never be emitted by raw parsers.
const (
	precSecond = "second"
	precMinute = "minute"
	precDay    = "day"
	precExact  = "exact"
	precSubSec = "exact" // sub-second inputs are exact points (sub-second lives in occurred_at)
)

// Raw timestamp shape patterns (C04 D-10). Shape is derived from the RAW
// string, never the parsed time.Time (parsing destroys granularity:
// "…T12:04Z" and "…T12:04:00Z" are identical after parse).
var (
	// date-only RFC3339: 2026-12-14 (no time component)
	reDateOnly = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	// minute-granularity RFC3339: 2026-12-14T12:04Z / …+02:00 (no seconds)
	reMinuteShape = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}([Zz]|[+-]\d{2}:?\d{2})$`)
)

// tsFixedLayout is the fixed-width storage form for event timestamps
// (C04 M1): always nine fractional digits. RFC3339Nano trims trailing
// zeros, so variable-width text sorts lexicographically wrong: the dot
// (0x2E) sorts before Z (0x5A), inverting "...:05.5Z" vs "...:05Z".
// Fixed width makes TEXT ordering equal chronological ordering.
const tsFixedLayout = "2006-01-02T15:04:05.000000000Z"

// renderFixedUTC renders t as fixed-width UTC (nine fractional digits).
func renderFixedUTC(t time.Time) string { return t.UTC().Format(tsFixedLayout) }

// parseRFC3339 accepts RFC3339 with any offset and normalizes to UTC.
// It also accepts two coarser shapes (C04 D-10): minute-granularity
// ("2026-12-14T12:04Z") and date-only ("2026-12-14"). The returned
// Precision reflects the RAW shape so the caller can build the matching
// uncertainty interval [time_start, time_end).
func parseRFC3339(s string) (time.Time, string, error) {
	raw := strings.TrimSpace(s)
	if reDateOnly.MatchString(raw) {
		t, err := time.Parse("2006-01-02", raw)
		if err != nil {
			return time.Time{}, "", fmt.Errorf("parse timestamp %q: %w", s, err)
		}
		return t, precDay, nil
	}
	if reMinuteShape.MatchString(raw) {
		// Normalize the separator and parse with a minute layout.
		normalized := strings.Replace(raw, " ", "T", 1)
		t, err := time.Parse("2006-01-02T15:04Z07:00", normalized)
		if err != nil {
			return time.Time{}, "", fmt.Errorf("parse timestamp %q: %w", s, err)
		}
		return t, precMinute, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, "", fmt.Errorf("parse timestamp %q: %w", s, err)
	}
	return t, precForParsed(t), nil
}

// precForParsed derives the precision label for a fully-parsed RFC3339
// timestamp: sub-second components are exact points; whole seconds are
// second-granularity (C04 D-10).
func precForParsed(t time.Time) string {
	if t.Nanosecond() != 0 {
		return precExact
	}
	return precSecond
}

// uncertaintyInterval returns the half-open interval [start, end) for a
// timestamp of the given precision, both rendered as UTC RFC3339.
//
//   - exact  (sub-second input): degenerate point [t, t] — the sub-second
//     information lives in occurred_at; no fake precision is added.
//   - second: [t, t+1s)
//   - minute: [floor-to-minute, +1m)
//   - day:    [midnight UTC, +24h)
func uncertaintyInterval(t time.Time, precision string) (string, string) {
	u := t.UTC()
	switch precision {
	case precDay:
		start := time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
		return renderFixedUTC(start), renderFixedUTC(start.AddDate(0, 0, 1))
	case precMinute:
		start := time.Date(u.Year(), u.Month(), u.Day(), u.Hour(), u.Minute(), 0, 0, time.UTC)
		return renderFixedUTC(start), renderFixedUTC(start.Add(time.Minute))
	case precSecond:
		return renderFixedUTC(u), renderFixedUTC(u.Add(time.Second))
	default: // exact / degenerate point
		return renderFixedUTC(u), renderFixedUTC(u)
	}
}

// parseBSDTime parses classic BSD syslog timestamps ("Jan 2 15:04:05")
// which carry no year; year is supplied by the caller (Options.BSDYear).
func parseBSDTime(s string, year int) (time.Time, error) {
	full := strings.TrimSpace(s) + " " + fmt.Sprintf("%d", year)
	t, err := time.Parse("Jan 2 15:04:05 2006", full)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse BSD timestamp %q: %w", s, err)
	}
	return t, nil
}

// parseWebTime parses combined-log timestamps: 14/Dec/2026:00:14:00 +0000.
func parseWebTime(s string) (time.Time, error) {
	t, err := time.Parse("02/Jan/2006:15:04:05 -0700", strings.TrimSpace(s))
	if err != nil {
		return time.Time{}, fmt.Errorf("parse web timestamp %q: %w", s, err)
	}
	return t, nil
}

// defaultBSDYear is used when Options.BSDYear is unset: BSD syslog
// timestamps carry no year, so the import-time year is the documented
// assumption (plan §5; tests pin the year explicitly).
func defaultBSDYear() int {
	return time.Now().UTC().Year()
}
