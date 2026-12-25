package web

// C07 accessibility gate (plan §9/§12): WCAG 2.1 AA contrast for every
// light/dark colour token pair that carries text or a UI boundary. Tokens are
// read from the embedded stylesheet (stylesCSS), so this gate fails loudly if
// styles.css drifts away from AA — no hand-maintained ratio table to rot.

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var cssTokenRE = regexp.MustCompile(`--([a-z][a-z0-9-]*):\s*(#[0-9a-fA-F]{6});`)

// cssTokens extracts the custom properties declared in the first block whose
// selector starts with the given prefix.
func cssTokens(t *testing.T, selectorPrefix string) map[string]string {
	t.Helper()
	css := string(stylesCSS)
	i := strings.Index(css, selectorPrefix)
	if i < 0 {
		t.Fatalf("selector %q not found in embedded styles.css", selectorPrefix)
	}
	open := strings.Index(css[i:], "{")
	if open < 0 {
		t.Fatalf("no opening brace after %q", selectorPrefix)
	}
	close := strings.Index(css[i+open:], "}")
	if close < 0 {
		t.Fatalf("no closing brace after %q", selectorPrefix)
	}
	block := css[i+open : i+open+close]
	tokens := map[string]string{}
	for _, m := range cssTokenRE.FindAllStringSubmatch(block, -1) {
		tokens[m[1]] = strings.ToLower(m[2])
	}
	if len(tokens) == 0 {
		t.Fatalf("no colour tokens parsed from block %q", selectorPrefix)
	}
	return tokens
}

func hexChannel(hex string, from, to int) float64 {
	v, err := strconv.ParseUint(hex[from:to], 16, 16)
	if err != nil {
		panic(err)
	}
	return float64(v) / 255.0
}

// relLuminance implements the WCAG 2.1 relative luminance formula.
func relLuminance(hex string) float64 {
	lin := func(v float64) float64 {
		if v <= 0.03928 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	r := hexChannel(hex, 1, 3)
	g := hexChannel(hex, 3, 5)
	b := hexChannel(hex, 5, 7)
	return 0.2126*lin(r) + 0.7152*lin(g) + 0.0722*lin(b)
}

// contrastRatio returns the WCAG contrast ratio between two hex colours,
// always >= 1.
func contrastRatio(a, b string) float64 {
	la, lb := relLuminance(a), relLuminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// TestC07ThemeTokenParity: the dark block must redefine every token the light
// block defines, so a missing override cannot silently fall through to light.
func TestC07ThemeTokenParity(t *testing.T) {
	light := cssTokens(t, ":root {")
	dark := cssTokens(t, `:root[data-theme="dark"] {`)
	for name := range light {
		if _, ok := dark[name]; !ok {
			t.Errorf("dark theme is missing token --%s defined by :root", name)
		}
	}
	for name := range dark {
		if _, ok := light[name]; !ok {
			t.Errorf("light theme is missing token --%s defined by dark block", name)
		}
	}
}

// TestC07LightThemeMeetsAA and TestC07DarkThemeMeetsAA assert the WCAG AA
// minimums for text (4.5:1) and UI boundaries (3:1) in both themes.
func TestC07LightThemeMeetsAA(t *testing.T) {
	assertThemeAA(t, cssTokens(t, ":root {"), "light")
}

func TestC07DarkThemeMeetsAA(t *testing.T) {
	assertThemeAA(t, cssTokens(t, `:root[data-theme="dark"] {`), "dark")
}

func assertThemeAA(t *testing.T, tokens map[string]string, theme string) {
	t.Helper()
	// Pairs where one token is rendered as text/foreground on the other.
	textPairs := [][2]string{
		{"text", "bg"},
		{"muted", "bg"},
		{"accent", "bg"},
		{"danger", "bg"},
		{"accent-ink", "accent"},
		{"danger-ink", "danger"},
		// Surface-mounted content must stay readable too (Oracle F2/F4).
		{"text", "surface"},
		{"muted", "surface"},
		{"accent", "surface"},
		{"danger", "surface"},
	}
	for _, p := range textPairs {
		fg, okF := tokens[p[0]]
		bgc, okB := tokens[p[1]]
		if !okF || !okB {
			t.Errorf("%s theme: tokens --%s/--%s not both defined", theme, p[0], p[1])
			continue
		}
		if got := contrastRatio(fg, bgc); got < 4.5 {
			t.Errorf("%s theme: --%s on --%s = %.2f:1, want >= 4.5:1 (WCAG AA text)", theme, p[0], p[1], got)
		}
	}
	// Pairs where one token marks a UI boundary (must be >= 3:1 per 1.4.11).
	boundaryPairs := [][2]string{
		{"border", "bg"},
		{"focus", "bg"},
		{"border", "surface"},
		{"focus", "surface"},
	}
	for _, p := range boundaryPairs {
		a, okA := tokens[p[0]]
		b, okB := tokens[p[1]]
		if !okA || !okB {
			t.Errorf("%s theme: tokens --%s/--%s not both defined", theme, p[0], p[1])
			continue
		}
		if got := contrastRatio(a, b); got < 3.0 {
			t.Errorf("%s theme: --%s vs --%s = %.2f:1, want >= 3:1 (WCAG 1.4.11)", theme, p[0], p[1], got)
		}
	}
}
