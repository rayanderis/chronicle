package report

// C12 coverage milestone: direct unit tests for the PDF/CSV rendering
// helpers that were previously only exercised through whole-document tests
// (wrapText, pad, charsPerLine, paginate, pdfEscape, deref, padCSV).
// Synthetic data only; pure functions, no I/O.

import (
	"strings"
	"testing"
)

func TestC12WrapTextEdges(t *testing.T) {
	if got := wrapText("", 5); len(got) != 1 || got[0] != "" {
		t.Fatalf("wrapText empty = %q", got)
	}
	if got := wrapText("   ", 5); len(got) != 1 || got[0] != "" {
		t.Fatalf("wrapText blank = %q", got)
	}
	if got := wrapText("ab cd", 2); strings.Join(got, ",") != "ab,cd" {
		t.Fatalf("wrapText wrap = %q", got)
	}
	if got := wrapText("abcdefgh", 3); strings.Join(got, ",") != "abc,def,gh" {
		t.Fatalf("wrapText hard-split = %q", got)
	}
	if got := wrapText("ab abcdefgh", 3); strings.Join(got, ",") != "ab,abc,def,gh" {
		t.Fatalf("wrapText hard-split with open line = %q", got)
	}
	if got := wrapText("hello world", 0); len(got) == 0 {
		t.Fatal("wrapText n<1 must clamp to 1")
	}
}

func TestC12TruncPadCharsPerLine(t *testing.T) {
	if got := truncate("abc", 10); got != "abc" {
		t.Fatalf("short string must pass through, got %q", got)
	}
	if got := truncate("abcdefgh", 6); got != "abc..." {
		t.Fatalf("long string must end with ellipsis, got %q", got)
	}
	if got := truncate("abcdefgh", 2); got != "a..." {
		t.Fatalf("n<4 must clamp to 4, got %q", got)
	}
	if got := pad("ab", 5); got != "ab   " {
		t.Fatalf("pad = %q", got)
	}
	if got := pad("abcdef", 4); utf8Len(got) != 4 {
		t.Fatalf("pad truncates first then pads, got %q", got)
	}
	if charsPerLine(0) < 1 {
		t.Fatal("charsPerLine(0) must clamp cell width to 1")
	}
	if charsPerLine(10) <= charsPerLine(20) {
		t.Fatal("larger font must mean fewer chars per line")
	}
}

func utf8Len(s string) int {
	n := 0
	for range s {
		n++
	}
	return n
}

func TestC12PdfEscape(t *testing.T) {
	got := pdfEscape("a\\b(c)d")
	if got != "a\\\\b\\(c\\)d" {
		t.Fatalf("pdfEscape specials = %q", got)
	}
	got = pdfEscape("café\x01")
	if got != "caf??" {
		t.Fatalf("pdfEscape non-ASCII/control = %q, want caf?? (2 mapped runes)", got)
	}
}

func TestC12Paginate(t *testing.T) {
	if pages := paginate(nil); len(pages) != 1 || len(pages[0]) != 0 {
		t.Fatalf("paginate(nil) = %d pages", len(pages))
	}
	if pages := paginate([]pdfLine{}); len(pages) != 1 {
		t.Fatalf("paginate empty slice = %d pages", len(pages))
	}
	lines := make([]pdfLine, 0, 200)
	for i := 0; i < 200; i++ {
		lines = append(lines, pdfLine{text: "line", size: 10})
	}
	pages := paginate(lines)
	if len(pages) < 2 {
		t.Fatalf("200 size-10 lines must span multiple pages, got %d", len(pages))
	}
	total := 0
	for _, p := range pages {
		total += len(p)
	}
	if total != 200 {
		t.Fatalf("paginate must keep every line exactly once: %d", total)
	}
}

func TestC12DerefPadCSV(t *testing.T) {
	if deref(nil) != "" {
		t.Fatal("deref(nil) must be empty")
	}
	s := "value"
	if deref(&s) != "value" {
		t.Fatal("deref must return the pointed value")
	}
	row := padCSV("a", "b")
	if len(row) < 2 || row[0] != "a" || row[1] != "b" || row[len(row)-1] != "" {
		t.Fatalf("padCSV = %q", row)
	}
}
