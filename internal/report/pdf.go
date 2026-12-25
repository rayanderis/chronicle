package report

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// WritePDF renders a hand-written PDF 1.4 (no third-party library: the
// airlock has none). Base-14 Helvetica only; text lines + simple tables;
// "Page N of M" footers. Output is a pure function of the model: identical
// models produce byte-identical files (no timestamps, no random IDs).
//
// Known limitations (also listed in the report's Limitations section):
//   - non-ASCII characters render as '?' (WinAnsi base-14 only);
//   - table cells are truncated to fixed character widths (use CSV/JSON for
//     full fidelity).
func WritePDF(w io.Writer, r Report) error {
	r = withDefaultRedactions(r)
	pages := layoutPDF(r)
	if len(pages) == 0 {
		pages = [][]pdfLine{{}}
	}
	_, err := w.Write(serializePDF(pages))
	return err
}

type pdfLine struct {
	text string
	size int
	bold bool
}

const (
	pdfPageW  = 612
	pdfPageH  = 792
	pdfMargin = 54
)

// charsPerLine returns how many average-width characters fit in the text area
// for the given font size (Helvetica average advance ≈ 0.5em).
func charsPerLine(size int) int {
	w := pdfPageW - 2*pdfMargin
	cw := size / 2
	if cw < 1 {
		cw = 1
	}
	return w / cw
}

// wrapText greedily wraps s to lines of at most n runes, hard-splitting words
// longer than n. Deterministic: same input, same output.
func wrapText(s string, n int) []string {
	if n < 1 {
		n = 1
	}
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	var lines []string
	cur := ""
	for _, wd := range words {
		for utf8.RuneCountInString(wd) > n {
			// hard-split overlong word
			rs := []rune(wd)
			for len(rs) > n {
				if cur != "" {
					lines = append(lines, cur)
					cur = ""
				}
				lines = append(lines, string(rs[:n]))
				rs = rs[n:]
			}
			wd = string(rs)
		}
		if cur == "" {
			cur = wd
		} else if utf8.RuneCountInString(cur)+1+utf8.RuneCountInString(wd) <= n {
			cur += " " + wd
		} else {
			lines = append(lines, cur)
			cur = wd
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

// truncate shortens s to at most n runes, appending "..." when cut.
func truncate(s string, n int) string {
	if n < 4 {
		n = 4
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	rs := []rune(s)
	return string(rs[:n-3]) + "..."
}

// pad right-pads s with spaces to exactly n runes (truncating first).
func pad(s string, n int) string {
	t := truncate(s, n)
	for utf8.RuneCountInString(t) < n {
		t += " "
	}
	return t
}

// layoutPDF flattens the report model into paginated text lines.
func layoutPDF(r Report) [][]pdfLine {
	var lines []pdfLine
	add := func(text string, size int, bold bool) {
		for _, ln := range wrapText(text, charsPerLine(size)) {
			lines = append(lines, pdfLine{text: ln, size: size, bold: bold})
		}
	}
	add("", 10, false)
	add(r.Title, 16, true)
	add("Generated: "+r.GeneratedAt, 10, false)
	if r.Case != nil {
		add("Case", 12, true)
		add("id: "+itoa64(r.Case.ID)+"  status: "+r.Case.Status+"  opened_at: "+r.Case.OpenedAt, 10, false)
		add("title: "+r.Case.Title, 10, false)
		add("summary: "+r.Case.Summary, 10, false)
	}

	add("Redactions applied", 12, true)
	add(r.Redactions.Note, 10, false)
	if len(r.Redactions.Rules) == 0 {
		add("  (none)", 10, false)
	}
	for _, h := range r.Redactions.Rules {
		add("  "+h.Rule+": "+itoa(h.Count), 10, false)
	}

	add("Events", 12, true)
	if len(r.Events) == 0 {
		add("  (no events)", 10, false)
	} else {
		add(pad("id", 6)+" "+pad("occurred_at", 20)+" "+pad("kind", 8)+" "+pad("actor", 14)+" "+pad("outcome", 8)+" "+pad("raw_text", 40), 10, true)
		for _, e := range r.Events {
			add(pad(itoa64(e.ID), 6)+" "+pad(e.OccurredAt, 20)+" "+pad(e.Kind, 8)+" "+pad(e.Actor, 14)+" "+pad(e.Outcome, 8)+" "+pad(e.RawText, 40), 10, false)
		}
	}

	add("Findings", 12, true)
	if len(r.Findings) == 0 {
		add("  (no findings)", 10, false)
	}
	for _, f := range r.Findings {
		add(pad(itoa64(f.ID), 5)+" "+pad(f.Confidence, 8)+" "+truncate(f.Title, 30)+" - "+truncate(f.Detail, 55), 10, false)
	}

	add("Entities", 12, true)
	if len(r.Entities) == 0 {
		add("  (no entities)", 10, false)
	}
	for _, e := range r.Entities {
		add(pad(itoa64(e.ID), 5)+" "+pad(e.Type, 10)+" "+truncate(e.Name, 30)+" "+pad(e.FirstSeen, 20)+" -> "+pad(e.LastSeen, 20), 10, false)
	}

	add("Evidence appendix", 12, true)
	if len(r.Evidence.Batches) == 0 {
		add("  (no import batches)", 10, false)
	} else {
		add(pad("batch", 5)+" "+pad("format", 8)+" "+pad("source_sha256", 20)+" "+pad("status", 8)+" "+pad("bytes", 8)+" "+pad("records", 8)+" "+pad("events", 8), 10, true)
		for _, b := range r.Evidence.Batches {
			add(pad(itoa64(b.ID), 5)+" "+pad(b.Format, 8)+" "+pad(truncate(b.SourceSHA256, 20), 20)+" "+pad(b.Status, 8)+" "+pad(itoa64(b.Bytes), 8)+" "+pad(itoa64(b.RecordCount), 8)+" "+pad(itoa64(b.EventCount), 8), 10, false)
		}
	}

	add("Limitations", 12, true)
	if len(r.Limitations) == 0 {
		add("  (none recorded)", 10, false)
	}
	for i, l := range r.Limitations {
		add("  "+itoa(i+1)+". "+l, 10, false)
	}

	return paginate(lines)
}

// paginate splits flat lines into Letter-size pages, keeping a bottom margin.
func paginate(lines []pdfLine) [][]pdfLine {
	var pages [][]pdfLine
	var cur []pdfLine
	y := pdfPageH - pdfMargin
	for _, ln := range lines {
		lead := ln.size * 14 / 10
		if lead < 1 {
			lead = 1
		}
		if y-lead < pdfMargin && len(cur) > 0 {
			pages = append(pages, cur)
			cur = nil
			y = pdfPageH - pdfMargin
		}
		y -= lead
		cur = append(cur, ln)
	}
	if len(cur) > 0 || len(pages) == 0 {
		pages = append(pages, cur)
	}
	return pages
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// pageContent builds the content stream for one page, including the
// "Page N of M" footer at a fixed baseline (y=30).
func pageContent(page []pdfLine, num, total int) string {
	var b strings.Builder
	b.WriteString("BT\n")
	lastFont := ""
	y := pdfPageH - pdfMargin
	for _, ln := range page {
		font := "F1"
		if ln.bold {
			font = "F2"
		}
		decl := "/" + font + " " + itoa(ln.size) + " Tf"
		if decl != lastFont {
			b.WriteString(decl + "\n")
			lastFont = decl
		}
		b.WriteString("1 0 0 1 " + itoa(pdfMargin) + " " + itoa(y) + " Tm\n")
		b.WriteString("(" + pdfEscape(ln.text) + ") Tj\n")
		lead := ln.size * 14 / 10
		if lead < 1 {
			lead = 1
		}
		y -= lead
	}
	// footer
	foot := "Page " + itoa(num) + " of " + itoa(total)
	fx := (pdfPageW - utf8.RuneCountInString(foot)*4) / 2
	b.WriteString("/F1 9 Tf\n")
	b.WriteString("1 0 0 1 " + itoa(fx) + " 30 Tm\n")
	b.WriteString("(" + pdfEscape(foot) + ") Tj\n")
	b.WriteString("ET")
	return b.String()
}

// pdfEscape escapes a string for a PDF literal string and maps non-ASCII
// runes to '?' (base-14 WinAnsi coverage).
func pdfEscape(s string) string {
	var b strings.Builder
	for _, rr := range s {
		switch rr {
		case '\\', '(', ')':
			b.WriteByte('\\')
			b.WriteRune(rr)
		default:
			if rr < 32 || rr > 126 {
				b.WriteByte('?')
			} else {
				b.WriteRune(rr)
			}
		}
	}
	return b.String()
}

// serializePDF emits a complete PDF 1.4 file: catalog, pages tree, two
// base-14 fonts, one content stream per page, xref table and trailer.
// Object numbers are deterministic; byte offsets are computed as objects are
// written, so the xref is exact.
func serializePDF(pages [][]pdfLine) []byte {
	var buf bytes.Buffer
	var offs []int
	buf.WriteString("%PDF-1.4\n")
	obj := func(body string) {
		offs = append(offs, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", len(offs), body)
	}

	obj("<< /Type /Catalog /Pages 2 0 R >>")

	kids := make([]string, 0, len(pages))
	for i := range pages {
		kids = append(kids, fmt.Sprintf("%d 0 R", 6+2*i))
	}
	obj(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(pages)))

	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")

	for i, page := range pages {
		content := pageContent(page, i+1, len(pages))
		// content object: number 5+2i
		offs = append(offs, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n", 5+2*i, len(content), content)
		// page object: number 6+2i
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>", pdfPageW, pdfPageH, 5+2*i))
	}

	xrefOff := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n", len(offs)+1)
	fmt.Fprintf(&buf, "%010d %05d f \n", 0, 65535)
	for _, o := range offs {
		fmt.Fprintf(&buf, "%010d %05d n \n", o, 0)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref %d\n%%%%EOF\n", len(offs)+1, xrefOff)
	return buf.Bytes()
}
