package importer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestImportMalformedXMLTerminates is the regression test for review finding
// F2: encoding/xml Decoder is sticky-on-error, so a continue-on-error loop
// spins forever on malformed XML. The importer must terminate and report.
func TestImportMalformedXMLTerminates(t *testing.T) {
	s := openStore(t)
	src := filepath.Join(t.TempDir(), "broken.xml")
	// One valid event, then structurally invalid markup that strict mode
	// rejects; the trailing unterminated element also fails at EOF.
	content := "<siem-export>\\n" +
		`<event ts="2026-01-01T00:00:00Z" host="h1" user="alice" outcome="allow" protocol="tcp" src_ip="10.0.0.1" />` + "\\n" +
		"<bad<> <event ts=\\\"2026-01-01T00:00:00Z\\\"\\n"
	if err := os.WriteFile(src, []byte(content), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	type outcome struct {
		res Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := Import(s, src, Options{EvidenceDir: t.TempDir()})
		done <- outcome{res, err}
	}()
	select {
	case got := <-done:
		if got.err == nil {
			t.Fatal("Import err = nil, want malformed-XML error")
		}
		if !strings.Contains(got.err.Error(), "xml parse error") {
			t.Fatalf("err = %v, want it to report an xml parse error", got.err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Import did not terminate on malformed XML (sticky decoder spin)")
	}
}
