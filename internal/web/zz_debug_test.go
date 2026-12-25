package web

import (
	"bytes"
	"strings"
	"testing"

	"chronicle/internal/redact"
	"chronicle/internal/report"
)

func TestTitleRedactionDirectAndHTTP(t *testing.T) {
	sv, _ := newTestServer(t, false)
	c, err := sv.st.CreateCase("op password=hunter2", "title leak fixture")
	if err != nil {
		t.Fatal(err)
	}
	// Direct flow
	rep, err := sv.buildReport(c.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	report.ApplyRedactions(&rep, redact.Options{})
	var buf bytes.Buffer
	if err := report.WriteJSON(&buf, rep); err != nil {
		t.Fatal(err)
	}
	directHas := strings.Contains(buf.String(), "hunter2")
	// HTTP flow
	rr := do(t, sv, "GET", "/api/export?format=json&case=1", nil)
	httpHas := strings.Contains(rr.Body.String(), "hunter2")
	if rr.Code != 200 || directHas || httpHas {
		t.Fatalf("status=%d direct leak=%v HTTP leak=%v", rr.Code, directHas, httpHas)
	}
}
