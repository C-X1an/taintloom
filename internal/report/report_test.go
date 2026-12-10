package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/C-X1an/taintloom/internal/frontend"
	"github.com/C-X1an/taintloom/internal/summary"
)

func syntheticHostileReport() SourceReport {
	return SourceReport{
		Version:         1,
		AnalyzerVersion: "0.1.0",
		ModulePath:      `example.org/<script>alert(1)</script>`,
		SnapshotSHA256:  strings.Repeat("a", 64),
		PolicySHA256:    strings.Repeat("b", 64),
		EnvIdentity:     strings.Repeat("c", 64),
		Toolchain: frontend.ToolchainInfo{
			GoVersion:     "go1.27.4",
			XToolsVersion: "v0.53.0",
			GOOS:          "linux",
			GOARCH:        "amd64",
			BuildTags:     []string{},
			Isolation:     "linux_netns",
		},
		Coverage:   "INCOMPLETE",
		Disclaimer: DisclaimerFor("INCOMPLETE"),
		Reasons:    []string{"unsupported:reflection"},
		Diagnostics: []frontend.Diagnostic{{
			Code:     "unsupported:reflection",
			Message:  `hostile "><img src=x onerror=alert(1)>`,
			Function: `pkg.<script>evil()</script>`,
			File:     `javascript:alert(1)`,
			Line:     10,
			Col:      2,
		}},
		Findings: []summary.SourceFinding{{
			ID:       "TL-0123456789abcdef",
			RuleID:   "taintloom/untrusted",
			Category: "untrusted",
			Source: summary.Endpoint{
				Symbol:   `example.org/in.Read<script>`,
				Function: `example.org/app.Main`,
				File:     `../etc/passwd`,
				Line:     12,
				Col:      5,
			},
			Sink: summary.Endpoint{
				Symbol:   `example.org/out.Exec' onmouseover='alert(1)`,
				Function: `example.org/app.Main`,
				File:     `cmd/app/main.go`,
				Line:     24,
				Col:      3,
			},
			Witness: []summary.WitnessStep{
				{Function: "example.org/app.Main", File: "cmd/app/main.go", Line: 12, Col: 5, Kind: "source", Detail: "<svg onload=alert(1)>"},
				{Function: "example.org/app.Main", File: "cmd/app/main.go", Line: 24, Col: 3, Kind: "sink", Detail: "exec"},
			},
		}},
		Stats:  summary.Stats{Files: 2, Packages: 1, Functions: 3, Work: 42},
		Limits: LimitsInfo{MaxWork: 1000000, MaxOutputBytes: MaxOutputBytes, DeadlineSec: 60, MaxFiles: 10000, MaxBytes: 100 << 20},
	}
}

// AC-018: Hostile XSS strings escaped in HTML, INCOMPLETE visible, SARIF v2.1.0 valid with safe URIs.
func TestHostileStringsHTMLAndSARIFAC018(t *testing.T) {
	rep := syntheticHostileReport()

	htmlBytes, _, err := RenderHTML(rep, MaxOutputBytes)
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	hs := string(htmlBytes)
	// Verify raw hostile markup was HTML-escaped and never emitted as live tags/attributes.
	for _, forbidden := range []string{"<script", "<img", "<svg", "<iframe", "javascript:alert"} {
		if strings.Contains(strings.ToLower(hs), forbidden) {
			t.Fatalf("XSS FAILURE: unescaped %q found in HTML", forbidden)
		}
	}
	// Parse every HTML tag in the rendered output and verify zero inline event-handler
	// attributes (on*) and zero external/javascript URLs on any attribute.
	for rest := hs; ; {
		start := strings.IndexByte(rest, '<')
		if start < 0 {
			break
		}
		rest = rest[start+1:]
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			t.Fatal("malformed unclosed HTML tag")
		}
		tag := strings.ToLower(rest[:end])
		rest = rest[end+1:]
		if strings.HasPrefix(tag, "!") || strings.HasPrefix(tag, "/") {
			continue
		}
		// Reject any event handler attribute or javascript: URI inside any live HTML tag.
		if strings.Contains(tag, " on") || strings.Contains(tag, "\ton") || strings.Contains(tag, "javascript:") || strings.Contains(tag, "http://") || strings.Contains(tag, "https://") {
			t.Fatalf("XSS/EXTERNAL FAILURE in live HTML tag <%s>", tag)
		}
	}
	if !strings.Contains(hs, "INCOMPLETE") || !strings.Contains(hs, "Content-Security-Policy") {
		t.Fatal("HTML missing INCOMPLETE visibility or CSP header")
	}

	sarifBytes, _, err := RenderSARIF(rep, MaxOutputBytes)
	if err != nil {
		t.Fatalf("RenderSARIF failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("SARIF invalid JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", parsed["version"])
	}
	runs := parsed["runs"].([]any)
	run0 := runs[0].(map[string]any)
	props := run0["properties"].(map[string]any)
	if props["coverage"] != "INCOMPLETE" {
		t.Fatalf("SARIF properties missing INCOMPLETE: %+v", props)
	}
	inv := run0["invocations"].([]any)[0].(map[string]any)
	notifs := inv["toolExecutionNotifications"].([]any)
	if len(notifs) < 2 {
		t.Fatalf("SARIF missing toolExecutionNotifications for INCOMPLETE: %+v", notifs)
	}
	// Verify unsafe URIs (../etc/passwd, javascript:alert(1)) were sanitized.
	if bytes.Contains(sarifBytes, []byte("../etc/passwd")) || bytes.Contains(sarifBytes, []byte("javascript:")) {
		t.Fatalf("SARIF leaked unsafe artifact URI: %s", string(sarifBytes))
	}
}

// AC-027: Deterministic output byte cap across JSON, SARIF, and HTML.
func TestOutputByteCapDeterministicAC027(t *testing.T) {
	rep := syntheticHostileReport()
	rep.Coverage = "COMPLETE"
	rep.Reasons = []string{}
	rep.Diagnostics = []frontend.Diagnostic{}
	rep.Findings = nil
	for i := 0; i < 150; i++ {
		rep.Findings = append(rep.Findings, summary.SourceFinding{
			ID:       fmt.Sprintf("TL-%016d", i),
			RuleID:   "taintloom/untrusted",
			Category: "untrusted",
			Source:   summary.Endpoint{Symbol: "example.org/p.Read", Function: "main", File: "main.go", Line: i + 1, Col: 1},
			Sink:     summary.Endpoint{Symbol: "example.org/p.Exec", Function: "main", File: "main.go", Line: i + 200, Col: 1},
			Witness: []summary.WitnessStep{
				{Function: "main", File: "main.go", Line: i + 1, Col: 1, Kind: "source", Detail: strings.Repeat("s", 80)},
				{Function: "main", File: "main.go", Line: i + 200, Col: 1, Kind: "sink", Detail: strings.Repeat("k", 80)},
			},
		})
	}

	const capLimit = 8192
	for _, tc := range []struct {
		name string
		fn   func(SourceReport, int) ([]byte, SourceReport, error)
		json bool
	}{
		{"json", RenderJSON, true},
		{"sarif", RenderSARIF, true},
		{"html", RenderHTML, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b1, r1, err := tc.fn(rep, capLimit)
			if err != nil {
				t.Fatalf("render failed: %v", err)
			}
			if len(b1) > capLimit {
				t.Fatalf("output %d exceeded cap %d", len(b1), capLimit)
			}
			if r1.Coverage != "INCOMPLETE" {
				t.Fatalf("expected INCOMPLETE after cap, got %s", r1.Coverage)
			}
			hasBudget := false
			for _, rs := range r1.Reasons {
				if rs == "output_budget" {
					hasBudget = true
				}
			}
			if !hasBudget {
				t.Fatalf("expected output_budget in reasons, got %v", r1.Reasons)
			}
			if tc.json && !json.Valid(b1) {
				t.Fatal("capped output is not valid JSON")
			}
			b2, _, err := tc.fn(rep, capLimit)
			if err != nil || !bytes.Equal(b1, b2) {
				t.Fatal("capped output is non-deterministic")
			}
			// Impossibly tiny byte ceiling must fail explicitly rather than violating ceiling.
			if _, _, err := tc.fn(rep, 50); err != ErrOutputBudgetTooSmall {
				t.Fatalf("expected ErrOutputBudgetTooSmall for tiny cap, got %v", err)
			}
		})
	}

	// RFC 3986 percent-encoding of spaces and unsafe characters in SafeRelativeURI.
	if got := SafeRelativeURI("dir with space/bad<file>.go"); got != "dir%20with%20space/bad%3Cfile%3E.go" {
		t.Fatalf("unexpected SafeRelativeURI: %q", got)
	}
	if got := SafeRelativeURI("cmd/app/main.go"); got != "cmd/app/main.go" {
		t.Fatalf("clean POSIX path altered: %q", got)
	}
}

// AUD-02 & AUD-09 regressions: control-character traversal bypass in SafeRelativeURI
// and exact returned-vs-serialized agreement when trimming diagnostics in renderCapped.
func TestSafeRelativeURIControlCharBypassAndDiagCapAgreement(t *testing.T) {
	// AUD-02: control chars stripped BEFORE traversal/leading-slash/scheme checks.
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{".\x01./etc/passwd", "sanitized-path"},
		{"/\x01/etc/passwd", "sanitized-path"},
		{"/etc/passwd", "sanitized-path"},
		{"a/b/../../../etc/passwd", "sanitized-path"},
		{"jav\x01ascript:alert(1)", "sanitized-uri"},
		{"fi\x01le:///etc/passwd", "sanitized-uri"},
		{"C:\\Windows\\System32\\cmd.exe", "sanitized-path"},
		{"\x00\x01\x1f", "unknown"},
	} {
		got := SafeRelativeURI(tc.raw)
		if got != tc.want {
			t.Fatalf("SafeRelativeURI(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if strings.HasPrefix(got, "/") || strings.Contains(got, "..") || strings.Contains(got, ":") {
			t.Fatalf("SafeRelativeURI(%q) returned unsafe URI %q", tc.raw, got)
		}
	}

	// AUD-09: when diagnostics exceed maxBytes (with 0 findings), returned SourceReport
	// MUST equal the serialized JSON bytes with zero duplicate output_budget entries.
	rep := syntheticHostileReport()
	rep.Findings = []summary.SourceFinding{}
	rep.Diagnostics = nil
	for i := 0; i < 60; i++ {
		rep.Diagnostics = append(rep.Diagnostics, frontend.Diagnostic{
			Code:    "unsupported:unknown_call",
			Message: fmt.Sprintf("unmodelled call #%03d %s", i, strings.Repeat("x", 60)),
			File:    "main.go",
			Line:    i + 1,
			Col:     1,
		})
	}
	rawBytes, finalRep, err := RenderJSON(rep, 4096)
	if err != nil {
		t.Fatalf("RenderJSON diag cap failed: %v", err)
	}
	if len(rawBytes) > 4096 {
		t.Fatalf("output %d exceeded 4096", len(rawBytes))
	}
	var decoded SourceReport
	if err := json.Unmarshal(rawBytes, &decoded); err != nil {
		t.Fatalf("invalid capped JSON: %v", err)
	}
	reEncodedFinal, _ := json.MarshalIndent(finalRep, "", "  ")
	reEncodedFinal = append(reEncodedFinal, '\n')
	if !bytes.Equal(rawBytes, reEncodedFinal) {
		t.Fatalf("AUD-09 FAILURE: returned SourceReport differs from serialized bytes!\nserialized=%s\nreturned=%s", string(rawBytes), string(reEncodedFinal))
	}
	budgetDiagCount := 0
	for _, d := range decoded.Diagnostics {
		if d.Code == "output_budget" {
			budgetDiagCount++
		}
	}
	if budgetDiagCount != 1 {
		t.Fatalf("expected exactly 1 output_budget diagnostic, got %d: %+v", budgetDiagCount, decoded.Diagnostics)
	}
	budgetReasonCount := 0
	for _, r := range decoded.Reasons {
		if r == "output_budget" {
			budgetReasonCount++
		}
	}
	if budgetReasonCount != 1 {
		t.Fatalf("expected exactly 1 output_budget reason, got %d: %+v", budgetReasonCount, decoded.Reasons)
	}
}
