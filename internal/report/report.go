// Package report renders deterministic, bounded, escaped JSON, OASIS SARIF
// v2.1.0, and accessible static HTML reports (FR-008, UX-001, AC-018, AC-027).
package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/C-X1an/taintloom/internal/frontend"
	"github.com/C-X1an/taintloom/internal/incremental"
	"github.com/C-X1an/taintloom/internal/summary"
)

// ErrOutputBudgetTooSmall is returned when maxBytes is smaller than the minimal valid report envelope.
var ErrOutputBudgetTooSmall = errors.New("max-output-bytes is smaller than minimal valid report envelope")

const (
	ReportSchemaVersion = 1
	MaxOutputBytes      = 16 << 20 // 16 MiB hard ceiling (AC-027)
)

// LimitsInfo exposes enforced analysis and output caps in report metadata.
type LimitsInfo struct {
	MaxWork        int   `json:"max_work"`
	MaxOutputBytes int   `json:"max_output_bytes"`
	DeadlineSec    int   `json:"deadline_seconds"`
	MaxFiles       int   `json:"max_files"`
	MaxBytes       int64 `json:"max_bytes"`
}

// SourceReport is the canonical v1 source-mode report envelope (API_SPEC.md).
type SourceReport struct {
	Version         int                     `json:"version"`
	AnalyzerVersion string                  `json:"analyzer_version"`
	ModulePath      string                  `json:"module_path"`
	SnapshotSHA256  string                  `json:"snapshot_sha256"`
	PolicySHA256    string                  `json:"policy_sha256"`
	EnvIdentity     string                  `json:"env_identity"`
	Toolchain       frontend.ToolchainInfo  `json:"toolchain"`
	Coverage        string                  `json:"coverage"`
	Disclaimer      string                  `json:"disclaimer"`
	Reasons         []string                `json:"reasons"`
	Diagnostics     []frontend.Diagnostic   `json:"diagnostics"`
	Findings        []summary.SourceFinding `json:"findings"`
	Stats           summary.Stats           `json:"stats"`
	Limits          LimitsInfo              `json:"limits"`
}

// Build constructs a canonical SourceReport from an analysis run.
func Build(
	lp *frontend.LoweredProgram,
	rr *incremental.RunResult,
	policySHA256 string,
	lim LimitsInfo,
) SourceReport {
	if lim.MaxOutputBytes <= 0 || lim.MaxOutputBytes > MaxOutputBytes {
		lim.MaxOutputBytes = MaxOutputBytes
	}
	res := rr.Summary
	reasons := append([]string(nil), res.Reasons...)
	if reasons == nil {
		reasons = []string{}
	}
	diags := append([]frontend.Diagnostic(nil), res.Diagnostics...)
	if diags == nil {
		diags = []frontend.Diagnostic{}
	}
	findings := append([]summary.SourceFinding(nil), res.Findings...)
	if findings == nil {
		findings = []summary.SourceFinding{}
	}
	tc := lp.Toolchain
	if tc.BuildTags == nil {
		tc.BuildTags = []string{}
	}
	return SourceReport{
		Version:         ReportSchemaVersion,
		AnalyzerVersion: incremental.AnalyzerVersion,
		ModulePath:      lp.Snapshot.ModulePath,
		SnapshotSHA256:  lp.Snapshot.SnapshotSHA256,
		PolicySHA256:    policySHA256,
		EnvIdentity:     rr.EnvIdentity,
		Toolchain:       tc,
		Coverage:        res.Coverage,
		Disclaimer:      DisclaimerFor(res.Coverage),
		Reasons:         reasons,
		Diagnostics:     diags,
		Findings:        findings,
		Stats:           res.Stats,
		Limits:          lim,
	}
}

// DisclaimerFor returns the mandatory non-false-assurance message (SEC-002 / AC-026).
func DisclaimerFor(coverage string) string {
	if coverage == "COMPLETE" {
		return "COMPLETE refers only to the declared Go snapshot, supported v1 subset, and operator policy model; never a vulnerability-free claim."
	}
	return "INCOMPLETE analysis: unsupported Go constructs, model mismatches, or resource limits were encountered; absence of findings is NOT equivalent to safety."
}

// RenderJSON renders rep as deterministic JSON, enforcing maxBytes (AC-027).
func RenderJSON(rep SourceReport, maxBytes int) ([]byte, SourceReport, error) {
	return renderCapped(rep, maxBytes, func(r SourceReport) ([]byte, error) {
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(b, '\n'), nil
	})
}

// renderCapped deterministically enforces maxBytes for any format renderer.
func renderCapped(
	rep SourceReport,
	maxBytes int,
	render func(SourceReport) ([]byte, error),
) ([]byte, SourceReport, error) {
	if maxBytes <= 0 {
		maxBytes = MaxOutputBytes
	}
	rep.NormalizeEmptySlices()
	raw, err := render(rep)
	if err != nil {
		return nil, rep, err
	}
	if len(raw) <= maxBytes {
		return raw, rep, nil
	}

	// Mark incomplete with output_budget and binary-search finding count.
	rep.Coverage = "INCOMPLETE"
	rep.Disclaimer = DisclaimerFor("INCOMPLETE")
	rep.Reasons = addUniqueSorted(rep.Reasons, "output_budget")
	rep.Diagnostics = frontend.SortDiagnostics(append(rep.Diagnostics, frontend.Diagnostic{
		Code:    "output_budget",
		Message: fmt.Sprintf("report truncated deterministically to fit <= %d byte ceiling", maxBytes),
	}))

	allFindings := rep.Findings
	lo, hi := 0, len(allFindings)
	bestCount := -1
	var bestBytes []byte
	for lo <= hi {
		mid := lo + (hi-lo)/2
		cand := rep
		if mid == 0 {
			cand.Findings = []summary.SourceFinding{}
		} else {
			cand.Findings = allFindings[:mid]
		}
		b, err := render(cand)
		if err != nil {
			return nil, rep, err
		}
		if len(b) <= maxBytes {
			bestCount = mid
			bestBytes = b
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if bestCount >= 0 {
		if bestCount == 0 {
			rep.Findings = []summary.SourceFinding{}
		} else {
			rep.Findings = allFindings[:bestCount]
		}
		return bestBytes, rep, nil
	}

	// Even with 0 findings, diagnostics list exceeded maxBytes -> trim diagnostics while keeping output_budget.
	rep.Findings = []summary.SourceFinding{}
	allDiags := rep.Diagnostics
	lo, hi = 0, len(allDiags)
	bestDiag := 0
	bestBytes = nil
	for lo <= hi {
		mid := lo + (hi-lo)/2
		cand := rep
		ds := make([]frontend.Diagnostic, 0, mid+1)
		hasBudget := false
		for i := 0; i < mid && i < len(allDiags); i++ {
			if allDiags[i].Code == "output_budget" {
				hasBudget = true
			}
			ds = append(ds, allDiags[i])
		}
		if !hasBudget {
			ds = append(ds, frontend.Diagnostic{
				Code:    "output_budget",
				Message: "report truncated deterministically to fit output byte ceiling",
			})
		}
		cand.Diagnostics = frontend.SortDiagnostics(ds)
		b, err := render(cand)
		if err != nil {
			return nil, rep, err
		}
		if len(b) <= maxBytes {
			bestDiag = mid
			bestBytes = b
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if bestBytes != nil {
		ds := append([]frontend.Diagnostic(nil), allDiags[:bestDiag]...)
		rep.Diagnostics = frontend.SortDiagnostics(append(ds, frontend.Diagnostic{
			Code:    "output_budget",
			Message: "report truncated deterministically to fit output byte ceiling",
		}))
		return bestBytes, rep, nil
	}

	// Minimal envelope fallback (only output_budget reason).
	rep.Diagnostics = []frontend.Diagnostic{{Code: "output_budget", Message: "output truncated"}}
	rep.Reasons = []string{"output_budget"}
	b, err := render(rep)
	if err != nil {
		return nil, rep, err
	}
	if len(b) > maxBytes {
		return nil, rep, ErrOutputBudgetTooSmall
	}
	return b, rep, nil
}

// NormalizeEmptySlices guarantees JSON arrays serialize as [] instead of null.
func (r *SourceReport) NormalizeEmptySlices() {
	if r.Reasons == nil {
		r.Reasons = []string{}
	}
	if r.Diagnostics == nil {
		r.Diagnostics = []frontend.Diagnostic{}
	}
	if r.Findings == nil {
		r.Findings = []summary.SourceFinding{}
	}
	if r.Toolchain.BuildTags == nil {
		r.Toolchain.BuildTags = []string{}
	}
	if r.Disclaimer == "" {
		r.Disclaimer = DisclaimerFor(r.Coverage)
	}
}

// SafeRelativeURI ensures artifact URIs in SARIF/HTML are safe, relative,
// scheme-free, traversal-free POSIX paths (API_SPEC.md / TH-007).
func SafeRelativeURI(raw string) string {
	s := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	if s == "" {
		return "unknown"
	}
	// Reject URI schemes (http:, https:, file:, javascript:, etc.) and Windows drive prefixes.
	if strings.Contains(s, "://") || strings.Contains(strings.ToLower(s), "javascript:") || strings.Contains(strings.ToLower(s), "data:") {
		return "sanitized-uri"
	}
	s = strings.TrimLeft(s, "/")
	cleaned := path.Clean(s)
	if cleaned == "." || cleaned == "" || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, ":") {
		return "sanitized-path"
	}
	// Strip ASCII control characters.
	var b strings.Builder
	for _, r := range cleaned {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return "unknown"
	}
	// Percent-encode each POSIX path segment per RFC 3986 (required by OASIS SARIF 2.1.0 uri-reference).
	segs := strings.Split(out, "/")
	for i, seg := range segs {
		segs[i] = url.PathEscape(seg)
	}
	return strings.Join(segs, "/")
}

func addUniqueSorted(in []string, val string) []string {
	for _, s := range in {
		if s == val {
			return in
		}
	}
	out := append(append([]string(nil), in...), val)
	sort.Strings(out)
	return out
}
