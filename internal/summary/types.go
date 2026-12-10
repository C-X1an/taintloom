// Package summary implements context-insensitive interprocedural taint
// summaries, Tarjan SCC fixed-point iteration, bounded depth-2 allocation-site
// heap abstraction, and deterministic source-level witnesses (FR-005, AC-009,
// AC-010, AC-011, AC-017).
package summary

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/C-X1an/taintloom/internal/frontend"
)

const (
	SummarySchemaVersion = 1
	DefaultMaxWork       = 1000000
	MaxWorkLimit         = 10000000
	MaxFieldDepth        = 2
	MaxWitnessSteps      = 128
)

// WitnessStep is one deterministic step in a source-level abstract flow path.
type WitnessStep struct {
	Function   string `json:"function"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	Col        int    `json:"col"`
	ByteOffset int    `json:"byte_offset"`
	Kind       string `json:"kind"`
	Detail     string `json:"detail"`
}

// Endpoint identifies a source or sink site in a finding.
type Endpoint struct {
	Symbol     string `json:"symbol"`
	Function   string `json:"function"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	Col        int    `json:"col"`
	ByteOffset int    `json:"byte_offset"`
}

// SourceFinding is one deterministic source-to-sink finding with witness.
type SourceFinding struct {
	ID       string        `json:"id"`
	RuleID   string        `json:"rule_id"`
	Category string        `json:"category"`
	Source   Endpoint      `json:"source"`
	Sink     Endpoint      `json:"sink"`
	Witness  []WitnessStep `json:"witness"`
}

// OriginFact records taint originating inside a function that escapes via a
// return value, parameter heap field, or global variable.
type OriginFact struct {
	Source     Endpoint      `json:"source"`
	Category   string        `json:"category"`
	TargetSlot string        `json:"target_slot"`
	Steps      []WitnessStep `json:"steps"`
}

// FlowEdge records an input-slot to output-slot propagation relation for one category.
type FlowEdge struct {
	Category string        `json:"category"`
	FromSlot string        `json:"from_slot"`
	ToSlot   string        `json:"to_slot"`
	Steps    []WitnessStep `json:"steps,omitempty"`
}

// SinkEdge records an input-slot reaching a sink inside a function (or callee).
type SinkEdge struct {
	Category string        `json:"category"`
	FromSlot string        `json:"from_slot"`
	Sink     Endpoint      `json:"sink"`
	Steps    []WitnessStep `json:"steps"`
}

// FuncSummary is the stable, serializable, deterministic summary for one function.
type FuncSummary struct {
	Version     int                   `json:"version"`
	FunctionID  string                `json:"function_id"`
	BodyHash    string                `json:"body_hash"`
	HasReceiver bool                  `json:"has_receiver"`
	ParamCount  int                   `json:"param_count"`
	ResultCount int                   `json:"result_count"`
	Origins     []OriginFact          `json:"origins"`
	Flows       []FlowEdge            `json:"flows"`
	Sinks       []SinkEdge            `json:"sinks"`
	Findings    []SourceFinding       `json:"findings"`
	Calls       []string              `json:"calls"`
	Diagnostics []frontend.Diagnostic `json:"diagnostics"`
	Work        int                   `json:"work,omitempty"`
}

// Stats reports analysis work and incremental reuse counters.
type Stats struct {
	Files             int  `json:"files"`
	Packages          int  `json:"packages"`
	Functions         int  `json:"functions"`
	SummariesReused   int  `json:"summaries_reused"`
	SummariesComputed int  `json:"summaries_computed"`
	Work              int  `json:"work"`
	CacheHit          bool `json:"cache_hit"`
}

// Result is the complete deterministic output of interprocedural source analysis.
type Result struct {
	Coverage       string                  `json:"coverage"`
	Reasons        []string                `json:"reasons"`
	Diagnostics    []frontend.Diagnostic   `json:"diagnostics"`
	Findings       []SourceFinding         `json:"findings"`
	Summaries      map[string]*FuncSummary `json:"-"`
	EquivalentWork int                     `json:"-"`
	Stats          Stats                   `json:"stats"`
}

// JoinFieldPath appends field (which may itself contain dot-separated segments)
// to an abstract heap location, enforcing depth <= MaxFieldDepth followed by
// wildcard "*" while NOT counting symbolic pointer-deref "^" tokens against
// field-depth budget (ARCHITECTURE.md, AUD-04).
func JoinFieldPath(base, field string) string {
	if field == "" {
		return base
	}
	root, existing := splitSlotField(base)
	var rawParts []string
	if existing != "" {
		rawParts = append(rawParts, strings.Split(existing, ".")...)
	}
	rawParts = append(rawParts, strings.Split(field, ".")...)

	const maxDerefDepth = 4
	out := make([]string, 0, len(rawParts))
	fieldDepth := 0
	derefCount := 0
	for _, seg := range rawParts {
		if seg == "" {
			continue
		}
		if seg == "*" {
			out = append(out, "*")
			break
		}
		if seg == "^" {
			if derefCount < maxDerefDepth {
				out = append(out, "^")
				derefCount++
			}
			continue
		}
		if fieldDepth >= MaxFieldDepth {
			out = append(out, "*")
			break
		}
		out = append(out, seg)
		fieldDepth++
	}
	if len(out) == 0 {
		return root
	}
	return root + "#" + strings.Join(out, ".")
}

// splitSlotField splits a slot into (root, fieldPath) using '#' as delimiter so
// dots inside package paths (e.g. "global:example.org/p.G") are never confused
// with struct field paths ("global:example.org/p.G#Field.Sub").
func splitSlotField(slot string) (string, string) {
	idx := strings.IndexByte(slot, '#')
	if idx < 0 {
		return slot, ""
	}
	return slot[:idx], slot[idx+1:]
}

// FieldSuffix returns the field path after '#' (empty if none).
func FieldSuffix(slot string) string {
	_, f := splitSlotField(slot)
	return f
}

// SlotRoot returns the base location before '#'.
func SlotRoot(slot string) string {
	r, _ := splitSlotField(slot)
	return r
}

// FieldPathsOverlap reports whether two depth-capped field paths can refer to
// the same field (exact match or wildcard prefix match). Symbolic deref "^" is
// distinct from wildcard "*".
func FieldPathsOverlap(a, b string) bool {
	if a == b {
		return true
	}
	if a == "*" || b == "*" {
		return true
	}
	if strings.HasSuffix(a, ".*") {
		prefix := strings.TrimSuffix(a, ".*")
		if b == prefix || strings.HasPrefix(b, prefix+".") {
			return true
		}
	}
	if strings.HasSuffix(b, ".*") {
		prefix := strings.TrimSuffix(b, ".*")
		if a == prefix || strings.HasPrefix(a, prefix+".") {
			return true
		}
	}
	return false
}

// FindingID computes the stable deterministic ID for a finding.
func FindingID(ruleID, category string, src, sink Endpoint) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s:%d:%d|%s|%s:%d:%d",
		ruleID, category,
		src.Symbol, src.File, src.Line, src.Col,
		sink.Symbol, sink.File, sink.Line, sink.Col)
	return "TL-" + hex.EncodeToString(h.Sum(nil))[:16]
}

// Canonicalize sorts all slices in FuncSummary deterministically.
func (s *FuncSummary) Canonicalize() {
	if s.Origins == nil {
		s.Origins = []OriginFact{}
	}
	if s.Flows == nil {
		s.Flows = []FlowEdge{}
	}
	if s.Sinks == nil {
		s.Sinks = []SinkEdge{}
	}
	if s.Findings == nil {
		s.Findings = []SourceFinding{}
	}
	if s.Calls == nil {
		s.Calls = []string{}
	}
	if s.Diagnostics == nil {
		s.Diagnostics = []frontend.Diagnostic{}
	}

	sort.Strings(s.Calls)
	s.Calls = dedupStrings(s.Calls)
	s.Diagnostics = frontend.SortDiagnostics(s.Diagnostics)

	sort.Slice(s.Origins, func(i, j int) bool {
		a, b := s.Origins[i], s.Origins[j]
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		if a.TargetSlot != b.TargetSlot {
			return a.TargetSlot < b.TargetSlot
		}
		if k := cmpEndpoint(a.Source, b.Source); k != 0 {
			return k < 0
		}
		return cmpSteps(a.Steps, b.Steps) < 0
	})
	s.Origins = dedupOrigins(s.Origins)

	sort.Slice(s.Flows, func(i, j int) bool {
		a, b := s.Flows[i], s.Flows[j]
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		if a.FromSlot != b.FromSlot {
			return a.FromSlot < b.FromSlot
		}
		if a.ToSlot != b.ToSlot {
			return a.ToSlot < b.ToSlot
		}
		return cmpSteps(a.Steps, b.Steps) < 0
	})
	s.Flows = dedupFlows(s.Flows)

	sort.Slice(s.Sinks, func(i, j int) bool {
		a, b := s.Sinks[i], s.Sinks[j]
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		if a.FromSlot != b.FromSlot {
			return a.FromSlot < b.FromSlot
		}
		if k := cmpEndpoint(a.Sink, b.Sink); k != 0 {
			return k < 0
		}
		return cmpSteps(a.Steps, b.Steps) < 0
	})
	s.Sinks = dedupSinks(s.Sinks)

	s.Findings = DeduplicateAndSortFindings(s.Findings)
}

// DeduplicateAndSortFindings keeps one canonical shortest witness per
// (source, category, sink) tuple and sorts deterministically.
func DeduplicateAndSortFindings(in []SourceFinding) []SourceFinding {
	if len(in) == 0 {
		return []SourceFinding{}
	}
	byKey := map[string]SourceFinding{}
	for _, f := range in {
		key := fmt.Sprintf("%s|%s|%s|%s:%d:%d|%s|%s:%d:%d",
			f.RuleID, f.Category,
			f.Source.Symbol, f.Source.File, f.Source.Line, f.Source.Col,
			f.Sink.Symbol, f.Sink.File, f.Sink.Line, f.Sink.Col)
		cur, exists := byKey[key]
		if !exists || cmpSteps(f.Witness, cur.Witness) < 0 {
			byKey[key] = f
		}
	}
	out := make([]SourceFinding, 0, len(byKey))
	for _, f := range byKey {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		if k := cmpEndpoint(a.Source, b.Source); k != 0 {
			return k < 0
		}
		if k := cmpEndpoint(a.Sink, b.Sink); k != 0 {
			return k < 0
		}
		return a.ID < b.ID
	})
	return out
}

func cmpEndpoint(a, b Endpoint) int {
	if a.Symbol != b.Symbol {
		return strings.Compare(a.Symbol, b.Symbol)
	}
	if a.File != b.File {
		return strings.Compare(a.File, b.File)
	}
	if a.Line != b.Line {
		if a.Line < b.Line {
			return -1
		}
		return 1
	}
	if a.Col != b.Col {
		if a.Col < b.Col {
			return -1
		}
		return 1
	}
	return strings.Compare(a.Function, b.Function)
}

func cmpSteps(a, b []WitnessStep) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	for i := range a {
		if a[i].Function != b[i].Function {
			return strings.Compare(a[i].Function, b[i].Function)
		}
		if a[i].File != b[i].File {
			return strings.Compare(a[i].File, b[i].File)
		}
		if a[i].Line != b[i].Line {
			if a[i].Line < b[i].Line {
				return -1
			}
			return 1
		}
		if a[i].Col != b[i].Col {
			if a[i].Col < b[i].Col {
				return -1
			}
			return 1
		}
		if a[i].Kind != b[i].Kind {
			return strings.Compare(a[i].Kind, b[i].Kind)
		}
		if a[i].Detail != b[i].Detail {
			return strings.Compare(a[i].Detail, b[i].Detail)
		}
	}
	return 0
}

func dedupStrings(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

func dedupOrigins(in []OriginFact) []OriginFact {
	if len(in) <= 1 {
		return in
	}
	out := in[:1]
	for _, cur := range in[1:] {
		prev := out[len(out)-1]
		if cur.Category == prev.Category && cur.TargetSlot == prev.TargetSlot && cur.Source == prev.Source {
			continue
		}
		out = append(out, cur)
	}
	return out
}

func dedupFlows(in []FlowEdge) []FlowEdge {
	if len(in) <= 1 {
		return in
	}
	out := in[:1]
	for _, cur := range in[1:] {
		prev := out[len(out)-1]
		if cur.Category == prev.Category && cur.FromSlot == prev.FromSlot && cur.ToSlot == prev.ToSlot {
			continue
		}
		out = append(out, cur)
	}
	return out
}

func dedupSinks(in []SinkEdge) []SinkEdge {
	if len(in) <= 1 {
		return in
	}
	out := in[:1]
	for _, cur := range in[1:] {
		prev := out[len(out)-1]
		if cur.Category == prev.Category && cur.FromSlot == prev.FromSlot && cur.Sink == prev.Sink {
			continue
		}
		out = append(out, cur)
	}
	return out
}

// Digest returns a deterministic SHA256 over the semantic relation content of s
// for fixed-point convergence detection.
func (s *FuncSummary) Digest() string {
	h := sha256.New()
	for _, o := range s.Origins {
		fmt.Fprintf(h, "O|%s|%s|%s:%d:%d|%s|%d\n", o.Category, o.TargetSlot, o.Source.File, o.Source.Line, o.Source.Col, o.Source.Symbol, len(o.Steps))
	}
	for _, f := range s.Flows {
		fmt.Fprintf(h, "F|%s|%s->%s\n", f.Category, f.FromSlot, f.ToSlot)
	}
	for _, k := range s.Sinks {
		fmt.Fprintf(h, "S|%s|%s->%s|%s:%d:%d|%d\n", k.Category, k.FromSlot, k.Sink.Symbol, k.Sink.File, k.Sink.Line, k.Sink.Col, len(k.Steps))
	}
	for _, fn := range s.Findings {
		fmt.Fprintf(h, "X|%s|%d\n", fn.ID, len(fn.Witness))
	}
	for _, d := range s.Diagnostics {
		fmt.Fprintf(h, "D|%s|%s:%d:%d\n", d.Code, d.File, d.Line, d.Col)
	}
	return hex.EncodeToString(h.Sum(nil))
}
