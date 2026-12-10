package summary

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/C-X1an/taintloom/internal/frontend"
	"github.com/C-X1an/taintloom/internal/policy"
)

func runSourceAnalysis(t *testing.T, files map[string]string, policyJSON string) *Result {
	t.Helper()
	dir := t.TempDir()
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	pol, err := policy.Decode(strings.NewReader(policyJSON))
	if err != nil {
		t.Fatalf("policy decode: %v", err)
	}
	snap, err := frontend.CreateSnapshot(dir, t.TempDir(), frontend.DefaultLimits())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	defer snap.Close()
	loaded, err := frontend.Load(context.Background(), snap, frontend.LoadOptions{TmpDir: t.TempDir()})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	lp, err := frontend.Lower(loaded)
	if err != nil {
		t.Fatalf("lower: %v", err)
	}
	res, err := Analyze(context.Background(), lp, pol, Options{MaxWork: DefaultMaxWork})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	return res
}

const basePolicy = `{
  "version": 1,
  "models": [
    {"symbol": "example.org/app/io.ReadUntrusted", "kind": "source", "results": [0], "categories": ["untrusted", "path"]},
    {"symbol": "example.org/app/io.ReadSecret", "kind": "source", "results": [0], "categories": ["secret"]},
    {"symbol": "example.org/app/safe.CleanPath", "kind": "sanitizer", "args": [0], "results": [0], "categories": ["path"], "precondition": "trusted_model"},
    {"symbol": "example.org/app/sink.Exec", "kind": "sink", "args": [0], "categories": ["untrusted"]},
    {"symbol": "example.org/app/sink.Open", "kind": "sink", "args": [0], "categories": ["path"]},
    {"symbol": "example.org/app/sink.Log", "kind": "sink", "args": [0], "categories": ["secret"]}
  ]
}`

func basePackages() map[string]string {
	return map[string]string{
		"go.mod":     "module example.org/app\n\ngo 1.26.0\n",
		"io/io.go":   "package io\nfunc ReadUntrusted() string { return \"\" }\nfunc ReadSecret() string { return \"\" }\n",
		"safe/s.go":  "package safe\nfunc CleanPath(s string) string { return s }\n",
		"other/s.go": "package other\nfunc CleanPath(s string) string { return s }\n",
		"sink/k.go":  "package sink\nfunc Exec(cmd string) {}\nfunc Open(p string) {}\nfunc Log(s string) {}\n",
	}
}

// AC-009: Real Go source lowering (assignment, phi, conversion, string concat, real locations).
func TestSourceFlowPhiAndLocationsAC009(t *testing.T) {
	files := basePackages()
	files["main.go"] = `package main

import (
	"example.org/app/io"
	"example.org/app/sink"
)

func handle(flag bool) {
	v := "clean"
	if flag {
		raw := io.ReadUntrusted()
		b := []byte(raw)
		v = string(b) + "/sub"
	}
	sink.Exec(v)
}

func main() { handle(true) }
`
	res := runSourceAnalysis(t, files, basePolicy)
	if res.Coverage != "COMPLETE" {
		t.Fatalf("expected COMPLETE, got %s reasons=%v diags=%+v", res.Coverage, res.Reasons, res.Diagnostics)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.Category != "untrusted" || f.Source.File != "main.go" || f.Sink.File != "main.go" || f.Source.Line == 0 || f.Sink.Line <= f.Source.Line {
		t.Fatalf("invalid finding metadata: %+v", f)
	}
	if len(f.Witness) < 2 {
		t.Fatalf("expected multi-step witness, got %+v", f.Witness)
	}
}

// AC-010: Cross-function flow, NO cross-return confusion, direct & mutual recursion.
func TestInterproceduralSummariesAndRecursionAC010(t *testing.T) {
	files := basePackages()
	files["main.go"] = `package main

import (
	"example.org/app/io"
	"example.org/app/sink"
)

func identity(x string) string { return x }

func recurse(n int, x string) string {
	if n <= 0 {
		return x
	}
	return recurse(n-1, x)
}

func even(n int, x string) string {
	if n <= 0 {
		return x
	}
	return odd(n-1, x)
}

func odd(n int, x string) string {
	if n <= 0 {
		return "done"
	}
	return even(n-1, x)
}

func main() {
	// Cross-return isolation: identity called with tainted AND clean.
	_ = identity(io.ReadUntrusted())
	clean := identity("literal")
	sink.Exec(clean) // MUST NOT trigger!

	// Direct recursion propagates taint.
	r1 := recurse(3, io.ReadSecret())
	sink.Log(r1) // MUST trigger (secret)!

	// Mutual recursion propagates taint.
	r2 := even(4, io.ReadUntrusted())
	sink.Open(r2) // MUST trigger (path)!
}
`
	res := runSourceAnalysis(t, files, basePolicy)
	if res.Coverage != "COMPLETE" {
		t.Fatalf("expected COMPLETE, got %s reasons=%v", res.Coverage, res.Reasons)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("expected exactly 2 findings (secret via recurse, path via mutual rec; zero cross-return FP), got %d: %+v", len(res.Findings), res.Findings)
	}
	cats := map[string]bool{}
	for _, f := range res.Findings {
		cats[f.Category+":"+f.Sink.Symbol] = true
	}
	if !cats["secret:example.org/app/sink.Log"] || !cats["path:example.org/app/sink.Open"] {
		t.Fatalf("unexpected finding set: %+v", cats)
	}
}

// AC-011: Struct fields (field-sensitive), pointer aliasing, slice, map, known RTA interface,
// and unknown empty-target interface -> INCOMPLETE.
func TestHeapSlicesMapsAndInterfacesAC011(t *testing.T) {
	files := basePackages()
	files["main.go"] = `package main

import (
	"example.org/app/io"
	"example.org/app/sink"
)

type Req struct {
	Dirty string
	Safe  string
}

func makeReq(x string) *Req {
	return &Req{Dirty: x, Safe: "constant"}
}

type Runner interface {
	Run(s string)
}

type CmdRunner struct{}

func (CmdRunner) Run(s string) {
	sink.Exec(s)
}

func main() {
	// 1. Field sensitivity across function boundary: Safe must NOT fire; Dirty MUST fire.
	r := makeReq(io.ReadUntrusted())
	sink.Open(r.Safe)  // NO finding
	sink.Open(r.Dirty) // FINDING (path)

	// 2. Pointer alias: *p2 = secret -> *p1 reaches sink.Log
	val := "init"
	p1 := &val
	p2 := p1
	*p2 = io.ReadSecret()
	sink.Log(*p1) // FINDING (secret)

	// 3. Map & slice conservative element aggregation
	m := make(map[string]string)
	m["a"] = io.ReadSecret()
	var sl []string
	sl = append(sl, m["b"])
	sink.Log(sl[0]) // FINDING (secret)

	// 4. Known concrete interface implementation resolved via RTA
	var runner Runner = CmdRunner{}
	runner.Run(io.ReadUntrusted()) // FINDING (untrusted)
}
`
	res := runSourceAnalysis(t, files, basePolicy)
	if res.Coverage != "COMPLETE" {
		t.Fatalf("expected COMPLETE for resolved RTA & heap fixture, got %s reasons=%v diags=%+v", res.Coverage, res.Reasons, res.Diagnostics)
	}
	// Check exact expected sinks: sink.Open (r.Dirty), sink.Log (*p1), sink.Log (sl[0]), sink.Exec (CmdRunner.Run).
	// Specifically verify r.Safe did NOT fire at sink.Open!
	openFindings := 0
	execFindings := 0
	logFindings := 0
	for _, f := range res.Findings {
		switch f.Sink.Symbol {
		case "example.org/app/sink.Open":
			openFindings++
		case "example.org/app/sink.Exec":
			execFindings++
		case "example.org/app/sink.Log":
			logFindings++
		}
	}
	if openFindings != 1 || execFindings != 1 || logFindings != 2 {
		t.Fatalf("unexpected counts open=%d exec=%d log=%d; findings=%+v", openFindings, execFindings, logFindings, res.Findings)
	}

	// Now test unknown interface target (no concrete implementation in module) -> INCOMPLETE!
	filesUnknown := basePackages()
	filesUnknown["main.go"] = `package main

type UnknownIface interface {
	Transform(s string) string
}

func useUnknown(u UnknownIface, s string) string {
	return u.Transform(s)
}

func main() { _ = useUnknown }
`
	resUnknown := runSourceAnalysis(t, filesUnknown, basePolicy)
	if resUnknown.Coverage != "INCOMPLETE" {
		t.Fatalf("expected INCOMPLETE for unimplemented interface call, got %s", resUnknown.Coverage)
	}
	foundDyn := false
	for _, r := range resUnknown.Reasons {
		if r == "unsupported:dynamic_call" {
			foundDyn = true
		}
	}
	if !foundDyn {
		t.Fatalf("expected unsupported:dynamic_call reason, got %v", resUnknown.Reasons)
	}
}

// AC-017: Exact symbol matching (no basename sanitization), category-specific sanitization,
// and signature mismatch -> INCOMPLETE + does NOT sanitize.
func TestPolicyExactSymbolAndMismatchAC017(t *testing.T) {
	files := basePackages()
	files["main.go"] = `package main

import (
	"example.org/app/io"
	"example.org/app/other"
	"example.org/app/safe"
	"example.org/app/sink"
)

func main() {
	// 1. Modelled sanitizer removes ONLY "path", NOT "untrusted".
	v1 := safe.CleanPath(io.ReadUntrusted())
	sink.Open(v1) // sanitized (path) -> NO finding
	sink.Exec(v1) // NOT sanitized (untrusted) -> FINDING

	// 2. Unrelated package with identical basename CleanPath MUST NOT sanitize!
	v2 := other.CleanPath(io.ReadUntrusted())
	sink.Open(v2) // MUST fire (path)!
}
`
	res := runSourceAnalysis(t, files, basePolicy)
	if res.Coverage != "COMPLETE" {
		t.Fatalf("expected COMPLETE, got %s reasons=%v", res.Coverage, res.Reasons)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("expected 2 findings (untrusted past safe.CleanPath + path past other.CleanPath), got %d: %+v", len(res.Findings), res.Findings)
	}

	// 3. Signature mismatch in policy MUST mark INCOMPLETE and MUST NOT sanitize!
	badSigPolicy := `{
  "version": 1,
  "models": [
    {"symbol": "example.org/app/io.ReadUntrusted", "kind": "source", "results": [0], "categories": ["path"]},
    {"symbol": "example.org/app/safe.CleanPath", "kind": "sanitizer", "args": [5], "results": [0], "categories": ["path"]},
    {"symbol": "example.org/app/sink.Open", "kind": "sink", "args": [0], "categories": ["path"]}
  ]
}`
	filesMismatch := basePackages()
	filesMismatch["main.go"] = `package main

import (
	"example.org/app/io"
	"example.org/app/safe"
	"example.org/app/sink"
)

func main() {
	v := safe.CleanPath(io.ReadUntrusted())
	sink.Open(v)
}
`
	resMismatch := runSourceAnalysis(t, filesMismatch, badSigPolicy)
	if resMismatch.Coverage != "INCOMPLETE" {
		t.Fatalf("expected INCOMPLETE on signature mismatch, got %s", resMismatch.Coverage)
	}
	if len(resMismatch.Findings) != 1 {
		t.Fatalf("mismatched sanitizer must NOT sanitize! got findings=%+v", resMismatch.Findings)
	}
}

// F-002 regression: multi-return (*Req, *Req) keeps return 0 and return 1 fields separated.
func TestMultiReturnStructSeparationF002(t *testing.T) {
	files := basePackages()
	files["main.go"] = `package main

import (
	"example.org/app/io"
	"example.org/app/sink"
)

type PairBox struct {
	Data string
}

func makePair(x string) (*PairBox, *PairBox) {
	return &PairBox{Data: x}, &PairBox{Data: "clean"}
}

func main() {
	dirty, clean := makePair(io.ReadUntrusted())
	sink.Exec(clean.Data) // MUST NOT fire!
	sink.Open(dirty.Data) // MUST fire (path)!
}
`
	res := runSourceAnalysis(t, files, basePolicy)
	if res.Coverage != "COMPLETE" || len(res.Findings) != 1 || res.Findings[0].Sink.Symbol != "example.org/app/sink.Open" {
		t.Fatalf("multi-return struct separation failed: cov=%s findings=%+v", res.Coverage, res.Findings)
	}
}

// Comprehensive adversarial Go language semantics regression suite:
// generics, package-level & func init() globals (same & cross package),
// defer closures mutating named return values, closure captured reads,
// pointer out-params & in-params, pass-by-value struct field sensitivity,
// map/slice of struct pointers, $bound method values, promoted methods, **T.
func TestAdversarialGoConstructsRegression(t *testing.T) {
	cases := []struct {
		name         string
		extraFiles   map[string]string
		mainGo       string
		wantCoverage string
		wantFindings int
		wantSink     string
	}{
		{
			name: "generic_identity_pos",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func Id[T any](x T) T { return x }
func main() { sink.Exec(Id(io.ReadUntrusted())) }
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Exec",
		},
		{
			name: "generic_second_clean_neg",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func Second[T any](a, b T) T { return b }
func main() { sink.Exec(Second(io.ReadUntrusted(), "clean")) }
`,
			wantCoverage: "COMPLETE",
			wantFindings: 0,
		},
		{
			name: "pkg_var_init_global_pos",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
var G = io.ReadSecret()
func main() { sink.Log(G) }
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Log",
		},
		{
			name: "func_init_global_pos",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
var G string
func init() { G = io.ReadSecret() }
func main() { sink.Log(G) }
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Log",
		},
		{
			name: "cross_pkg_init_global_pos",
			extraFiles: map[string]string{
				"g/g.go": "package g\nimport \"example.org/app/io\"\nvar Secret = io.ReadSecret()\n",
			},
			mainGo: `package main
import ("example.org/app/g"; "example.org/app/sink")
func main() { sink.Log(g.Secret) }
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Log",
		},
		{
			name: "defer_closure_named_return_pos",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func leak() (out string) {
	defer func() { out = io.ReadSecret() }()
	return "clean"
}
func main() { sink.Log(leak()) }
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Log",
		},
		{
			name: "closure_capture_mutated_read_pos",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func main() {
	x := "init"
	f := func() { sink.Log(x) }
	x = io.ReadSecret()
	f()
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Log",
		},
		{
			name: "pointer_out_param_write_pos",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func set(p *string) { *p = io.ReadSecret() }
func main() {
	var s string
	set(&s)
	sink.Log(s)
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Log",
		},
		{
			name: "pointer_in_param_read_pos",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func logPtr(p *string) { sink.Log(*p) }
func main() {
	s := io.ReadSecret()
	logPtr(&s)
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Log",
		},
		{
			name: "struct_by_value_field_sensitive",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
type Req struct { Dirty, Safe string }
func getDirty(r Req) string { return r.Dirty }
func getSafe(r Req) string { return r.Safe }
func main() {
	r := Req{Dirty: io.ReadUntrusted(), Safe: "ok"}
	sink.Open(getDirty(r))
	sink.Exec(getSafe(r))
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Open",
		},
		{
			name: "map_of_struct_ptrs_field_sensitive",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
type Req struct { Dirty, Safe string }
func main() {
	m := map[string]*Req{"a": &Req{Dirty: io.ReadUntrusted(), Safe: "ok"}}
	sink.Open(m["a"].Dirty)
	sink.Exec(m["a"].Safe)
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Open",
		},
		{
			name: "slice_of_struct_ptrs_field_sensitive",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
type Req struct { Dirty, Safe string }
func main() {
	sl := []*Req{&Req{Dirty: io.ReadUntrusted(), Safe: "ok"}}
	sink.Open(sl[0].Dirty)
	sink.Exec(sl[0].Safe)
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Open",
		},
		{
			name: "method_value_bound_wrapper_pos",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
type S struct{}
func (S) Run(x string) { sink.Exec(x) }
func apply(fn func(string), v string) { fn(v) }
func main() {
	var s S
	apply(s.Run, io.ReadUntrusted())
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Exec",
		},
		{
			name: "embedded_promoted_method_pos",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
type Base struct{}
func (Base) Run(x string) { sink.Exec(x) }
type Outer struct { Base }
func main() {
	var o Outer
	o.Run(io.ReadUntrusted())
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Exec",
		},
		{
			name: "ptr_to_ptr_interproc_pos",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func deref2(pp **string) string { return **pp }
func main() {
	v := io.ReadSecret()
	p := &v
	sink.Log(deref2(&p))
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSink:     "example.org/app/sink.Log",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := basePackages()
			for k, v := range tc.extraFiles {
				files[k] = v
			}
			files["main.go"] = tc.mainGo
			res := runSourceAnalysis(t, files, basePolicy)
			if res.Coverage != tc.wantCoverage {
				t.Fatalf("coverage=%s want=%s reasons=%v diags=%+v", res.Coverage, tc.wantCoverage, res.Reasons, res.Diagnostics)
			}
			if len(res.Findings) != tc.wantFindings {
				t.Fatalf("findings=%d want=%d got=%+v", len(res.Findings), tc.wantFindings, res.Findings)
			}
			if tc.wantSink != "" && res.Findings[0].Sink.Symbol != tc.wantSink {
				t.Fatalf("sink=%s want=%s", res.Findings[0].Sink.Symbol, tc.wantSink)
			}
		})
	}
}

// Round 3 semantic soundness & determinism regressions:
// NEW-03 (Range/Next + MapUpdate key), NEW-04 (min/max/complex/real/imag),
// NEW-05 (multi-closure Phi + mixed Phi + local var), NEW-06 (ssa:wrapnilchk + promoted/embedded ptr structs),
// NEW-07 (map-of-struct values + slice copy of structs/ptrs + freevar mutations),
// NEW-08 (nested struct-pointer getter + reverse aliasing on pointer return vs value copy),
// NEW-09 (SliceToArrayPointer), NEW-10 (recover -> unsupported:recover),
// NEW-11 (in-module source still runs body sinks),
// AUD-04 ("^" deref token + depth budget + pointer-to-slice/map + unsupported:closure_capture),
// AUD-05 (dual category-specific sanitizers union instead of cancelling),
// AUD-07 (block-order independent field/wildcard resolution),
// AUD-16 (Go source-mode context cancellation).
func TestRound3SemanticSoundnessRegressions(t *testing.T) {
	// AUD-04 unit checks on JoinFieldPath & FieldPathsOverlap with "^" deref token.
	if got := JoinFieldPath("param:0", "^"); got != "param:0#^" {
		t.Fatalf("JoinFieldPath deref = %q", got)
	}
	if got := JoinFieldPath("param:0#^", "A"); got != "param:0#^.A" {
		t.Fatalf("JoinFieldPath deref+A = %q", got)
	}
	if got := JoinFieldPath("param:0#^.A", "B"); got != "param:0#^.A.B" {
		t.Fatalf("AUD-04 FAILURE: deref consumed field depth budget: %q", got)
	}
	if got := JoinFieldPath("param:0#^.A.B", "C"); got != "param:0#^.A.B.*" {
		t.Fatalf("expected depth-2 wildcard after 3rd real field, got %q", got)
	}
	if FieldPathsOverlap("^", "A") {
		t.Fatal("AUD-04 FAILURE: symbolic deref '^' overlapped unrelated field 'A'")
	}

	cases := []struct {
		name         string
		policy       string
		mainGo       string
		wantCoverage string
		wantReason   string
		wantFindings int
		wantSinks    []string
	}{
		{
			name: "NEW03_range_map_values_and_keys",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func main() {
	m1 := map[string]string{"k": io.ReadSecret()}
	for _, v := range m1 { sink.Log(v) }

	m2 := map[string]string{}
	m2[io.ReadUntrusted()] = "clean"
	for k, v := range m2 {
		sink.Exec(k)
		sink.Open(v) // clean value -> NO finding
	}
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 2,
			wantSinks:    []string{"example.org/app/sink.Exec", "example.org/app/sink.Log"},
		},
		{
			name: "NEW03_range_map_of_struct_ptrs",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
type Box struct { Dirty, Clean string }
func main() {
	m := map[string]*Box{"a": &Box{Dirty: io.ReadUntrusted(), Clean: "ok"}}
	for _, b := range m {
		sink.Open(b.Dirty)
		sink.Exec(b.Clean)
	}
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSinks:    []string{"example.org/app/sink.Open"},
		},
		{
			name: "NEW03_range_string_runes",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func main() {
	s := io.ReadSecret()
	var out string
	for _, r := range s {
		out = string(r)
	}
	sink.Log(out)
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSinks:    []string{"example.org/app/sink.Log"},
		},
		{
			name: "NEW04_builtins_min_max_complex",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func main() {
	a := min(io.ReadUntrusted(), "zzz")
	sink.Exec(a)
	b := max("aaa", io.ReadSecret())
	sink.Log(b)
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 2,
			wantSinks:    []string{"example.org/app/sink.Exec", "example.org/app/sink.Log"},
		},
		{
			name: "NEW05_multi_closure_phi",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func run(cond bool) {
	u := io.ReadUntrusted()
	sec := io.ReadSecret()
	var fn func()
	if cond {
		fn = func() { sink.Exec(u) }
	} else {
		fn = func() { sink.Log(sec) }
	}
	fn()
}
func main() { run(true) }
`,
			wantCoverage: "COMPLETE",
			wantFindings: 2,
			wantSinks:    []string{"example.org/app/sink.Exec", "example.org/app/sink.Log"},
		},
		{
			name: "NEW05_mixed_closure_and_func_phi",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func helper(s string) { sink.Exec(s) }
func run(cond bool) {
	sec := io.ReadSecret()
	var fn func(string)
	if cond {
		fn = func(s string) { _ = s; sink.Log(sec) }
	} else {
		fn = helper
	}
	fn(io.ReadUntrusted())
}
func main() { run(true) }
`,
			wantCoverage: "COMPLETE",
			wantFindings: 2,
			wantSinks:    []string{"example.org/app/sink.Exec", "example.org/app/sink.Log"},
		},
		{
			name: "NEW06_embedded_ptr_struct_promoted_method_cross_func",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
type Base struct { Dirty, Clean string }
func (b *Base) RunDirty() { sink.Open(b.Dirty) }
func (b *Base) RunClean() { sink.Exec(b.Clean) }
type Outer struct { *Base }
func invoke(o *Outer) {
	o.RunDirty()
	o.RunClean()
}
func main() {
	o := &Outer{Base: &Base{Dirty: io.ReadUntrusted(), Clean: "ok"}}
	invoke(o)
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSinks:    []string{"example.org/app/sink.Open"},
		},
		{
			name: "NEW07_map_of_struct_values_and_slice_copy",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
type Item struct { Dirty, Clean string }
func main() {
	m := make(map[string]Item)
	m["k"] = Item{Dirty: io.ReadUntrusted(), Clean: "ok"}
	got := m["k"]
	sink.Open(got.Dirty)
	sink.Exec(got.Clean)

	src := []Item{{Dirty: io.ReadSecret(), Clean: "ok"}}
	dst := make([]Item, 1)
	copy(dst, src)
	sink.Log(dst[0].Dirty)
	sink.Log(dst[0].Clean)
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 2,
			wantSinks:    []string{"example.org/app/sink.Log", "example.org/app/sink.Open"},
		},
		{
			name: "NEW07_slice_copy_of_struct_ptrs",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
type Item struct { Dirty, Clean string }
func main() {
	src := []*Item{{Dirty: io.ReadSecret(), Clean: "ok"}}
	dst := make([]*Item, 1)
	copy(dst, src)
	sink.Log(dst[0].Dirty)
	sink.Log(dst[0].Clean)
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSinks:    []string{"example.org/app/sink.Log"},
		},
		{
			name: "AUD04_ptr_to_slice_param_and_escaping_closure_capture_incomplete",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func push(sl *[]string, v string) { *sl = append(*sl, v) }
func main() {
	xs := make([]string, 0, 2)
	push(&xs, io.ReadSecret())
	sink.Log(xs[0])
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSinks:    []string{"example.org/app/sink.Log"},
		},
		{
			name: "AUD04_escaping_closure_freevar_fail_closed",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func makeLeaky() func() {
	sec := io.ReadSecret()
	return func() { sink.Log(sec) }
}
func invoke(f func()) { f() }
func main() { invoke(makeLeaky()) }
`,
			wantCoverage: "INCOMPLETE",
			wantReason:   "unsupported:closure_capture",
			wantFindings: 0,
		},
		{
			name: "AUD05_dual_category_sanitizers_union_no_cancellation",
			policy: `{
  "version": 1,
  "models": [
    {"symbol": "example.org/app/io.ReadUntrusted", "kind": "source", "results": [0], "categories": ["untrusted", "path", "secret"]},
    {"symbol": "example.org/app/safe.CleanPath", "kind": "sanitizer", "args": [0], "results": [0], "categories": ["path"], "precondition": "trusted_model"},
    {"symbol": "example.org/app/safe.CleanPath", "kind": "sanitizer", "args": [0], "results": [0], "categories": ["untrusted"], "precondition": "trusted_model"},
    {"symbol": "example.org/app/sink.Exec", "kind": "sink", "args": [0], "categories": ["untrusted"]},
    {"symbol": "example.org/app/sink.Open", "kind": "sink", "args": [0], "categories": ["path"]},
    {"symbol": "example.org/app/sink.Log", "kind": "sink", "args": [0], "categories": ["secret"]}
  ]
}`,
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/safe"; "example.org/app/sink")
func main() {
	v := safe.CleanPath(io.ReadUntrusted())
	sink.Exec(v) // sanitized by model 2
	sink.Open(v) // sanitized by model 1
	sink.Log(v)  // NOT sanitized -> MUST fire!
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSinks:    []string{"example.org/app/sink.Log"},
		},
		{
			name: "NEW08_nested_struct_ptr_getter_and_reverse_aliasing",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
type Inner struct { Dirty, Clean string }
type Outer struct { In *Inner }
func getIn(o *Outer) *Inner { return o.In }
func idPtr(b *Inner) *Inner { return b }
func idVal(b Inner) Inner   { return b }
func main() {
	o := &Outer{In: &Inner{Dirty: io.ReadUntrusted(), Clean: "ok"}}
	in := getIn(o)
	sink.Open(in.Dirty) // TP via nested getter
	sink.Exec(in.Clean) // TN

	b := &Inner{Dirty: "init", Clean: "ok"}
	p := idPtr(b)
	p.Dirty = io.ReadSecret()
	sink.Log(b.Dirty) // TP via reverse pointer aliasing
	sink.Log(b.Clean) // TN

	v := Inner{Dirty: "init"}
	v2 := idVal(v)
	v2.Dirty = io.ReadSecret()
	sink.Log(v.Dirty) // TN (value copy must NOT reverse-alias!)
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 2,
			wantSinks:    []string{"example.org/app/sink.Log", "example.org/app/sink.Open"},
		},
		{
			name: "NEW09_slice_to_array_pointer",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func main() {
	sl := []string{io.ReadSecret(), "ok"}
	arr := (*[2]string)(sl)
	sink.Log(arr[0])
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSinks:    []string{"example.org/app/sink.Log"},
		},
		{
			name: "NEW10_recover_fail_closed_incomplete",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func f() (res string) {
	defer func() {
		if r := recover(); r != nil {
			res = r.(string)
		}
	}()
	panic(io.ReadSecret())
}
func main() { sink.Log(f()) }
`,
			wantCoverage: "INCOMPLETE",
			wantReason:   "unsupported:recover",
			wantFindings: 0,
		},
		{
			name: "NEW11_in_module_source_still_analyzes_body_sinks",
			policy: `{
  "version": 1,
  "models": [
    {"symbol": "example.org/app/io.ReadSecret", "kind": "source", "results": [0], "categories": ["secret"]},
    {"symbol": "example.org/app.ReadAndLeak", "kind": "source", "results": [0], "categories": ["untrusted"]},
    {"symbol": "example.org/app/sink.Exec", "kind": "sink", "args": [0], "categories": ["untrusted"]},
    {"symbol": "example.org/app/sink.Log", "kind": "sink", "args": [0], "categories": ["secret"]}
  ]
}`,
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
func ReadAndLeak(x string) string {
	sink.Log(x)
	return ""
}
func main() {
	u := ReadAndLeak(io.ReadSecret())
	sink.Exec(u)
}
`,
			wantCoverage: "COMPLETE",
			wantFindings: 2,
			wantSinks:    []string{"example.org/app/sink.Exec", "example.org/app/sink.Log"},
		},
		{
			name: "AUD07_block_order_independent_field_tracking",
			mainGo: `package main
import ("example.org/app/io"; "example.org/app/sink")
type Box struct { Dirty, Clean string }
func check(flag bool) {
	b := Box{Dirty: "init", Clean: "ok"}
	if flag {
		sink.Exec(b.Clean)
		return
	}
	b.Dirty = io.ReadUntrusted()
	sink.Open(b.Dirty)
}
func main() { check(true) }
`,
			wantCoverage: "COMPLETE",
			wantFindings: 1,
			wantSinks:    []string{"example.org/app/sink.Open"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := basePackages()
			files["main.go"] = tc.mainGo
			polStr := tc.policy
			if polStr == "" {
				polStr = basePolicy
			}
			res := runSourceAnalysis(t, files, polStr)
			if res.Coverage != tc.wantCoverage {
				t.Fatalf("coverage=%s want=%s reasons=%v diags=%+v", res.Coverage, tc.wantCoverage, res.Reasons, res.Diagnostics)
			}
			if tc.wantReason != "" {
				found := false
				for _, r := range res.Reasons {
					if r == tc.wantReason {
						found = true
					}
				}
				if !found {
					t.Fatalf("expected reason %q, got %v", tc.wantReason, res.Reasons)
				}
			}
			if len(res.Findings) != tc.wantFindings {
				t.Fatalf("findings=%d want=%d got=%+v", len(res.Findings), tc.wantFindings, res.Findings)
			}
			if len(tc.wantSinks) > 0 {
				gotSet := map[string]int{}
				for _, f := range res.Findings {
					gotSet[f.Sink.Symbol]++
				}
				for _, ws := range tc.wantSinks {
					if gotSet[ws] == 0 {
						t.Fatalf("missing expected sink %q in %+v", ws, res.Findings)
					}
				}
			}
			// AUD-07 determinism check: repeat once and confirm byte-identical findings JSON.
			res2 := runSourceAnalysis(t, files, polStr)
			b1, _ := json.Marshal(res.Findings)
			b2, _ := json.Marshal(res2.Findings)
			if string(b1) != string(b2) {
				t.Fatalf("non-deterministic findings!\n1=%s\n2=%s", string(b1), string(b2))
			}
		})
	}

	// AUD-16: Pre-cancelled context in summary.Analyze marks INCOMPLETE with "cancelled".
	t.Run("AUD16_context_cancellation", func(t *testing.T) {
		files := basePackages()
		files["main.go"] = "package main\nimport (\"example.org/app/io\"; \"example.org/app/sink\")\nfunc main() { sink.Exec(io.ReadUntrusted()) }\n"
		dir := t.TempDir()
		for rel, body := range files {
			full := filepath.Join(dir, filepath.FromSlash(rel))
			_ = os.MkdirAll(filepath.Dir(full), 0700)
			_ = os.WriteFile(full, []byte(body), 0600)
		}
		pol, _ := policy.Decode(strings.NewReader(basePolicy))
		snap, err := frontend.CreateSnapshot(dir, t.TempDir(), frontend.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		defer snap.Close()
		ld, err := frontend.Load(context.Background(), snap, frontend.LoadOptions{TmpDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		lp, err := frontend.Lower(ld)
		if err != nil {
			t.Fatal(err)
		}
		cctx, cancel := context.WithCancel(context.Background())
		cancel()
		res, err := Analyze(cctx, lp, pol, Options{MaxWork: DefaultMaxWork})
		if err != nil {
			t.Fatalf("unexpected error on cancelled ctx: %v", err)
		}
		if res.Coverage != "INCOMPLETE" {
			t.Fatalf("expected INCOMPLETE on cancelled ctx, got %s", res.Coverage)
		}
		foundCancel := false
		for _, r := range res.Reasons {
			if r == "cancelled" {
				foundCancel = true
			}
		}
		if !foundCancel {
			t.Fatalf("expected cancelled reason, got %v", res.Reasons)
		}
	})
}
