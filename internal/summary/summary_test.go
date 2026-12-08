package summary

import (
	"context"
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
