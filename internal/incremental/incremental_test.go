package incremental

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/C-X1an/taintloom/internal/frontend"
	"github.com/C-X1an/taintloom/internal/policy"
	"github.com/C-X1an/taintloom/internal/summary"
)

const testPolicyJSON = `{
  "version": 1,
  "models": [
    {"symbol": "example.org/inc/io.Read", "kind": "source", "results": [0], "categories": ["untrusted", "path"]},
    {"symbol": "example.org/inc/safe.Clean", "kind": "sanitizer", "args": [0], "results": [0], "categories": ["path"], "precondition": "trusted_model"},
    {"symbol": "example.org/inc/sink.Exec", "kind": "sink", "args": [0], "categories": ["untrusted"]},
    {"symbol": "example.org/inc/sink.Open", "kind": "sink", "args": [0], "categories": ["path"]}
  ]
}`

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	// Clean existing .go files first so deleted files disappear cleanly.
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || p == dir {
			return nil
		}
		if !d.IsDir() && strings.HasSuffix(p, ".go") {
			_ = os.Remove(p)
		}
		return nil
	})
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func loadAndLower(t *testing.T, dir string, tags []string) (*frontend.Snapshot, *frontend.LoweredProgram) {
	t.Helper()
	snap, err := frontend.CreateSnapshot(dir, t.TempDir(), frontend.DefaultLimits())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	loaded, err := frontend.Load(context.Background(), snap, frontend.LoadOptions{
		TmpDir:    t.TempDir(),
		BuildTags: tags,
	})
	if err != nil {
		snap.Close()
		t.Fatalf("load: %v", err)
	}
	lp, err := frontend.Lower(loaded)
	if err != nil {
		snap.Close()
		t.Fatalf("lower: %v", err)
	}
	return snap, lp
}

type normalizedSemantic struct {
	Coverage    string                  `json:"coverage"`
	Reasons     []string                `json:"reasons"`
	Diagnostics []frontend.Diagnostic   `json:"diagnostics"`
	Findings    []summary.SourceFinding `json:"findings"`
}

func normalize(r *summary.Result) string {
	b, _ := json.Marshal(normalizedSemantic{
		Coverage:    r.Coverage,
		Reasons:     r.Reasons,
		Diagnostics: r.Diagnostics,
		Findings:    r.Findings,
	})
	return string(b)
}

// AC-013: Function deletion, call-edge deletion, rename, sanitizer edit all preserve warm == cold.
func TestRealSourceEditsWarmEqualsColdAC013(t *testing.T) {
	srcDir := t.TempDir()
	cacheDir := t.TempDir()
	pol, err := policy.Decode(strings.NewReader(testPolicyJSON))
	if err != nil {
		t.Fatal(err)
	}

	base := map[string]string{
		"go.mod":    "module example.org/inc\n\ngo 1.26.0\n",
		"io/io.go":  "package io\nfunc Read() string { return \"\" }\n",
		"safe/s.go": "package safe\nfunc Clean(s string) string { return s }\n",
		"sink/k.go": "package sink\nfunc Exec(s string) {}\nfunc Open(s string) {}\n",
		"leaf/a.go": "package leaf\nfunc PureLeaf(x string) string { return x + \"_a\" }\n",
		"leaf/b.go": "package leaf\nfunc PureLeafB(x string) string { return x + \"_b\" }\n",
	}

	stages := []struct {
		name         string
		mainGo       string
		wantFindings int
		expectReuse  bool
	}{
		{
			name: "v1_initial_flow",
			mainGo: `package main
import ("example.org/inc/io"; "example.org/inc/leaf"; "example.org/inc/sink")
func pass(x string) string { return leaf.PureLeaf(x) }
func helper(x string) string { return pass(x) }
func main() { sink.Open(helper(io.Read())); _ = leaf.PureLeafB("ok") }
`,
			wantFindings: 1,
			expectReuse:  false,
		},
		{
			name: "v2_add_sanitizer_edit",
			mainGo: `package main
import ("example.org/inc/io"; "example.org/inc/leaf"; "example.org/inc/safe"; "example.org/inc/sink")
func pass(x string) string { return safe.Clean(leaf.PureLeaf(x)) }
func helper(x string) string { return pass(x) }
func main() { sink.Open(helper(io.Read())); _ = leaf.PureLeafB("ok") }
`,
			wantFindings: 0,
			expectReuse:  true, // PureLeaf & PureLeafB reused!
		},
		{
			name: "v3_delete_call_edge",
			mainGo: `package main
import ("example.org/inc/io"; "example.org/inc/leaf"; "example.org/inc/sink")
func pass(x string) string { return leaf.PureLeaf(x) }
func helper(x string) string { _ = pass("const"); return "safe" }
func main() { sink.Open(helper(io.Read())); _ = leaf.PureLeafB("ok") }
`,
			wantFindings: 0,
			expectReuse:  true,
		},
		{
			name: "v4_delete_function_and_rename",
			mainGo: `package main
import ("example.org/inc/io"; "example.org/inc/leaf"; "example.org/inc/sink")
func renamedFlow(x string) string { return leaf.PureLeaf(x) }
func main() { sink.Exec(renamedFlow(io.Read())); _ = leaf.PureLeafB("ok") }
`,
			wantFindings: 1,
			expectReuse:  true,
		},
	}

	for _, st := range stages {
		t.Run(st.name, func(t *testing.T) {
			files := map[string]string{}
			for k, v := range base {
				files[k] = v
			}
			files["main.go"] = st.mainGo
			writeFiles(t, srcDir, files)

			snap, lp := loadAndLower(t, srcDir, nil)
			defer snap.Close()

			// Warm run with persistent cache.
			store, err := Open(cacheDir, srcDir, DefaultMaxBytes)
			if err != nil {
				t.Fatal(err)
			}
			warm, err := AnalyzeIncremental(context.Background(), lp, pol, summary.DefaultMaxWork, store)
			_ = store.Close()
			if err != nil {
				t.Fatalf("warm analyze: %v", err)
			}

			// Cold oracle run with nil cache.
			cold, err := AnalyzeIncremental(context.Background(), lp, pol, summary.DefaultMaxWork, nil)
			if err != nil {
				t.Fatalf("cold analyze: %v", err)
			}

			if normalize(warm.Summary) != normalize(cold.Summary) {
				t.Fatalf("WARM != COLD!\nwarm=%s\ncold=%s", normalize(warm.Summary), normalize(cold.Summary))
			}
			if len(warm.Summary.Findings) != st.wantFindings {
				t.Fatalf("expected %d findings, got %d: %+v", st.wantFindings, len(warm.Summary.Findings), warm.Summary.Findings)
			}
			if st.expectReuse && warm.Summary.Stats.SummariesReused == 0 {
				t.Fatalf("expected clean leaf summaries to be reused, got reused=0")
			}
		})
	}
}

// AC-013 (1000 seeded edit traces): Property test proving union old+new reverse invalidation
// matches cold recomputation across 1,000 seeded random edits (add/delete/rename/call-edge-delete/edit).
func TestSeeded1000EditTracesInvalidationAC013(t *testing.T) {
	rng := rand.New(rand.NewSource(20261208))

	// Exact reachability oracle on a callgraph: computes which functions transitively call any "tainted" leaf.
	type fnSpec struct {
		tainted bool
		deps    []string
	}
	solveCold := func(prog map[string]fnSpec) map[string]bool {
		res := map[string]bool{}
		for id, f := range prog {
			res[id] = f.tainted
		}
		changed := true
		for changed {
			changed = false
			for id, f := range prog {
				if res[id] {
					continue
				}
				for _, c := range f.deps {
					if res[c] {
						res[id] = true
						changed = true
						break
					}
				}
			}
		}
		return res
	}
	toDesc := func(prog map[string]fnSpec) map[string]FuncDescriptor {
		out := map[string]FuncDescriptor{}
		for id, f := range prog {
			deps := append([]string(nil), f.deps...)
			sort.Strings(deps)
			out[id] = FuncDescriptor{
				// Decouple BodyHash from DepsOut so call-edge additions/deletions (e.g.
				// dynamic/interface edge changes without body edit) strictly test DepsOut
				// and union old+new reverse-edge invalidation.
				BodyHash: fmt.Sprintf("t=%v", f.tainted),
				DepsOut:  deps,
			}
		}
		return out
	}

	// Start with an initial 12-function graph and apply 1,000 sequential random edits!
	prog := map[string]fnSpec{}
	for i := 0; i < 12; i++ {
		prog[fmt.Sprintf("f%d", i)] = fnSpec{tainted: i%4 == 0}
	}
	prevRes := solveCold(prog)
	nextID := 12

	for step := 0; step < 1000; step++ {
		oldDesc := toDesc(prog)
		// Clone prog for edit.
		nextProg := map[string]fnSpec{}
		var ids []string
		for id, f := range prog {
			nextProg[id] = fnSpec{tainted: f.tainted, deps: append([]string(nil), f.deps...)}
			ids = append(ids, id)
		}
		sort.Strings(ids)

		// Apply 1..2 random mutations: toggle taint, add edge, delete edge, delete func, add func, rename func.
		op := rng.Intn(6)
		switch op {
		case 0: // toggle taint (sanitizer edit)
			if len(ids) > 0 {
				id := ids[rng.Intn(len(ids))]
				f := nextProg[id]
				f.tainted = !f.tainted
				nextProg[id] = f
			}
		case 1: // add call edge (may form cycle/SCC)
			if len(ids) >= 2 {
				a := ids[rng.Intn(len(ids))]
				b := ids[rng.Intn(len(ids))]
				f := nextProg[a]
				found := false
				for _, d := range f.deps {
					if d == b {
						found = true
					}
				}
				if !found {
					f.deps = append(f.deps, b)
					sort.Strings(f.deps)
					nextProg[a] = f
				}
			}
		case 2: // delete call edge (non-monotone!)
			if len(ids) > 0 {
				a := ids[rng.Intn(len(ids))]
				f := nextProg[a]
				if len(f.deps) > 0 {
					idx := rng.Intn(len(f.deps))
					f.deps = append(f.deps[:idx], f.deps[idx+1:]...)
					nextProg[a] = f
				}
			}
		case 3: // delete function (non-monotone!)
			if len(ids) > 4 {
				del := ids[rng.Intn(len(ids))]
				delete(nextProg, del)
				for id, f := range nextProg {
					var kept []string
					for _, d := range f.deps {
						if d != del {
							kept = append(kept, d)
						}
					}
					f.deps = kept
					nextProg[id] = f
				}
			}
		case 4: // add function
			if len(ids) < 20 {
				nid := fmt.Sprintf("f%d", nextID)
				nextID++
				var deps []string
				if len(ids) > 0 {
					deps = append(deps, ids[rng.Intn(len(ids))])
				}
				nextProg[nid] = fnSpec{tainted: rng.Intn(3) == 0, deps: deps}
			}
		case 5: // rename function
			if len(ids) > 0 {
				oldName := ids[rng.Intn(len(ids))]
				newName := fmt.Sprintf("f%d", nextID)
				nextID++
				nextProg[newName] = nextProg[oldName]
				delete(nextProg, oldName)
				for id, f := range nextProg {
					for i, d := range f.deps {
						if d == oldName {
							f.deps[i] = newName
						}
					}
					sort.Strings(f.deps)
					nextProg[id] = f
				}
			}
		}

		newDesc := toDesc(nextProg)
		inv := ComputeInvalidated(oldDesc, newDesc)

		// Warm solver: reuse prevRes for non-invalidated functions; recompute ONLY invalidated from bottom!
		warmRes := map[string]bool{}
		for id := range nextProg {
			if !inv[id] {
				warmRes[id] = prevRes[id]
			} else {
				warmRes[id] = nextProg[id].tainted
			}
		}
		changed := true
		for changed {
			changed = false
			for id := range nextProg {
				if !inv[id] || warmRes[id] {
					continue
				}
				for _, c := range nextProg[id].deps {
					if warmRes[c] {
						warmRes[id] = true
						changed = true
						break
					}
				}
			}
		}

		coldRes := solveCold(nextProg)
		if !reflect.DeepEqual(warmRes, coldRes) {
			t.Fatalf("step %d (op=%d): WARM != COLD!\ninv=%v\nwarm=%v\ncold=%v", step, op, inv, warmRes, coldRes)
		}
		prog = nextProg
		prevRes = coldRes
	}
}

// AC-014: Policy, build-tag, or environment changes change EnvIdentity and invalidate cache cleanly.
func TestEnvAndPolicyInvalidationAC014(t *testing.T) {
	srcDir := t.TempDir()
	cacheDir := t.TempDir()
	writeFiles(t, srcDir, map[string]string{
		"go.mod":    "module example.org/inc\n\ngo 1.26.0\n",
		"io/io.go":  "package io\nfunc Read() string { return \"\" }\n",
		"safe/s.go": "package safe\nfunc Clean(s string) string { return s }\n",
		"sink/k.go": "package sink\nfunc Exec(s string) {}\nfunc Open(s string) {}\n",
		"main.go": `package main
import ("example.org/inc/io"; "example.org/inc/safe"; "example.org/inc/sink")
func main() { sink.Open(safe.Clean(io.Read())) }
`,
	})
	pol1, _ := policy.Decode(strings.NewReader(testPolicyJSON))
	// Policy 2 removes sanitizer model!
	pol2, _ := policy.Decode(strings.NewReader(`{
  "version": 1,
  "models": [
    {"symbol": "example.org/inc/io.Read", "kind": "source", "results": [0], "categories": ["path"]},
    {"symbol": "example.org/inc/sink.Open", "kind": "sink", "args": [0], "categories": ["path"]}
  ]
}`))

	snap, lp1 := loadAndLower(t, srcDir, nil)
	defer snap.Close()
	store, err := Open(cacheDir, srcDir, DefaultMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := AnalyzeIncremental(context.Background(), lp1, pol1, summary.DefaultMaxWork, store)
	_ = store.Close()
	if err != nil || len(r1.Summary.Findings) != 0 {
		t.Fatalf("r1 failed: %v findings=%d", err, len(r1.Summary.Findings))
	}

	// Change policy -> EnvIdentity MUST change, warm == cold, 1 finding appears!
	store, err = Open(cacheDir, srcDir, DefaultMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := AnalyzeIncremental(context.Background(), lp1, pol2, summary.DefaultMaxWork, store)
	_ = store.Close()
	if err != nil {
		t.Fatal(err)
	}
	if r2.EnvIdentity == r1.EnvIdentity {
		t.Fatal("policy change did not change EnvIdentity")
	}
	if len(r2.Summary.Findings) != 1 || r2.Summary.Stats.SummariesReused != 0 {
		t.Fatalf("policy change did not invalidate cache: findings=%d reused=%d", len(r2.Summary.Findings), r2.Summary.Stats.SummariesReused)
	}

	// Change build tags -> EnvIdentity MUST change!
	snap2, lpTags := loadAndLower(t, srcDir, []string{"customtag"})
	defer snap2.Close()
	_, envTags := ComputeEnvIdentity(lpTags, pol1, summary.DefaultMaxWork)
	if envTags == r1.EnvIdentity {
		t.Fatal("build tag change did not change EnvIdentity")
	}
}

// AC-015: Crashpoints at every publication stage + byte corruption + truncated index
// recover cleanly via recomputation with zero stale/corrupt reuse.
func TestCrashpointsAndCorruptionRecoveryAC015(t *testing.T) {
	srcDir := t.TempDir()
	writeFiles(t, srcDir, map[string]string{
		"go.mod":    "module example.org/inc\n\ngo 1.26.0\n",
		"io/io.go":  "package io\nfunc Read() string { return \"\" }\n",
		"sink/k.go": "package sink\nfunc Exec(s string) {}\n",
		"main.go": `package main
import ("example.org/inc/io"; "example.org/inc/sink")
func wrap(x string) string { return x }
func main() { sink.Exec(wrap(io.Read())) }
`,
	})
	pol, _ := policy.Decode(strings.NewReader(testPolicyJSON))
	snap, lp := loadAndLower(t, srcDir, nil)
	defer snap.Close()

	cold, err := AnalyzeIncremental(context.Background(), lp, pol, summary.DefaultMaxWork, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := normalize(cold.Summary)

	stages := []string{
		"before_object_write",
		"after_object_partial_write",
		"before_object_rename",
		"before_index_write",
		"after_index_partial_write",
		"before_index_rename",
	}

	for _, stage := range stages {
		t.Run("crash_"+stage, func(t *testing.T) {
			cacheDir := t.TempDir()
			st, err := Open(cacheDir, srcDir, DefaultMaxBytes)
			if err != nil {
				t.Fatal(err)
			}
			st.CrashHook = func(cur string) error {
				if cur == stage {
					return errors.New("simulated crash at " + cur)
				}
				return nil
			}
			rCrash, err := AnalyzeIncremental(context.Background(), lp, pol, summary.DefaultMaxWork, st)
			_ = st.Close()
			if err != nil {
				t.Fatalf("crashed publication should still return valid computed result: %v", err)
			}
			if normalize(rCrash.Summary) != want {
				t.Fatal("result diverged during crash")
			}

			// Subsequent clean run MUST recover cleanly and equal cold!
			st2, err := Open(cacheDir, srcDir, DefaultMaxBytes)
			if err != nil {
				t.Fatal(err)
			}
			rRec, err := AnalyzeIncremental(context.Background(), lp, pol, summary.DefaultMaxWork, st2)
			_ = st2.Close()
			if err != nil || normalize(rRec.Summary) != want {
				t.Fatalf("post-crash recovery failed: err=%v", err)
			}
		})
	}

	// Manifest publication crashpoints (via AnalyzeSnapshot).
	for _, stage := range []string{"before_manifest_write", "after_manifest_partial_write", "before_manifest_rename"} {
		t.Run("crash_"+stage, func(t *testing.T) {
			cacheDir := t.TempDir()
			st, err := Open(cacheDir, srcDir, DefaultMaxBytes)
			if err != nil {
				t.Fatal(err)
			}
			st.CrashHook = func(cur string) error {
				if cur == stage {
					return errors.New("simulated crash at " + cur)
				}
				return nil
			}
			_, rCrash, err := AnalyzeSnapshot(context.Background(), snap, frontend.LoadOptions{TmpDir: t.TempDir()}, pol, summary.DefaultMaxWork, st)
			_ = st.Close()
			if err != nil {
				t.Fatalf("crashed manifest publication should still return valid computed result: %v", err)
			}
			if normalize(rCrash.Summary) != want {
				t.Fatal("result diverged during manifest crash")
			}

			st2, err := Open(cacheDir, srcDir, DefaultMaxBytes)
			if err != nil {
				t.Fatal(err)
			}
			_, rRec, err := AnalyzeSnapshot(context.Background(), snap, frontend.LoadOptions{TmpDir: t.TempDir()}, pol, summary.DefaultMaxWork, st2)
			_ = st2.Close()
			if err != nil || normalize(rRec.Summary) != want {
				t.Fatalf("post-manifest-crash recovery failed: err=%v", err)
			}
		})
	}

	// Corrupt cached object bytes AND corrupt index.json -> must quarantine/recompute!
	t.Run("corrupt_object_bytes", func(t *testing.T) {
		cacheDir := t.TempDir()
		st, err := Open(cacheDir, srcDir, DefaultMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		_, err = AnalyzeIncremental(context.Background(), lp, pol, summary.DefaultMaxWork, st)
		_ = st.Close()
		if err != nil {
			t.Fatal(err)
		}
		// Tamper EVERY object file to empty findings (fake safe payload!).
		entries, err := os.ReadDir(filepath.Join(cacheDir, "v1", "objects"))
		if err != nil || len(entries) == 0 {
			t.Fatalf("expected cache objects, got %d %v", len(entries), err)
		}
		for _, e := range entries {
			p := filepath.Join(cacheDir, "v1", "objects", e.Name())
			b, _ := os.ReadFile(p)
			if len(b) > 5 {
				b[0] = 'X' // corrupt JSON & SHA256
				_ = os.WriteFile(p, b, 0600)
			}
		}
		st2, err := Open(cacheDir, srcDir, DefaultMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		rRec, err := AnalyzeIncremental(context.Background(), lp, pol, summary.DefaultMaxWork, st2)
		_ = st2.Close()
		if err != nil {
			t.Fatal(err)
		}
		if normalize(rRec.Summary) != want {
			t.Fatal("corrupt object was reused instead of recomputed!")
		}
		if rRec.Summary.Stats.SummariesReused != 0 {
			t.Fatalf("expected 0 reused summaries after corrupting all objects, got %d", rRec.Summary.Stats.SummariesReused)
		}
		rep, err := Inspect(cacheDir)
		if err != nil || rep.Quarantined == 0 {
			t.Fatalf("expected quarantined corrupt objects, got %+v err=%v", rep, err)
		}
	})

	// Cache clear refuses source directory!
	if err := Clear(srcDir); !errors.Is(err, ErrNotOwnedCache) {
		t.Fatalf("Clear accepted source directory: %v", err)
	}

	// F-003 regression: Cache clear refuses locked active cache.
	lockedDir := t.TempDir()
	stLock, err := Open(lockedDir, srcDir, DefaultMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := Clear(lockedDir); !errors.Is(err, ErrCacheLocked) {
		_ = stLock.Close()
		t.Fatalf("expected ErrCacheLocked while writer holds lock, got %v", err)
	}
	_ = stLock.Close()
	if err := Clear(lockedDir); err != nil {
		t.Fatalf("Clear failed after lock released: %v", err)
	}
}

// Regression tests for fast-path incremental frontend, Phase 1 early-cutoff,
// Phase 2 semantic-changing leaf edits, fallback on structural/import/interface edits,
// manifest tamper quarantine, GlobalsInitHash var-to-var edit, and ancestor symlink escape.
func TestFastPathEarlyCutoffAndFallbackWarmEqualsCold(t *testing.T) {
	srcDir := t.TempDir()
	cacheDir := t.TempDir()
	pol, err := policy.Decode(strings.NewReader(testPolicyJSON))
	if err != nil {
		t.Fatal(err)
	}

	base := map[string]string{
		"go.mod":    "module example.org/inc\n\ngo 1.26.0\n",
		"io/io.go":  "package io\nfunc Read() string { return \"\" }\n",
		"safe/s.go": "package safe\nfunc Clean(s string) string { return s }\n",
		"sink/k.go": "package sink\nfunc Exec(s string) {}\nfunc Open(s string) {}\n",
		"leaf/a.go": "package leaf\nfunc PassA(x string) string { return x + \"_v0\" }\n",
		"leaf/b.go": "package leaf\nfunc PassB(x string) string { return x + \"_b\" }\n",
		"main.go": `package main
import ("example.org/inc/io"; "example.org/inc/leaf"; "example.org/inc/sink")
func main() { sink.Open(leaf.PassA(io.Read())); _ = leaf.PassB("ok") }
`,
	}

	runBoth := func(t *testing.T, files map[string]string) (*RunResult, *RunResult) {
		t.Helper()
		writeFiles(t, srcDir, files)
		snap, err := frontend.CreateSnapshot(srcDir, t.TempDir(), frontend.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		defer snap.Close()
		loadOpts := frontend.LoadOptions{TmpDir: t.TempDir()}
		st, err := Open(cacheDir, srcDir, DefaultMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		_, warm, err := AnalyzeSnapshot(context.Background(), snap, loadOpts, pol, summary.DefaultMaxWork, st)
		_ = st.Close()
		if err != nil {
			t.Fatalf("warm AnalyzeSnapshot failed: %v", err)
		}
		_, cold, err := AnalyzeSnapshot(context.Background(), snap, loadOpts, pol, summary.DefaultMaxWork, nil)
		if err != nil {
			t.Fatalf("cold AnalyzeSnapshot failed: %v", err)
		}
		if normalize(warm.Summary) != normalize(cold.Summary) {
			t.Fatalf("WARM != COLD!\nwarm=%s\ncold=%s", normalize(warm.Summary), normalize(cold.Summary))
		}
		return warm, cold
	}

	cloneBase := func() map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		return m
	}

	// 1. Initial populate (1 finding).
	w1, _ := runBoth(t, cloneBase())
	if len(w1.Summary.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(w1.Summary.Findings))
	}

	// 2. Body-only non-semantic edit in leaf/a.go (Phase 1 Early-Cutoff: main reused!).
	f2 := cloneBase()
	f2["leaf/a.go"] = "package leaf\nfunc PassA(x string) string { return x + \"_v1\" }\n"
	w2, _ := runBoth(t, f2)
	if len(w2.Summary.Findings) != 1 || w2.Summary.Stats.SummariesReused == 0 {
		t.Fatalf("early-cutoff failed: findings=%d stats=%+v", len(w2.Summary.Findings), w2.Summary.Stats)
	}

	// 3. Semantic-changing body edit in leaf/a.go (breaks taint flow -> Phase 2 recomputes main -> 0 findings!).
	f3 := cloneBase()
	f3["leaf/a.go"] = "package leaf\nfunc PassA(x string) string { _ = x; return \"const\" }\n"
	w3, _ := runBoth(t, f3)
	if len(w3.Summary.Findings) != 0 {
		t.Fatalf("WARM != COLD: semantic edit expected 0 findings, got %d", len(w3.Summary.Findings))
	}

	// 4. Tamper manifest file on disk -> must quarantine and fall back cleanly!
	manEntries, _ := os.ReadDir(filepath.Join(cacheDir, "v1", "manifests"))
	for _, e := range manEntries {
		p := filepath.Join(cacheDir, "v1", "manifests", e.Name())
		_ = os.WriteFile(p, []byte("corrupted-manifest"), 0600)
	}
	f4 := cloneBase()
	f4["leaf/a.go"] = "package leaf\nfunc PassA(x string) string { return x + \"_v4\" }\n"
	w4, _ := runBoth(t, f4)
	if len(w4.Summary.Findings) != 1 {
		t.Fatalf("post-tampered-manifest fallback failed: findings=%d", len(w4.Summary.Findings))
	}

	// 5. Structural edit (adding a new file & signature change) -> fallback to full load.
	f5 := cloneBase()
	f5["leaf/c.go"] = "package leaf\nfunc PassC(x string) string { return x }\n"
	f5["main.go"] = `package main
import ("example.org/inc/io"; "example.org/inc/leaf"; "example.org/inc/sink")
func main() { sink.Exec(leaf.PassC(io.Read())); _ = leaf.PassB("ok") }
`
	w5, _ := runBoth(t, f5)
	if len(w5.Summary.Findings) != 1 || w5.Summary.Findings[0].Sink.Symbol != "example.org/inc/sink.Exec" {
		t.Fatalf("structural fallback failed: %+v", w5.Summary.Findings)
	}

	// 6. Global initializer edit (var G = A -> var G = B) MUST change GlobalsInitHash & EnvIdentity!
	gDir := t.TempDir()
	gFiles1 := map[string]string{
		"go.mod":    "module example.org/inc\n\ngo 1.26.0\n",
		"io/io.go":  "package io\nfunc Read() string { return \"\" }\n",
		"sink/k.go": "package sink\nfunc Exec(s string) {}\n",
		"main.go": `package main
import ("example.org/inc/io"; "example.org/inc/sink")
var A = "clean"
var B = io.Read()
var G = A
func main() { sink.Exec(G) }
`,
	}
	writeFiles(t, gDir, gFiles1)
	sA, lpA := loadAndLower(t, gDir, nil)
	defer sA.Close()
	_, envA := ComputeEnvIdentity(lpA, pol, summary.DefaultMaxWork)

	gFiles2 := map[string]string{
		"go.mod":    gFiles1["go.mod"],
		"io/io.go":  gFiles1["io/io.go"],
		"sink/k.go": gFiles1["sink/k.go"],
		"main.go": `package main
import ("example.org/inc/io"; "example.org/inc/sink")
var A = "clean"
var B = io.Read()
var G = B
func main() { sink.Exec(G) }
`,
	}
	writeFiles(t, gDir, gFiles2)
	sB, lpB := loadAndLower(t, gDir, nil)
	defer sB.Close()
	_, envB := ComputeEnvIdentity(lpB, pol, summary.DefaultMaxWork)
	if envA == envB {
		t.Fatal("changing var G = A to var G = B did not change GlobalsInitHash/EnvIdentity")
	}

	// 7. Same-package sibling caller + line-shift witness span + closure introduction
	// MUST all preserve exact warm == cold equality (falling back when needed).
	f7 := cloneBase()
	f7["leaf/a.go"] = "package leaf\nfunc PassA(x string) string { return x }\n"
	f7["leaf/b.go"] = "package leaf\nfunc PassB(x string) string { return PassA(x) }\n"
	f7["main.go"] = `package main
import ("example.org/inc/io"; "example.org/inc/leaf"; "example.org/inc/sink")
func main() { sink.Open(leaf.PassB(io.Read())) }
`
	w7a, _ := runBoth(t, f7)
	if len(w7a.Summary.Findings) != 1 {
		t.Fatalf("sibling caller setup expected 1 finding, got %d", len(w7a.Summary.Findings))
	}
	// Break PassA flow -> sibling PassB in same package MUST be invalidated (full fallback).
	f7b := map[string]string{}
	for k, v := range f7 {
		f7b[k] = v
	}
	f7b["leaf/a.go"] = "package leaf\nfunc PassA(x string) string { _ = x; return \"safe\" }\n"
	w7b, _ := runBoth(t, f7b)
	if len(w7b.Summary.Findings) != 0 {
		t.Fatalf("sibling caller invalidation failed: expected 0 findings, got %d", len(w7b.Summary.Findings))
	}
	// Introduce closure inside PassA -> fast-path MUST reject closure and match cold.
	f7c := map[string]string{}
	for k, v := range f7 {
		f7c[k] = v
	}
	f7c["leaf/a.go"] = "package leaf\nfunc PassA(x string) string { fn := func(s string) string { return s }; return fn(x) }\n"
	w7c, _ := runBoth(t, f7c)
	if len(w7c.Summary.Findings) != 1 {
		t.Fatalf("closure introduction fallback failed: expected 1 finding, got %d", len(w7c.Summary.Findings))
	}
	// Witness line-shift inside a function calling a source directly -> must update spans identically to cold.
	f7d := map[string]string{}
	for k, v := range f7 {
		f7d[k] = v
	}
	f7d["leaf/a.go"] = "package leaf\nimport \"example.org/inc/io\"\nfunc PassA(x string) string {\n\t_ = x\n\treturn io.Read()\n}\n"
	runBoth(t, f7d)
	f7e := map[string]string{}
	for k, v := range f7d {
		f7e[k] = v
	}
	f7e["leaf/a.go"] = "package leaf\nimport \"example.org/inc/io\"\nfunc PassA(x string) string {\n\t_ = x\n\n\n\treturn io.Read()\n}\n"
	runBoth(t, f7e)
}

// Security regression: ancestor symlink redirecting cacheDir inside sourceRoot MUST be rejected.
func TestCacheOpenRejectsSymlinkAncestorOverlap(t *testing.T) {
	base := t.TempDir()
	srcDir := filepath.Join(base, "src")
	if err := os.MkdirAll(srcDir, 0700); err != nil {
		t.Fatal(err)
	}
	symToSrc := filepath.Join(base, "sym_to_src")
	if err := os.Symlink(srcDir, symToSrc); err != nil {
		t.Fatal(err)
	}
	escapedCache := filepath.Join(symToSrc, "nested_cache")
	st, err := Open(escapedCache, srcDir, DefaultMaxBytes)
	if err == nil {
		_ = st.Close()
		t.Fatal("SECURITY FAILURE: Open allowed cache inside sourceRoot via ancestor symlink")
	}
	if !errors.Is(err, ErrCachePathUnsafe) {
		t.Fatalf("expected ErrCachePathUnsafe, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(srcDir, "nested_cache")); statErr == nil {
		t.Fatal("SECURITY FAILURE: cache directory was created inside sourceRoot")
	}
}

// NEW-02 & AUD-03: Reject symlinked v1/LOCK, v1/MARKER, v1, and v1/objects in Open, Inspect, and Clear
// without ever truncating, modifying, or deleting external symlink targets!
func TestCacheRejectsSymlinkedLockMarkerAndSubdirs(t *testing.T) {
	outside := t.TempDir()
	victimFile := filepath.Join(outside, "precious.txt")
	const victimData = "DO_NOT_TRUNCATE_OR_OVERWRITE"
	if err := os.WriteFile(victimFile, []byte(victimData), 0600); err != nil {
		t.Fatal(err)
	}
	victimDir := filepath.Join(outside, "precious_dir")
	if err := os.MkdirAll(victimDir, 0700); err != nil {
		t.Fatal(err)
	}
	victimInsideDir := filepath.Join(victimDir, "keep.txt")
	if err := os.WriteFile(victimInsideDir, []byte("KEEP"), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked v1/LOCK must be rejected by Open AND Clear without truncating victimFile!
	cLock := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cLock, "v1"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cLock, "v1", markerFilename), []byte(markerContent), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimFile, filepath.Join(cLock, "v1", "LOCK")); err != nil {
		t.Fatal(err)
	}
	if st, err := Open(cLock, "", DefaultMaxBytes); !errors.Is(err, ErrCachePathUnsafe) {
		if st != nil {
			_ = st.Close()
		}
		t.Fatalf("NEW-02 FAILURE: Open accepted symlinked LOCK: err=%v", err)
	}
	if err := Clear(cLock); !errors.Is(err, ErrCachePathUnsafe) {
		t.Fatalf("NEW-02 FAILURE: Clear accepted symlinked LOCK: err=%v", err)
	}
	if got, _ := os.ReadFile(victimFile); string(got) != victimData {
		t.Fatalf("NEW-02 CRITICAL: victimFile was modified/truncated via symlinked LOCK: %q", string(got))
	}

	// 2. Symlinked v1/MARKER must be rejected by Open, Inspect, and Clear!
	cMark := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cMark, "v1"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimFile, filepath.Join(cMark, "v1", markerFilename)); err != nil {
		t.Fatal(err)
	}
	if st, err := Open(cMark, "", DefaultMaxBytes); !errors.Is(err, ErrCachePathUnsafe) {
		if st != nil {
			_ = st.Close()
		}
		t.Fatalf("AUD-03 FAILURE: Open accepted symlinked MARKER: err=%v", err)
	}
	if _, err := Inspect(cMark); !errors.Is(err, ErrCachePathUnsafe) {
		t.Fatalf("AUD-03 FAILURE: Inspect accepted symlinked MARKER: err=%v", err)
	}
	if err := Clear(cMark); !errors.Is(err, ErrCachePathUnsafe) {
		t.Fatalf("AUD-03 FAILURE: Clear accepted symlinked MARKER: err=%v", err)
	}

	// 3. Symlinked v1/objects must be rejected by Open, Inspect, and Clear WITHOUT deleting victimDir!
	cSub := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cSub, "v1"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cSub, "v1", markerFilename), []byte(markerContent), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimDir, filepath.Join(cSub, "v1", "objects")); err != nil {
		t.Fatal(err)
	}
	if st, err := Open(cSub, "", DefaultMaxBytes); !errors.Is(err, ErrCachePathUnsafe) {
		if st != nil {
			_ = st.Close()
		}
		t.Fatalf("AUD-03 FAILURE: Open accepted symlinked v1/objects: err=%v", err)
	}
	if _, err := Inspect(cSub); !errors.Is(err, ErrCachePathUnsafe) {
		t.Fatalf("AUD-03 FAILURE: Inspect accepted symlinked v1/objects: err=%v", err)
	}
	if err := Clear(cSub); !errors.Is(err, ErrCachePathUnsafe) {
		t.Fatalf("AUD-03 FAILURE: Clear accepted symlinked v1/objects: err=%v", err)
	}
	if got, err := os.ReadFile(victimInsideDir); err != nil || string(got) != "KEEP" {
		t.Fatalf("AUD-03 CRITICAL: victimDir contents altered via symlinked objects: err=%v got=%q", err, string(got))
	}

	// 4. Symlinked v1 directory itself must be rejected by Open, Inspect, and Clear!
	cV1 := t.TempDir()
	if err := os.Symlink(victimDir, filepath.Join(cV1, "v1")); err != nil {
		t.Fatal(err)
	}
	if st, err := Open(cV1, "", DefaultMaxBytes); !errors.Is(err, ErrCachePathUnsafe) {
		if st != nil {
			_ = st.Close()
		}
		t.Fatalf("AUD-03 FAILURE: Open accepted symlinked v1: err=%v", err)
	}
	if _, err := Inspect(cV1); !errors.Is(err, ErrCachePathUnsafe) {
		t.Fatalf("AUD-03 FAILURE: Inspect accepted symlinked v1: err=%v", err)
	}
	if err := Clear(cV1); !errors.Is(err, ErrCachePathUnsafe) {
		t.Fatalf("AUD-03 FAILURE: Clear accepted symlinked v1: err=%v", err)
	}
}

// AUD-12: 7-day TTL retention, LoadObject mtime refresh for LRU eviction,
// and manifests/ + quarantine/ accounting in Evict.
func TestCacheTTLLRUAndFullBudgetEvictionAUD12(t *testing.T) {
	cacheDir := t.TempDir()
	st, err := Open(cacheDir, "", 1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	baseNow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	st.NowFunc = func() time.Time { return baseNow }
	st.TTL = 7 * 24 * time.Hour

	envID := strings.Repeat("a", 64)
	pub := func(id, body string) string {
		s := &summary.FuncSummary{
			Version:    summary.SummarySchemaVersion,
			FunctionID: id,
			BodyHash:   body,
			Calls:      []string{},
		}
		h, err := st.PublishObject(envID, s, nil)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	hExpired := pub("example.org/p.Expired", "b1")
	hOldUnused := pub("example.org/p.OldUnused", "b2")
	hRecentlyUsed := pub("example.org/p.RecentlyUsed", "b3")

	// Set explicit historical mtimes: hExpired is 8 days old, hRecentlyUsed is 3 days old, hOldUnused is 2 days old.
	_ = os.Chtimes(filepath.Join(st.ObjDir, hExpired+".json"), baseNow.Add(-8*24*time.Hour), baseNow.Add(-8*24*time.Hour))
	_ = os.Chtimes(filepath.Join(st.ObjDir, hRecentlyUsed+".json"), baseNow.Add(-3*24*time.Hour), baseNow.Add(-3*24*time.Hour))
	_ = os.Chtimes(filepath.Join(st.ObjDir, hOldUnused+".json"), baseNow.Add(-2*24*time.Hour), baseNow.Add(-2*24*time.Hour))

	// Load hRecentlyUsed -> mtime MUST refresh to baseNow (newer than hOldUnused!).
	if _, ok := st.LoadObject(hRecentlyUsed, envID, "example.org/p.RecentlyUsed", "b3"); !ok {
		t.Fatal("failed to load hRecentlyUsed")
	}

	// Put a manifest + quarantine file so Evict must account for their bytes too!
	manFile := filepath.Join(st.ManifestDir, strings.Repeat("f", 64)+".json")
	if err := os.WriteFile(manFile, []byte(strings.Repeat("M", 600)), 0600); err != nil {
		t.Fatal(err)
	}
	quarFile := filepath.Join(st.QuarDir, "stale.corrupt")
	if err := os.WriteFile(quarFile, []byte(strings.Repeat("Q", 400)), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(quarFile, baseNow.Add(-24*time.Hour), baseNow.Add(-24*time.Hour))

	// Measure single object size and set MaxBytes so manifests(600) + quar(400) + 1 object fits,
	// forcing Evict to drop hExpired (TTL) AND hOldUnused (LRU), while keeping hRecentlyUsed!
	infoRecent, err := os.Lstat(filepath.Join(st.ObjDir, hRecentlyUsed+".json"))
	if err != nil {
		t.Fatal(err)
	}
	st.MaxBytes = 600 + 400 + infoRecent.Size() + 10
	if err := st.Evict(map[string]bool{}); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(st.ObjDir, hExpired+".json")); !os.IsNotExist(err) {
		t.Fatal("AUD-12 FAILURE: 8-day-old expired object was not evicted by 7-day TTL")
	}
	if _, err := os.Stat(filepath.Join(st.ObjDir, hOldUnused+".json")); !os.IsNotExist(err) {
		t.Fatal("AUD-12 FAILURE: older unused object was not evicted when accounting for manifests+quarantine")
	}
	if _, err := os.Stat(filepath.Join(st.ObjDir, hRecentlyUsed+".json")); err != nil {
		t.Fatal("AUD-12 FAILURE: recently loaded object (refreshed mtime) was wrongly evicted")
	}
}

// AUD-01, NEW-01, AUD-10, AUD-14 regressions:
// unused import in edited file, //line & /*line directives, tight --max-work warm==cold equality,
// and corrupt index.json recovery.
func TestFastPathAndBudgetAndIndexRecoveryRegressions(t *testing.T) {
	pol, err := policy.Decode(strings.NewReader(testPolicyJSON))
	if err != nil {
		t.Fatal(err)
	}

	baseFiles := map[string]string{
		"go.mod":    "module example.org/inc\n\ngo 1.26.0\n",
		"io/io.go":  "package io\nfunc Read() string { return \"\" }\n",
		"safe/s.go": "package safe\nfunc Clean(s string) string { return s }\n",
		"sink/k.go": "package sink\nfunc Exec(s string) {}\nfunc Open(s string) {}\n",
		"leaf/a.go": "package leaf\nfunc PassA(x string) string { return x }\n",
		"leaf/b.go": "package leaf\nfunc PassB(x string) string { return x + \"_b\" }\n",
		"main.go": `package main
import ("example.org/inc/io"; "example.org/inc/leaf"; "example.org/inc/sink")
func main() { sink.Open(leaf.PassA(io.Read())); _ = leaf.PassB("ok") }
`,
	}
	clone := func(m map[string]string) map[string]string {
		cp := make(map[string]string, len(m))
		for k, v := range m {
			cp[k] = v
		}
		return cp
	}

	// AUD-01: unused import introduced in edited file -> warm MUST match cold (NOT return COMPLETE).
	t.Run("AUD01_unused_import_in_edited_file", func(t *testing.T) {
		srcDir := t.TempDir()
		cacheDir := t.TempDir()
		f1 := clone(baseFiles)
		f1["leaf/a.go"] = "package leaf\nimport \"example.org/inc/safe\"\nfunc PassA(x string) string { return safe.Clean(x) }\n"
		writeFiles(t, srcDir, f1)
		snap1, err := frontend.CreateSnapshot(srcDir, t.TempDir(), frontend.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		defer snap1.Close()
		st1, err := Open(cacheDir, srcDir, DefaultMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = AnalyzeSnapshot(context.Background(), snap1, frontend.LoadOptions{TmpDir: t.TempDir()}, pol, summary.DefaultMaxWork, st1)
		_ = st1.Close()
		if err != nil {
			t.Fatalf("seed run failed: %v", err)
		}

		// Edit body to stop using safe while keeping `import "example.org/inc/safe"` -> unused import!
		f2 := clone(f1)
		f2["leaf/a.go"] = "package leaf\nimport \"example.org/inc/safe\"\nfunc PassA(x string) string { return x }\n"
		writeFiles(t, srcDir, f2)
		snap2, err := frontend.CreateSnapshot(srcDir, t.TempDir(), frontend.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		defer snap2.Close()

		_, coldRes, coldErr := AnalyzeSnapshot(context.Background(), snap2, frontend.LoadOptions{TmpDir: t.TempDir()}, pol, summary.DefaultMaxWork, nil)
		st2, err := Open(cacheDir, srcDir, DefaultMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		_, warmRes, warmErr := AnalyzeSnapshot(context.Background(), snap2, frontend.LoadOptions{TmpDir: t.TempDir()}, pol, summary.DefaultMaxWork, st2)
		_ = st2.Close()

		if (coldErr == nil) != (warmErr == nil) {
			t.Fatalf("AUD-01 FAILURE: warmErr=%v != coldErr=%v", warmErr, coldErr)
		}
		if coldErr == nil && normalize(warmRes.Summary) != normalize(coldRes.Summary) {
			t.Fatalf("AUD-01 FAILURE: WARM != COLD!\nwarm=%s\ncold=%s", normalize(warmRes.Summary), normalize(coldRes.Summary))
		}
	})

	// NEW-01: //line and /*line directives in edited file MUST NOT reuse stale summary.
	for _, tc := range []struct {
		name      string
		directive string
	}{
		{"slash_line_directive", "//line fake.go:100\n"},
		{"block_line_directive", "/*line fake.go:200*/\n"},
	} {
		t.Run("NEW01_"+tc.name, func(t *testing.T) {
			srcDir := t.TempDir()
			cacheDir := t.TempDir()
			writeFiles(t, srcDir, baseFiles)
			snap1, err := frontend.CreateSnapshot(srcDir, t.TempDir(), frontend.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			defer snap1.Close()
			st1, err := Open(cacheDir, srcDir, DefaultMaxBytes)
			if err != nil {
				t.Fatal(err)
			}
			_, w1, err := AnalyzeSnapshot(context.Background(), snap1, frontend.LoadOptions{TmpDir: t.TempDir()}, pol, summary.DefaultMaxWork, st1)
			_ = st1.Close()
			if err != nil || len(w1.Summary.Findings) != 1 {
				t.Fatalf("seed failed: err=%v findings=%d", err, len(w1.Summary.Findings))
			}

			// Edit leaf/a.go with a line directive AND break the taint flow -> findings MUST drop to 0!
			f2 := clone(baseFiles)
			f2["leaf/a.go"] = "package leaf\n" + tc.directive + "func PassA(x string) string { _ = x; return \"clean\" }\n"
			writeFiles(t, srcDir, f2)
			snap2, err := frontend.CreateSnapshot(srcDir, t.TempDir(), frontend.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			defer snap2.Close()

			_, coldRes, err := AnalyzeSnapshot(context.Background(), snap2, frontend.LoadOptions{TmpDir: t.TempDir()}, pol, summary.DefaultMaxWork, nil)
			if err != nil {
				t.Fatal(err)
			}
			st2, err := Open(cacheDir, srcDir, DefaultMaxBytes)
			if err != nil {
				t.Fatal(err)
			}
			_, warmRes, err := AnalyzeSnapshot(context.Background(), snap2, frontend.LoadOptions{TmpDir: t.TempDir()}, pol, summary.DefaultMaxWork, st2)
			_ = st2.Close()
			if err != nil {
				t.Fatal(err)
			}
			if normalize(warmRes.Summary) != normalize(coldRes.Summary) {
				t.Fatalf("NEW-01 FAILURE: WARM != COLD!\nwarm=%s\ncold=%s", normalize(warmRes.Summary), normalize(coldRes.Summary))
			}
			if len(warmRes.Summary.Findings) != 0 {
				t.Fatalf("NEW-01 FAILURE: stale summary reused, got %d findings", len(warmRes.Summary.Findings))
			}
		})
	}

	// AUD-10: Tight --max-work where v1 fits below budget, v2 edit pushes total cold work past budget ->
	// warm MUST NOT return COMPLETE while cold returns INCOMPLETE (work_budget)!
	t.Run("AUD10_tight_max_work_warm_equals_cold", func(t *testing.T) {
		srcDir := t.TempDir()
		cacheDir := t.TempDir()
		writeFiles(t, srcDir, baseFiles)
		snap1, err := frontend.CreateSnapshot(srcDir, t.TempDir(), frontend.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		defer snap1.Close()

		// Measure exact cold work for v1.
		_, coldV1, err := AnalyzeSnapshot(context.Background(), snap1, frontend.LoadOptions{TmpDir: t.TempDir()}, pol, summary.DefaultMaxWork, nil)
		if err != nil {
			t.Fatal(err)
		}
		tightBudget := coldV1.Summary.Stats.Work + 5

		// Populate cache with v1 under tightBudget -> v1 succeeds COMPLETE!
		st1, err := Open(cacheDir, srcDir, DefaultMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		_, warmV1, err := AnalyzeSnapshot(context.Background(), snap1, frontend.LoadOptions{TmpDir: t.TempDir()}, pol, tightBudget, st1)
		_ = st1.Close()
		if err != nil || warmV1.Summary.Coverage != "COMPLETE" {
			t.Fatalf("v1 under tightBudget=%d failed: err=%v cov=%s", tightBudget, err, warmV1.Summary.Coverage)
		}

		// Edit leaf/a.go to perform enough extra graph steps that cold work exceeds tightBudget!
		f2 := clone(baseFiles)
		f2["leaf/a.go"] = `package leaf
func PassA(x string) string {
	a := x + "1"
	b := a + "2"
	c := b + "3"
	d := c + "4"
	e := d + "5"
	f := e + "6"
	return f
}
`
		writeFiles(t, srcDir, f2)
		snap2, err := frontend.CreateSnapshot(srcDir, t.TempDir(), frontend.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		defer snap2.Close()

		_, coldV2, err := AnalyzeSnapshot(context.Background(), snap2, frontend.LoadOptions{TmpDir: t.TempDir()}, pol, tightBudget, nil)
		if err != nil {
			t.Fatal(err)
		}
		if coldV2.Summary.Coverage != "INCOMPLETE" {
			t.Fatalf("test setup error: expected cold v2 to exceed tightBudget=%d (work=%d)", tightBudget, coldV2.Summary.Stats.Work)
		}

		st2, err := Open(cacheDir, srcDir, DefaultMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		_, warmV2, err := AnalyzeSnapshot(context.Background(), snap2, frontend.LoadOptions{TmpDir: t.TempDir()}, pol, tightBudget, st2)
		_ = st2.Close()
		if err != nil {
			t.Fatal(err)
		}
		if normalize(warmV2.Summary) != normalize(coldV2.Summary) {
			t.Fatalf("AUD-10 FAILURE: WARM != COLD under tight --max-work=%d!\nwarm=%s\ncold=%s", tightBudget, normalize(warmV2.Summary), normalize(coldV2.Summary))
		}
	})

	// AUD-14: Corrupt and truncated index.json recovery.
	t.Run("AUD14_corrupt_index_json_recovery", func(t *testing.T) {
		srcDir := t.TempDir()
		cacheDir := t.TempDir()
		writeFiles(t, srcDir, baseFiles)
		snap, lp := loadAndLower(t, srcDir, nil)
		defer snap.Close()

		cold, err := AnalyzeIncremental(context.Background(), lp, pol, summary.DefaultMaxWork, nil)
		if err != nil {
			t.Fatal(err)
		}
		st1, err := Open(cacheDir, srcDir, DefaultMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		_, err = AnalyzeIncremental(context.Background(), lp, pol, summary.DefaultMaxWork, st1)
		_ = st1.Close()
		if err != nil {
			t.Fatal(err)
		}

		for _, corrupt := range []string{"{truncated", `{"schema_version":999,"env_identity":"x","functions":{}}`, ""} {
			idxPath := filepath.Join(cacheDir, "v1", "index.json")
			if err := os.WriteFile(idxPath, []byte(corrupt), 0600); err != nil {
				t.Fatal(err)
			}
			st2, err := Open(cacheDir, srcDir, DefaultMaxBytes)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := AnalyzeIncremental(context.Background(), lp, pol, summary.DefaultMaxWork, st2)
			_ = st2.Close()
			if err != nil {
				t.Fatalf("corrupt index recovery failed for %q: %v", corrupt, err)
			}
			if normalize(rec.Summary) != normalize(cold.Summary) {
				t.Fatalf("AUD-14 FAILURE: corrupt index %q diverged from cold", corrupt)
			}
			if !rec.CacheFallback {
				t.Fatalf("expected CacheFallback=true on corrupt index %q", corrupt)
			}
		}
	})
}
