package flow

import (
	"context"
	"encoding/json"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func fixture() Graph {
	return Graph{Version: 1, Nodes: []Node{{ID: "src", Kind: "source", Labels: []string{"secret", "untrusted"}}, {ID: "clean", Kind: "sanitize", Cleans: []string{"untrusted"}}, {ID: "sink", Kind: "sink"}}, Edges: []Edge{{"src", "clean"}, {"clean", "sink"}}}
}
func solve(t *testing.T, g Graph) Result {
	t.Helper()
	r, e := Analyze(context.Background(), g, DefaultWork)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func TestCategorySanitization(t *testing.T) {
	r := solve(t, fixture())
	want := []Finding{{Source: "src", Category: "secret", Sink: "sink", Path: []string{"src", "clean", "sink"}}}
	if !reflect.DeepEqual(r.Findings, want) || r.Coverage != "COMPLETE" {
		t.Fatalf("category sanitization: got %+v", r)
	}
}
func TestSinkCategory(t *testing.T) {
	g := fixture()
	g.Nodes[1] = Node{ID: "clean", Kind: "flow"}
	g.Nodes[2].Accepts = []string{"untrusted"}
	r := solve(t, g)
	if len(r.Findings) != 1 || r.Findings[0].Category != "untrusted" {
		t.Fatalf("sink category: %+v", r)
	}
}
func TestUnknownIncomplete(t *testing.T) {
	g := Graph{Version: 1, Nodes: []Node{{ID: "unknown", Kind: "unknown"}}}
	r := solve(t, g)
	if r.Coverage != "INCOMPLETE" || !reflect.DeepEqual(r.Reasons, []string{"unknown:unknown"}) || len(r.Findings) != 0 {
		t.Fatalf("unknown coverage: %+v", r)
	}
}
func TestBudget(t *testing.T) {
	r, e := Analyze(context.Background(), fixture(), 1)
	if e != nil || r.Coverage != "INCOMPLETE" || r.Work != 1 || !contains(r.Reasons, "work_budget") {
		t.Fatalf("budget: %+v %v", r, e)
	}
}
func TestCancellationNoSources(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, e := Analyze(ctx, Graph{Version: 1}, 10)
	if e != nil || r.Coverage != "INCOMPLETE" || !contains(r.Reasons, "cancelled") {
		t.Fatalf("cancellation: %+v %v", r, e)
	}
}
func TestCycleAndWitness(t *testing.T) {
	g := Graph{Version: 1, Nodes: []Node{{ID: "s", Kind: "source", Labels: []string{"x"}}, {ID: "a", Kind: "flow"}, {ID: "b", Kind: "flow"}, {ID: "t", Kind: "sink"}}, Edges: []Edge{{"s", "b"}, {"s", "a"}, {"a", "b"}, {"b", "a"}, {"b", "t"}, {"a", "t"}}}
	r := solve(t, g)
	if len(r.Findings) != 1 || !reflect.DeepEqual(r.Findings[0].Path, []string{"s", "a", "t"}) {
		t.Fatalf("cycle/witness: %+v", r)
	}
	baseline, _ := json.Marshal(r)
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 100; i++ {
		rng.Shuffle(len(g.Nodes), func(i, j int) { g.Nodes[i], g.Nodes[j] = g.Nodes[j], g.Nodes[i] })
		rng.Shuffle(len(g.Edges), func(i, j int) { g.Edges[i], g.Edges[j] = g.Edges[j], g.Edges[i] })
		b, _ := json.Marshal(solve(t, g))
		if string(b) != string(baseline) {
			t.Fatal("permutation changed semantic output")
		}
	}
}
func TestSourceSeed(t *testing.T) {
	g := Graph{Version: 1, Nodes: []Node{{ID: "s", Kind: "source", Labels: []string{"x"}}, {ID: "t", Kind: "sink"}}, Edges: []Edge{{"s", "t"}}}
	if len(solve(t, g).Findings) != 1 {
		t.Fatal("source seed lost")
	}
}
func TestInvalidGraphs(t *testing.T) {
	bad := []string{
		`{"version":1,"Version":2}`,
		`{"version":1,"nodes":[{"id":"a","ID":"b","kind":"flow"}]}`,
		`{"version":1,"version":1,"nodes":[],"edges":[]}`,
		`{"version":1,"nodes":[{"id":"a","id":"b","kind":"flow"}],"edges":[]}`,
		`{"version":1,"extra":true,"nodes":[],"edges":[]}`,
		`{"version":1,"nodes":[{"id":"a","kind":"bogus"}],"edges":[]}`,
		`{"version":1,"nodes":[],"edges":[{"from":"a","to":"b"}]}`,
		`{"version":1,"nodes":[{"id":"a","kind":"source","labels":[]}],"edges":[]}`,
		`{"version":1,"nodes":[{"id":"a","kind":"source","labels":["x","x"]}],"edges":[]}`,
		`{"version":1,"nodes":[{"id":"a","kind":"flow"},{"id":"a","kind":"flow"}],"edges":[]}`,
		`{"version":1,"nodes":[{"id":"a","kind":"flow","labels":["x"]}],"edges":[]}`,
		`{"version":1} {"version":1}`,
		`{"version":2}`, strings.Repeat("[", 66) + "0" + strings.Repeat("]", 66), "\xff",
		`{"version":1,"nodes":null,"edges":[]}`,
		`{"version":1,"nodes":[],"edges":null}`,
		`{"version":1,"nodes":[{"id":"a","kind":"flow","labels":null}],"edges":[]}`,
		`{"version":1,"nodes":[null],"edges":[]}`,
		// AUD-06: null elements inside JSON arrays rejected
		`{"version":1,"nodes":[{"id":"a","kind":"source","labels":[null]}],"edges":[]}`,
		`{"version":1,"nodes":[{"id":"a","kind":"sanitize","cleans":[null]}],"edges":[]}`,
		`{"version":1,"nodes":[{"id":"a","kind":"sink","accepts":[null]}],"edges":[]}`,
	}
	for _, s := range bad {
		if _, e := Decode(strings.NewReader(s)); e == nil {
			t.Fatalf("accepted invalid graph: %.100s", s)
		}
	}
	if _, e := Decode(strings.NewReader(strings.Repeat(" ", MaxBytes+1))); e == nil {
		t.Fatal("oversized input accepted")
	}
}
func TestDecodeAndDuplicateEdges(t *testing.T) {
	a := `{"version":1,"nodes":[{"id":"s","kind":"source","labels":["x"]},{"id":"t","kind":"sink"}],"edges":[{"from":"s","to":"t"},{"from":"s","to":"t"}]}`
	g, e := Decode(strings.NewReader(a))
	if e != nil {
		t.Fatal(e)
	}
	r := solve(t, g)
	if len(r.Findings) != 1 || r.Work != 3 {
		t.Fatalf("edge normalization: %+v", r)
	}
}
func TestConcurrentReadOnly(t *testing.T) {
	g := fixture()
	before, _ := json.Marshal(g)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := Analyze(context.Background(), g, 100)
			if e != nil {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	after, _ := json.Marshal(g)
	if string(before) != string(after) {
		t.Fatal("input mutated")
	}
}
func TestStructuralLimits(t *testing.T) {
	g := Graph{Version: 1}
	for i := 0; i <= MaxSources; i++ {
		g.Nodes = append(g.Nodes, Node{ID: strings.Repeat("a", i%100+1) + string(rune('A'+i/100)), Kind: "source", Labels: []string{"x"}})
	}
	if e := g.Validate(); e == nil {
		t.Fatal("source cap absent")
	}
	if _, e := Analyze(context.Background(), fixture(), 0); e == nil {
		t.Fatal("zero budget accepted")
	}
	if _, e := Analyze(nil, fixture(), 1); e == nil {
		t.Fatal("nil context accepted")
	}
	// AUD-16: MaxNodes+1 and MaxEdges+1 rejected by Validate()
	overNodes := Graph{Version: 1, Nodes: make([]Node, MaxNodes+1)}
	if e := overNodes.Validate(); e == nil {
		t.Fatal("MaxNodes+1 accepted")
	}
	overEdges := Graph{Version: 1, Nodes: []Node{{ID: "a", Kind: "flow"}}, Edges: make([]Edge, MaxEdges+1)}
	if e := overEdges.Validate(); e == nil {
		t.Fatal("MaxEdges+1 accepted")
	}
}
func FuzzDecode(f *testing.F) {
	for _, s := range []string{`{"version":1,"nodes":[],"edges":[]}`, `{"version":1,"version":2}`, `[]`, `null`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 100000 {
			return
		}
		g, e := Decode(strings.NewReader(s))
		if e == nil {
			if e = g.Validate(); e != nil {
				t.Fatal(e)
			}
			if _, e = Analyze(context.Background(), g, 1000); e != nil {
				t.Fatal(e)
			}
		}
	})
}
func TestOutputCapDeterministic(t *testing.T) {
	g := Graph{Version: 1}
	g.Nodes = append(g.Nodes, Node{ID: "src", Kind: "source", Labels: []string{"untrusted"}})
	for i := 0; i < 40; i++ {
		id := strings.Repeat("k", 20) + string(rune('a'+i%26)) + string(rune('A'+i/26))
		g.Nodes = append(g.Nodes, Node{ID: id, Kind: "sink"})
		g.Edges = append(g.Edges, Edge{From: "src", To: id})
	}
	r := solve(t, g)
	if r.Coverage != "COMPLETE" || len(r.Findings) != 40 {
		t.Fatalf("unexpected baseline: %+v", r)
	}
	capLimit := 512
	b, capped, err := CapJSON(r, capLimit)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > capLimit {
		t.Fatalf("capped output %d exceeds %d", len(b), capLimit)
	}
	if !json.Valid(b) {
		t.Fatal("capped output is not valid JSON")
	}
	if capped.Coverage != "INCOMPLETE" || !contains(capped.Reasons, "output_budget") {
		t.Fatalf("expected INCOMPLETE/output_budget, got %+v", capped)
	}
	if len(capped.Findings) >= len(r.Findings) {
		t.Fatalf("expected truncated findings, got %d", len(capped.Findings))
	}
	// Verify deterministic repeat.
	b2, _, err := CapJSON(r, capLimit)
	if err != nil || string(b) != string(b2) {
		t.Fatal("capped output is not deterministic")
	}
	// Impossibly small byte ceiling must return ErrOutputBudgetTooSmall rather than violating cap.
	if _, _, err := CapJSON(r, 10); err != ErrOutputBudgetTooSmall {
		t.Fatalf("expected ErrOutputBudgetTooSmall for tiny cap, got %v", err)
	}
}

func BenchmarkChain(b *testing.B) {
	g := Graph{Version: 1, Nodes: []Node{{ID: "s", Kind: "source", Labels: []string{"x"}}, {ID: "t", Kind: "sink"}}, Edges: []Edge{{"s", "t"}}}
	for i := 0; i < b.N; i++ {
		if _, e := Analyze(context.Background(), g, 100); e != nil {
			b.Fatal(e)
		}
	}
}
