package summary

import (
	"context"
	"errors"
	"fmt"
	"go/token"
	"go/types"
	"sort"
	"strings"

	"github.com/C-X1an/taintloom/internal/frontend"
	"github.com/C-X1an/taintloom/internal/policy"
	"golang.org/x/tools/go/ssa"
)

// Options configures interprocedural summary analysis.
type Options struct {
	MaxWork         int
	ReusedSummaries map[string]*FuncSummary // Verified clean summaries from incremental cache
}

// Analyze computes interprocedural summaries over lp using Tarjan SCC fixed-point
// iteration and returns deterministic findings, coverage, and per-function summaries.
func Analyze(ctx context.Context, lp *frontend.LoweredProgram, pol policy.Policy, opts Options) (*Result, error) {
	if ctx == nil {
		return nil, errors.New("context must not be nil")
	}
	if lp == nil {
		return nil, errors.New("lowered program required")
	}
	maxWork := opts.MaxWork
	if maxWork <= 0 {
		maxWork = DefaultMaxWork
	}
	if maxWork > MaxWorkLimit {
		return nil, errors.New("work budget outside supported range")
	}

	res := &Result{
		Coverage:    "COMPLETE",
		Reasons:     []string{},
		Diagnostics: append([]frontend.Diagnostic(nil), lp.Diagnostics...),
		Findings:    []SourceFinding{},
		Summaries:   make(map[string]*FuncSummary, len(lp.Funcs)),
		Stats: Stats{
			Files:     lp.Snapshot.FileCount,
			Packages:  lp.PackageCount,
			Functions: len(lp.Funcs),
		},
	}

	// Build in-module call graph for Tarjan SCC ordering.
	adj := make(map[string][]string, len(lp.Funcs))
	for _, id := range lp.SortedFuncIDs {
		fu := lp.Funcs[id]
		var edges []string
		for _, c := range fu.DirectCallees {
			if _, inMod := lp.Funcs[c]; inMod {
				edges = append(edges, c)
			}
		}
		adj[id] = edges
	}

	// Seed reused summaries (only verified clean functions supplied by incremental engine).
	for id, s := range opts.ReusedSummaries {
		if _, ok := lp.Funcs[id]; ok && s != nil {
			res.Summaries[id] = s
		}
	}

	sccs := TarjanSCC(lp.SortedFuncIDs, adj)
	categories := pol.Categories()
	// Ensure at least one synthetic category exists if policy only declares wildcard sinks.
	if len(categories) == 0 {
		categories = []string{}
	}

	work := 0
	equivWork := 0
	stopped := false
	extraReasons := map[string]bool{}
	if ctx.Err() != nil {
		extraReasons["cancelled"] = true
		stopped = true
	}
	consume := func() bool {
		if ctx.Err() != nil {
			extraReasons["cancelled"] = true
			stopped = true
			return false
		}
		if work >= maxWork {
			extraReasons["work_budget"] = true
			stopped = true
			return false
		}
		work++
		return true
	}

	// Process SCCs bottom-up (callees before callers).
	for _, scc := range sccs {
		if stopped {
			break
		}
		allReused := true
		for _, id := range scc {
			if opts.ReusedSummaries == nil || opts.ReusedSummaries[id] == nil {
				allReused = false
				break
			}
		}
		if allReused {
			for _, id := range scc {
				equivWork += opts.ReusedSummaries[id].Work
			}
			res.Stats.SummariesReused += len(scc)
			res.Stats.CacheHit = true
			continue
		}

		// Initialize every function in this SCC from bottom (empty summary) — never retain
		// stale facts across edits (ADR-004).
		for _, id := range scc {
			fu := lp.Funcs[id]
			res.Summaries[id] = &FuncSummary{
				Version:     SummarySchemaVersion,
				FunctionID:  id,
				BodyHash:    fu.BodyHash,
				HasReceiver: fu.HasReceiver,
				ParamCount:  fu.ParamCount,
				ResultCount: fu.ResultCount,
				Calls:       append([]string(nil), fu.DirectCallees...),
				Diagnostics: append([]frontend.Diagnostic(nil), fu.Diagnostics...),
			}
			res.Summaries[id].Canonicalize()
		}

		// Fixed-point loop within this SCC.
		workByFunc := make(map[string]int, len(scc))
		maxIter := len(scc)*16 + 8
		for iter := 0; iter < maxIter && !stopped; iter++ {
			changed := false
			for _, id := range scc {
				if stopped {
					break
				}
				fu := lp.Funcs[id]
				oldDigest := res.Summaries[id].Digest()
				beforeWork := work
				nextSum := computeFuncSummary(lp, fu, pol, categories, res.Summaries, consume)
				workByFunc[id] += work - beforeWork
				if nextSum.Digest() != oldDigest {
					changed = true
				}
				res.Summaries[id] = nextSum
			}
			if !changed {
				break
			}
			if iter == maxIter-1 {
				extraReasons["scc_iteration_budget"] = true
				res.Diagnostics = append(res.Diagnostics, frontend.Diagnostic{
					Code:    "scc_iteration_budget",
					Message: "SCC summary iteration cap reached before fixed point",
				})
			}
		}
		for _, id := range scc {
			if res.Summaries[id] != nil {
				res.Summaries[id].Work = workByFunc[id]
			}
			equivWork += workByFunc[id]
		}
		res.Stats.SummariesComputed += len(scc)
	}

	res.Stats.Work = work
	res.EquivalentWork = equivWork

	// Aggregate findings and diagnostics deterministically across all module functions,
	// plus package-init global variable flows (var G = src; func init() { G = src }).
	var allFindings []SourceFinding
	for _, id := range lp.SortedFuncIDs {
		s := res.Summaries[id]
		if s == nil {
			continue
		}
		allFindings = append(allFindings, s.Findings...)
		res.Diagnostics = append(res.Diagnostics, s.Diagnostics...)
	}
	allFindings = append(allFindings, collectInitGlobalFindings(lp.SortedFuncIDs, res.Summaries)...)
	res.Findings = DeduplicateAndSortFindings(allFindings)
	res.Diagnostics = frontend.SortDiagnostics(res.Diagnostics)

	reasonSet := map[string]bool{}
	for r := range extraReasons {
		reasonSet[r] = true
	}
	for _, d := range res.Diagnostics {
		if d.Code != "" {
			reasonSet[d.Code] = true
		}
	}
	for r := range reasonSet {
		res.Reasons = append(res.Reasons, r)
	}
	sort.Strings(res.Reasons)
	if len(res.Reasons) > 0 {
		res.Coverage = "INCOMPLETE"
	}
	return res, nil
}

// localEdge represents a directed taint transfer step inside one function's local SSA graph.
type localEdge struct {
	to      string
	step    WitnessStep
	blocked map[string]bool // non-nil for sanitizer edges blocking specific categories
}

type localOrigin struct {
	nodeID   string
	category string
	source   Endpoint
	steps    []WitnessStep // seed witness steps (length >= 1)
}

type localSink struct {
	nodeID   string
	accepts  map[string]bool // empty = accepts all categories
	sink     Endpoint
	tailStep []WitnessStep // witness suffix into callee (if interprocedural)
}

type pendingWildcardRead struct {
	targetLoc string
	dstNode   string
	step      WitnessStep
}

type pendingFieldFallback struct {
	locs    []string
	srcNode string
	dstNode string
	step    WitnessStep
}

type retAliasLink struct {
	srcLocs       []string
	retBases      []string
	step          WitnessStep
	allowOnly     map[string]bool
	bidirectional bool
}

// computeFuncSummary lowers fu's SSA body + current callee summaries into a local
// finite flow graph and runs deterministic BFS per category to extract Origins,
// Flows, Sinks, and self-contained Findings.
func computeFuncSummary(
	lp *frontend.LoweredProgram,
	fu *frontend.FuncUnit,
	pol policy.Policy,
	categories []string,
	summaries map[string]*FuncSummary,
	consume func() bool,
) *FuncSummary {
	out := &FuncSummary{
		Version:     SummarySchemaVersion,
		FunctionID:  fu.ID,
		BodyHash:    fu.BodyHash,
		HasReceiver: fu.HasReceiver,
		ParamCount:  fu.ParamCount,
		ResultCount: fu.ResultCount,
		Calls:       append([]string(nil), fu.DirectCallees...),
		Diagnostics: append([]frontend.Diagnostic(nil), fu.Diagnostics...),
	}
	fn := fu.Fn
	if fn == nil || len(fn.Blocks) == 0 {
		out.Canonicalize()
		return out
	}

	// Step 1: Intra-procedural points-to / allocation-site abstraction (depth <= 2 + '*').
	pts, memPts, closureOf, nonClosureFunc := computeLocalPointsTo(fn)

	// Step 2: Build local value/heap flow graph.
	adj := map[string][]localEdge{}
	addEdge := func(from, to string, step WitnessStep, blocked map[string]bool) {
		if from == "" || to == "" || from == to {
			return
		}
		adj[from] = append(adj[from], localEdge{to: to, step: step, blocked: blocked})
	}

	valNode := func(v ssa.Value) string {
		if v == nil {
			return ""
		}
		if g, ok := v.(*ssa.Global); ok {
			return "loc:" + globalSlotName(g)
		}
		return "v:" + v.Name()
	}

	var origins []localOrigin
	var sinks []localSink
	var pendingWildcards []pendingWildcardRead
	var pendingFieldFallbacks []pendingFieldFallback
	var retAliases []retAliasLink
	inputSlots := map[string]bool{}
	outputSlots := map[string]bool{}
	allMemLocs := map[string]bool{}

	// Register parameter slots (pointers may be mutated by callee -> also outputSlots).
	for i, p := range fn.Params {
		slot := paramSlot(fu.HasReceiver, i)
		inNode := "loc:" + slot
		inputSlots[slot] = true
		outputSlots[slot] = true
		allMemLocs[slot] = true
		addEdge(inNode, valNode(p), makeStep(fu.ID, lp.SpanForPos(p.Pos()), "param", slot), nil)
	}

	// Register captured closure FreeVars as both input and output slots (e.g. defer
	// closures mutating named return values or reading captured outer variables).
	for i, fv := range fn.FreeVars {
		slot := fmt.Sprintf("freevar:%d", i)
		inputSlots[slot] = true
		outputSlots[slot] = true
		allMemLocs[slot] = true
		addEdge("loc:"+slot, valNode(fv), makeStep(fu.ID, lp.SpanForPos(fv.Pos()), "freevar", fv.Name()), nil)
	}

	// Discover all heap field slots touched by parameters, globals, freevars, or allocs.
	for _, locs := range pts {
		for l := range locs {
			allMemLocs[l] = true
			if isExternalSlot(l) {
				inputSlots[l] = true
				outputSlots[l] = true
			}
		}
	}

	// Register globals referenced in instructions as input/output slots.
	registerGlobal := func(v ssa.Value) {
		if g, ok := v.(*ssa.Global); ok {
			gs := globalSlotName(g)
			inputSlots[gs] = true
			outputSlots[gs] = true
			allMemLocs[gs] = true
		}
	}

	// Helper to link wildcard-overlapping field slots on the same root object.
	// Deferred against the frozen final allMemLocs set to prevent pass-order sensitivity (AUD-07).
	linkWildcardRead := func(targetLoc, dstNode string, step WitnessStep) {
		addEdge("loc:"+targetLoc, dstNode, step, nil)
		if _, fpath := splitSlotField(targetLoc); fpath != "" {
			pendingWildcards = append(pendingWildcards, pendingWildcardRead{
				targetLoc: targetLoc,
				dstNode:   dstNode,
				step:      step,
			})
		}
	}

	// Helper to copy sub-field slots of srcLoc onto dstBase using a pre-snapshotted memSnap (AUD-07).
	copySubFields := func(srcLoc, dstBase string, st WitnessStep, allowOnly map[string]bool, memSnap []string) bool {
		added := false
		vRoot, vPath := splitSlotField(srcLoc)
		for _, cand := range memSnap {
			cRoot, cPath := splitSlotField(cand)
			if cRoot != vRoot || cPath == "" {
				continue
			}
			var sub string
			if vPath == "" {
				sub = cPath
			} else if strings.HasPrefix(cPath, vPath+".") {
				sub = strings.TrimPrefix(cPath, vPath+".")
			} else {
				continue
			}
			dstField := JoinFieldPath(dstBase, sub)
			if !allMemLocs[dstField] {
				allMemLocs[dstField] = true
				added = true
			}
			if isExternalSlot(dstField) {
				outputSlots[dstField] = true
			}
			addEdge("loc:"+cand, "loc:"+dstField, st, allowOnly)
		}
		return added
	}

	// Pre-index call instructions so *ssa.Extract can project exact return slot indices.
	callRetNode := func(callVal ssa.Value, idx int) string {
		return fmt.Sprintf("callret:%s:%d", callVal.Name(), idx)
	}

	for _, blk := range fn.Blocks {
		for _, instr := range blk.Instrs {
			span := lp.SpanForPos(instr.Pos())
			for _, opPtr := range instr.Operands(nil) {
				if opPtr != nil && *opPtr != nil {
					registerGlobal(*opPtr)
				}
			}

			switch ins := instr.(type) {
			case *ssa.Phi:
				dst := valNode(ins)
				for _, e := range ins.Edges {
					addEdge(valNode(e), dst, makeStep(fu.ID, span, "phi", ins.Name()), nil)
				}

			case *ssa.BinOp:
				dst := valNode(ins)
				st := makeStep(fu.ID, span, "binop", ins.Op.String())
				addEdge(valNode(ins.X), dst, st, nil)
				addEdge(valNode(ins.Y), dst, st, nil)

			case *ssa.UnOp:
				dst := valNode(ins)
				if ins.Op == token.MUL {
					st := makeStep(fu.ID, span, "deref", ins.Name())
					locs := sortedSet(pts[ins.X])
					if len(locs) == 0 {
						addEdge(valNode(ins.X), dst, st, nil)
					} else {
						for _, loc := range locs {
							linkWildcardRead(loc, dst, st)
						}
					}
				} else if ins.Op != token.ARROW {
					addEdge(valNode(ins.X), dst, makeStep(fu.ID, span, "unop", ins.Op.String()), nil)
				}

			case *ssa.Store:
				st := makeStep(fu.ID, span, "store", "store")
				src := valNode(ins.Val)
				locs := sortedSet(pts[ins.Addr])
				valLocs := sortedSet(pts[ins.Val])
				var memSnap []string
				if len(locs) > 0 && len(valLocs) > 0 {
					memSnap = sortedSet(allMemLocs)
				}
				for _, loc := range locs {
					allMemLocs[loc] = true
					if isExternalSlot(loc) {
						outputSlots[loc] = true
					}
					addEdge(src, "loc:"+loc, st, nil)
					// Copy sub-field slots of stored struct/pointer values onto destination root (AUD-04 / AUD-07).
					for _, valLoc := range valLocs {
						copySubFields(valLoc, loc, st, nil, memSnap)
					}
				}

			case *ssa.FieldAddr:
				if len(pts[ins.X]) == 0 {
					fname := structFieldName(ins.X.Type(), ins.Field)
					addEdge(valNode(ins.X), valNode(ins), makeStep(fu.ID, span, "field_addr", fname), nil)
				}

			case *ssa.IndexAddr:
				if len(pts[ins.X]) == 0 {
					addEdge(valNode(ins.X), valNode(ins), makeStep(fu.ID, span, "index_addr", "[]"), nil)
				}

			case *ssa.Field:
				dst := valNode(ins)
				fname := structFieldName(ins.X.Type(), ins.Field)
				st := makeStep(fu.ID, span, "field", fname)
				locs := sortedSet(pts[ins.X])
				for _, loc := range locs {
					fslot := JoinFieldPath(loc, fname)
					if isExternalSlot(loc) {
						allMemLocs[fslot] = true
						inputSlots[fslot] = true
					}
					linkWildcardRead(fslot, dst, st)
				}
				// Defer coarse whole-struct fallback check until allMemLocs is complete (AUD-07).
				pendingFieldFallbacks = append(pendingFieldFallbacks, pendingFieldFallback{
					locs:    locs,
					srcNode: valNode(ins.X),
					dstNode: dst,
					step:    st,
				})

			case *ssa.Index:
				dst := valNode(ins)
				st := makeStep(fu.ID, span, "index", "[]")
				locs := sortedSet(pts[ins.X])
				for _, loc := range locs {
					elem := JoinFieldPath(loc, "[]")
					if isExternalSlot(loc) {
						allMemLocs[elem] = true
						inputSlots[elem] = true
					}
					linkWildcardRead(elem, dst, st)
				}
				addEdge(valNode(ins.X), dst, st, nil)

			case *ssa.Lookup:
				dst := valNode(ins)
				st := makeStep(fu.ID, span, "map_lookup", "[]")
				locs := sortedSet(pts[ins.X])
				for _, loc := range locs {
					elem := JoinFieldPath(loc, "[]")
					if isExternalSlot(loc) {
						allMemLocs[elem] = true
						inputSlots[elem] = true
					}
					linkWildcardRead(elem, dst, st)
				}
				if ins.CommaOk {
					// Tuple (val, ok): connect to extract 0 as well as value node.
					addEdge(dst, callRetNode(ins, 0), st, nil)
				}
				addEdge(valNode(ins.X), dst, st, nil)

			case *ssa.MapUpdate:
				st := makeStep(fu.ID, span, "map_store", "[]")
				mapLocs := sortedSet(pts[ins.Map])
				valLocs := sortedSet(pts[ins.Value])
				keyLocs := sortedSet(pts[ins.Key])
				var memSnap []string
				if len(mapLocs) > 0 && (len(valLocs) > 0 || len(keyLocs) > 0) {
					memSnap = sortedSet(allMemLocs)
				}
				for _, loc := range mapLocs {
					elemSlot := JoinFieldPath(loc, "[]")
					allMemLocs[elemSlot] = true
					if isExternalSlot(elemSlot) {
						outputSlots[elemSlot] = true
					}
					addEdge(valNode(ins.Value), "loc:"+elemSlot, st, nil)
					// Propagate struct sub-fields for map-of-struct values (NEW-07).
					for _, vl := range valLocs {
						copySubFields(vl, elemSlot, st, nil, memSnap)
					}
					// Propagate map keys into key slot (NEW-03).
					keySlot := JoinFieldPath(loc, "[key]")
					allMemLocs[keySlot] = true
					if isExternalSlot(keySlot) {
						outputSlots[keySlot] = true
					}
					addEdge(valNode(ins.Key), "loc:"+keySlot, st, nil)
					for _, kl := range keyLocs {
						copySubFields(kl, keySlot, st, nil, memSnap)
					}
				}

			case *ssa.Range:
				addEdge(valNode(ins.X), valNode(ins), makeStep(fu.ID, span, "range", "range"), nil)

			case *ssa.Next:
				st := makeStep(fu.ID, span, "range_next", "next")
				if ins.IsString {
					// Tuple (ok, index, rune): propagate string taint to rune (extract 2) (NEW-03).
					addEdge(valNode(ins.Iter), callRetNode(ins, 2), st, nil)
				} else {
					// Map range tuple (ok, key, value): propagate keys to extract 1 and values to extract 2 (NEW-03).
					addEdge(valNode(ins.Iter), callRetNode(ins, 1), st, nil)
					addEdge(valNode(ins.Iter), callRetNode(ins, 2), st, nil)
					for _, loc := range sortedSet(pts[ins.Iter]) {
						keySlot := JoinFieldPath(loc, "[key]")
						elemSlot := JoinFieldPath(loc, "[]")
						if isExternalSlot(loc) {
							allMemLocs[keySlot] = true
							inputSlots[keySlot] = true
							allMemLocs[elemSlot] = true
							inputSlots[elemSlot] = true
						}
						linkWildcardRead(keySlot, callRetNode(ins, 1), st)
						linkWildcardRead(elemSlot, callRetNode(ins, 2), st)
					}
				}

			case *ssa.Slice:
				addEdge(valNode(ins.X), valNode(ins), makeStep(fu.ID, span, "slice", "slice"), nil)

			case *ssa.SliceToArrayPointer:
				addEdge(valNode(ins.X), valNode(ins), makeStep(fu.ID, span, "slice_to_array_ptr", ins.Type().String()), nil)

			case *ssa.Convert:
				addEdge(valNode(ins.X), valNode(ins), makeStep(fu.ID, span, "convert", ins.Type().String()), nil)

			case *ssa.ChangeType:
				addEdge(valNode(ins.X), valNode(ins), makeStep(fu.ID, span, "change_type", ins.Type().String()), nil)

			case *ssa.ChangeInterface:
				addEdge(valNode(ins.X), valNode(ins), makeStep(fu.ID, span, "change_iface", ins.Type().String()), nil)

			case *ssa.MakeInterface:
				addEdge(valNode(ins.X), valNode(ins), makeStep(fu.ID, span, "make_iface", ins.Type().String()), nil)

			case *ssa.TypeAssert:
				st := makeStep(fu.ID, span, "type_assert", ins.AssertedType.String())
				addEdge(valNode(ins.X), valNode(ins), st, nil)
				if ins.CommaOk {
					addEdge(valNode(ins.X), callRetNode(ins, 0), st, nil)
				}

			case *ssa.Extract:
				// Project exact tuple element index (from multi-return call, lookup, typeassert, next).
				if tup, ok := ins.Tuple.(ssa.Value); ok {
					addEdge(callRetNode(tup, ins.Index), valNode(ins), makeStep(fu.ID, span, "extract", fmt.Sprintf("ret:%d", ins.Index)), nil)
				}

			case *ssa.Return:
				memSnap := sortedSet(allMemLocs)
				for j, rv := range ins.Results {
					rslot := fmt.Sprintf("ret:%d", j)
					outputSlots[rslot] = true
					st := makeStep(fu.ID, span, "return", rslot)
					addEdge(valNode(rv), "loc:"+rslot, st, nil)
					// Export sub-fields of returned pointer/struct/slice/map locations.
					for _, loc := range sortedSet(pts[rv]) {
						rRoot, rPath := splitSlotField(loc)
						for _, cand := range memSnap {
							cRoot, cPath := splitSlotField(cand)
							if cRoot != rRoot || cPath == "" {
								continue
							}
							var sub string
							if rPath == "" {
								sub = cPath
							} else if strings.HasPrefix(cPath, rPath+".") {
								sub = strings.TrimPrefix(cPath, rPath+".")
							} else {
								continue
							}
							retField := JoinFieldPath(rslot, sub)
							outputSlots[retField] = true
							addEdge("loc:"+cand, "loc:"+retField, st, nil)
						}
					}
				}

			case *ssa.Call:
				handleCall(lp, fu, ins, ins, pol, summaries, pts, memPts, closureOf, nonClosureFunc, allMemLocs, inputSlots, outputSlots, valNode, callRetNode, addEdge, copySubFields, &retAliases, &origins, &sinks, &out.Diagnostics)

			case *ssa.Defer:
				handleCall(lp, fu, ins, nil, pol, summaries, pts, memPts, closureOf, nonClosureFunc, allMemLocs, inputSlots, outputSlots, valNode, callRetNode, addEdge, copySubFields, &retAliases, &origins, &sinks, &out.Diagnostics)
			}
		}
	}

	// Step 2b: Resolve deferred param -> ret sub-field forwarding and reverse pointer aliasing
	// to a bounded fixed-point using root-indexed lookup (O(fields per root), NEW-08).
	buildMemByRoot := func() map[string][]string {
		byRoot := map[string][]string{}
		for _, cand := range sortedSet(allMemLocs) {
			cRoot, cPath := splitSlotField(cand)
			if cPath != "" {
				byRoot[cRoot] = append(byRoot[cRoot], cand)
			}
		}
		return byRoot
	}
	if len(retAliases) > 0 {
		for iter := 0; iter < 8; iter++ {
			added := false
			byRoot := buildMemByRoot()
			for _, ra := range retAliases {
				for _, sl := range ra.srcLocs {
					sRoot, _ := splitSlotField(sl)
					sCands := byRoot[sRoot]
					for _, rb := range ra.retBases {
						if len(sCands) > 0 && copySubFields(sl, rb, ra.step, ra.allowOnly, sCands) {
							added = true
						}
						if ra.bidirectional {
							rRoot, _ := splitSlotField(rb)
							rCands := byRoot[rRoot]
							if len(rCands) > 0 && copySubFields(rb, sl, ra.step, ra.allowOnly, rCands) {
								added = true
							}
							if !allMemLocs[sl] {
								allMemLocs[sl] = true
								added = true
							}
							if isExternalSlot(sl) {
								outputSlots[sl] = true
							}
							addEdge("loc:"+rb, "loc:"+sl, ra.step, ra.allowOnly)
						}
					}
				}
			}
			if !added {
				break
			}
		}
	}

	// Step 2c: Resolve deferred wildcard reads and *ssa.Field coarse fallbacks against
	// the complete frozen allMemLocs set (eliminates pass-order sensitivity, AUD-07).
	if len(pendingWildcards) > 0 {
		byRoot := buildMemByRoot()
		for _, pw := range pendingWildcards {
			root, fpath := splitSlotField(pw.targetLoc)
			for _, cand := range byRoot[root] {
				_, cPath := splitSlotField(cand)
				if cand != pw.targetLoc && FieldPathsOverlap(fpath, cPath) {
					addEdge("loc:"+cand, pw.dstNode, pw.step, nil)
				}
			}
		}
	}
	for _, pf := range pendingFieldFallbacks {
		if len(pf.locs) == 0 || !anyFieldTracked(pf.locs, allMemLocs) {
			addEdge(pf.srcNode, pf.dstNode, pf.step, nil)
		}
	}

	// Sort adjacency lists deterministically.
	for k, es := range adj {
		sort.Slice(es, func(i, j int) bool {
			if es[i].to != es[j].to {
				return es[i].to < es[j].to
			}
			if es[i].step.Line != es[j].step.Line {
				return es[i].step.Line < es[j].step.Line
			}
			if es[i].step.Kind != es[j].step.Kind {
				return es[i].step.Kind < es[j].step.Kind
			}
			return es[i].step.Detail < es[j].step.Detail
		})
		adj[k] = es
	}

	// Index sinks by nodeID for O(1) lookup during BFS.
	sinksByNode := map[string][]localSink{}
	for _, sk := range sinks {
		sinksByNode[sk.nodeID] = append(sinksByNode[sk.nodeID], sk)
	}

	sortedInputs := sortedSet(inputSlots)
	sortedOutputs := sortedSet(outputSlots)

	// Step 3: Run finite deterministic BFS per category to extract summary relations & findings.
	for _, cat := range categories {
		// 3a. From each origin of category `cat`: find reachable sinks (Findings) and output slots (OriginFacts).
		for _, orig := range origins {
			if orig.category != cat {
				continue
			}
			prevNode, prevStep, reached := bfsLocal(orig.nodeID, cat, adj, consume)
			if reached == nil {
				break
			}
			// Findings to sinks.
			for _, nid := range reached {
				for _, sk := range sinksByNode[nid] {
					if len(sk.accepts) > 0 && !sk.accepts[cat] {
						continue
					}
					w := buildWitness(orig.steps, reconstructSteps(orig.nodeID, nid, prevNode, prevStep), sk.tailStep)
					ruleID := "taintloom/" + cat
					out.Findings = append(out.Findings, SourceFinding{
						ID:       FindingID(ruleID, cat, orig.source, sk.sink),
						RuleID:   ruleID,
						Category: cat,
						Source:   orig.source,
						Sink:     sk.sink,
						Witness:  w,
					})
				}
			}
			// Escaping OriginFacts to output slots (ret:*, param:*#*, global:*).
			for _, outSlot := range sortedOutputs {
				outNode := "loc:" + outSlot
				if _, ok := prevNode[outNode]; !ok {
					continue
				}
				w := buildWitness(orig.steps, reconstructSteps(orig.nodeID, outNode, prevNode, prevStep), nil)
				out.Origins = append(out.Origins, OriginFact{
					Source:     orig.source,
					Category:   cat,
					TargetSlot: outSlot,
					Steps:      w,
				})
			}
		}

		// 3b. From each input slot (param:*, param:*#*, global:*, freevar:*): find reachable
		// output slots (FlowEdges) and sinks (SinkEdges).
		for _, inSlot := range sortedInputs {
			startNode := "loc:" + inSlot
			prevNode, prevStep, reached := bfsLocal(startNode, cat, adj, consume)
			if reached == nil {
				break
			}
			for _, outSlot := range sortedOutputs {
				if outSlot == inSlot {
					continue
				}
				outNode := "loc:" + outSlot
				if _, ok := prevNode[outNode]; !ok {
					continue
				}
				out.Flows = append(out.Flows, FlowEdge{
					Category: cat,
					FromSlot: inSlot,
					ToSlot:   outSlot,
				})
			}
			for _, nid := range reached {
				for _, sk := range sinksByNode[nid] {
					if len(sk.accepts) > 0 && !sk.accepts[cat] {
						continue
					}
					steps := buildWitness(nil, reconstructSteps(startNode, nid, prevNode, prevStep), sk.tailStep)
					out.Sinks = append(out.Sinks, SinkEdge{
						Category: cat,
						FromSlot: inSlot,
						Sink:     sk.sink,
						Steps:    steps,
					})
				}
			}
		}
	}

	out.Canonicalize()
	return out
}

func handleCall(
	lp *frontend.LoweredProgram,
	fu *frontend.FuncUnit,
	call ssa.CallInstruction,
	callVal ssa.Value, // nil for *ssa.Defer
	pol policy.Policy,
	summaries map[string]*FuncSummary,
	pts map[ssa.Value]map[string]bool,
	memPts map[string]map[string]bool,
	closureOf map[ssa.Value][]*ssa.MakeClosure,
	nonClosureFunc map[ssa.Value]bool,
	allMemLocs map[string]bool,
	inputSlots map[string]bool,
	outputSlots map[string]bool,
	valNode func(ssa.Value) string,
	callRetNode func(ssa.Value, int) string,
	addEdge func(from, to string, step WitnessStep, blocked map[string]bool),
	copySubFields func(srcLoc, dstBase string, st WitnessStep, allowOnly map[string]bool, memSnap []string) bool,
	retAliases *[]retAliasLink,
	origins *[]localOrigin,
	sinks *[]localSink,
	diags *[]frontend.Diagnostic,
) {
	cc := call.Common()
	span := lp.SpanForPos(call.Pos())

	// Handle Go builtins (append, copy, min, max, complex, real, imag, ssa:wrapnilchk, recover, etc.).
	if bi, ok := cc.Value.(*ssa.Builtin); ok {
		if bi.Name() == "recover" {
			*diags = append(*diags, frontend.Diagnostic{
				Code:     "unsupported:recover",
				Message:  "builtin recover() panic-value transfer is outside supported v1 subset",
				Function: fu.ID,
				File:     span.File,
				Line:     span.Line,
				Col:      span.Col,
			})
			return
		}
		handleBuiltin(fu.ID, bi.Name(), cc, callVal, span, pts, allMemLocs, outputSlots, valNode, addEdge, copySubFields)
		return
	}

	// Build unified call return mapping: single-return calls bind directly to valNode(callVal);
	// multi-return tuple calls bind to callRetNode(callVal, j).
	sig := cc.Signature()
	resCount := 0
	if sig != nil && sig.Results() != nil {
		resCount = sig.Results().Len()
	}
	retNodeFor := func(j int) string {
		if callVal == nil || j < 0 || j >= resCount {
			return ""
		}
		if resCount == 1 {
			return valNode(callVal)
		}
		return callRetNode(callVal, j)
	}

	// Helper to fetch actual caller argument SSA value for slot index (-1 = receiver, 0..N = args).
	// Note: for non-invoke static method calls (e.g. (*T).M(recv, arg0)), ssa puts the receiver
	// at cc.Args[0]! For invoke calls (iface.M(arg0)), cc.Value is the receiver and cc.Args[0] is arg0!
	hasRecv := false
	paramCount := 0
	variadic := false
	if sig != nil {
		hasRecv = sig.Recv() != nil || cc.IsInvoke()
		paramCount = sig.Params().Len()
		variadic = sig.Variadic()
	}
	argValFor := func(slot int) ssa.Value {
		if cc.IsInvoke() {
			if slot == -1 {
				return cc.Value
			}
			if slot >= 0 && slot < len(cc.Args) {
				return cc.Args[slot]
			}
			return nil
		}
		// Static method call: receiver is cc.Args[0], formal param 0 is cc.Args[1].
		if hasRecv {
			if slot == -1 {
				if len(cc.Args) > 0 {
					return cc.Args[0]
				}
				return nil
			}
			idx := slot + 1
			if idx >= 0 && idx < len(cc.Args) {
				return cc.Args[idx]
			}
			return nil
		}
		if slot >= 0 && slot < len(cc.Args) {
			return cc.Args[slot]
		}
		return nil
	}
	allArgVals := func() []ssa.Value {
		var vs []ssa.Value
		if cc.IsInvoke() && cc.Value != nil {
			vs = append(vs, cc.Value)
		}
		vs = append(vs, cc.Args...)
		return vs
	}
	propagateConservative := func(detail string) {
		st := makeStep(fu.ID, span, "unknown_prop", detail)
		for _, av := range allArgVals() {
			for j := 0; j < resCount; j++ {
				addEdge(valNode(av), retNodeFor(j), st, nil)
			}
			// If arg is a variadic slice or map, also connect its element/key slots!
			for _, loc := range sortedSet(pts[av]) {
				elem := JoinFieldPath(loc, "[]")
				keySlot := JoinFieldPath(loc, "[key]")
				for j := 0; j < resCount; j++ {
					addEdge("loc:"+elem, retNodeFor(j), st, nil)
					if allMemLocs[keySlot] {
						addEdge("loc:"+keySlot, retNodeFor(j), st, nil)
					}
				}
			}
		}
	}

	// Resolve callee targets (supporting multi-valued closure Phis + RTA fallback, NEW-05).
	type callTarget struct {
		id string
		mc *ssa.MakeClosure
	}
	var targets []callTarget
	matchedClosures := closureOf[cc.Value]
	hasNonClosure := nonClosureFunc[cc.Value]
	if sc := cc.StaticCallee(); sc != nil {
		// Ignore Go's synthetic calls to external (stdlib/third-party) package initializers
		// (e.g. fmt.init called inside pkg.init), while keeping in-module package init calls.
		if fu.Fn.Synthetic != "" && sc.Name() == "init" {
			cid := frontend.CanonicalSSAFunc(sc)
			if _, inMod := lp.Funcs[cid]; !inMod {
				return
			}
		}
		cid := frontend.CanonicalSSAFunc(sc)
		if len(matchedClosures) > 0 {
			for _, mc := range matchedClosures {
				targets = append(targets, callTarget{id: cid, mc: mc})
			}
		} else {
			targets = []callTarget{{id: cid}}
		}
	} else if len(matchedClosures) > 0 && !hasNonClosure {
		for _, mc := range matchedClosures {
			if cf, ok := mc.Fn.(*ssa.Function); ok {
				targets = append(targets, callTarget{id: frontend.CanonicalSSAFunc(cf), mc: mc})
			}
		}
	} else {
		// Interface invoke or indirect function variable call (or Phi merging closure + non-closure): use RTA targets.
		rtaTargets := lp.DynamicTargets[call]
		if len(rtaTargets) == 0 || len(rtaTargets) > frontend.MaxDynamicTargets {
			*diags = append(*diags, frontend.Diagnostic{
				Code:     "unsupported:dynamic_call",
				Message:  fmt.Sprintf("dynamic/interface call has %d resolved targets (unbounded or empty)", len(rtaTargets)),
				Function: fu.ID,
				File:     span.File,
				Line:     span.Line,
				Col:      span.Col,
			})
			propagateConservative(cc.Description())
			return
		}
		closuresByID := map[string][]*ssa.MakeClosure{}
		for _, mc := range matchedClosures {
			if cf, ok := mc.Fn.(*ssa.Function); ok {
				cid := frontend.CanonicalSSAFunc(cf)
				closuresByID[cid] = append(closuresByID[cid], mc)
			}
		}
		for _, tid := range rtaTargets {
			if mcs := closuresByID[tid]; len(mcs) > 0 {
				for _, mc := range mcs {
					targets = append(targets, callTarget{id: tid, mc: mc})
				}
			} else {
				targets = append(targets, callTarget{id: tid})
			}
		}
	}

	type edgePair struct {
		from string
		to   string
	}

	for _, ct := range targets {
		target := ct.id
		// 1. Check operator policy models by exact canonical symbol (AC-017).
		models := pol.Match(target)
		hasSource := false
		overriddenBySanitizerOrPropagator := false
		sanitizedEdges := map[edgePair]map[string]bool{}
		var sanitizerStep WitnessStep
		type propRec struct {
			av ssa.Value
			rn string
		}
		var propRecs []propRec
		var propStep WitnessStep

		if len(models) > 0 {
			for _, m := range models {
				if err := policy.ValidateSignature(m, hasRecv, paramCount, resCount, variadic); err != nil {
					// API_SPEC.md: signature mismatch makes INCOMPLETE and MUST NOT sanitize.
					*diags = append(*diags, frontend.Diagnostic{
						Code:     "model_signature_mismatch:" + target,
						Message:  err.Error(),
						Function: fu.ID,
						File:     span.File,
						Line:     span.Line,
						Col:      span.Col,
					})
					propagateConservative(target)
					continue
				}
				switch m.Kind {
				case "source":
					// NEW-11: source model injects origins, but does NOT suppress body
					// summary instantiation for in-module functions.
					hasSource = true
					ep := Endpoint{
						Symbol:     target,
						Function:   fu.ID,
						File:       span.File,
						Line:       span.Line,
						Col:        span.Col,
						ByteOffset: span.ByteOffset,
					}
					step := makeStep(fu.ID, span, "source", target)
					for _, cat := range m.Categories {
						for _, ridx := range m.Results {
							if rn := retNodeFor(ridx); rn != "" {
								*origins = append(*origins, localOrigin{
									nodeID:   rn,
									category: cat,
									source:   ep,
									steps:    []WitnessStep{step},
								})
							}
						}
						for _, aidx := range m.Args {
							if av := argValFor(aidx); av != nil {
								for _, loc := range sortedSet(pts[av]) {
									*origins = append(*origins, localOrigin{
										nodeID:   "loc:" + loc,
										category: cat,
										source:   ep,
										steps:    []WitnessStep{step},
									})
								}
							}
						}
					}

				case "sink":
					ep := Endpoint{
						Symbol:     target,
						Function:   fu.ID,
						File:       span.File,
						Line:       span.Line,
						Col:        span.Col,
						ByteOffset: span.ByteOffset,
					}
					accepts := map[string]bool{}
					for _, c := range m.Categories {
						accepts[c] = true
					}
					step := makeStep(fu.ID, span, "sink", target)
					for _, aidx := range m.Args {
						for _, av := range resolveModelArgVals(aidx, hasRecv, paramCount, variadic, cc, argValFor) {
							if av == nil {
								continue
							}
							*sinks = append(*sinks, localSink{
								nodeID:   valNode(av),
								accepts:  accepts,
								sink:     ep,
								tailStep: []WitnessStep{step},
							})
							// If variadic slice or map arg passed to sink (e.g. log.Printf(fmt, args...)),
							// also observe elements and keys of that container.
							for _, loc := range sortedSet(pts[av]) {
								elem := JoinFieldPath(loc, "[]")
								if allMemLocs[elem] {
									*sinks = append(*sinks, localSink{
										nodeID:   "loc:" + elem,
										accepts:  accepts,
										sink:     ep,
										tailStep: []WitnessStep{step},
									})
								}
								kslot := JoinFieldPath(loc, "[key]")
								if allMemLocs[kslot] {
									*sinks = append(*sinks, localSink{
										nodeID:   "loc:" + kslot,
										accepts:  accepts,
										sink:     ep,
										tailStep: []WitnessStep{step},
									})
								}
							}
						}
					}

				case "sanitizer":
					// AUD-05: merge/union cleaned categories across multiple sanitizer models
					// on the same (arg, result) pair so category sanitizers never cancel each other.
					overriddenBySanitizerOrPropagator = true
					sanitizerStep = makeStep(fu.ID, span, "sanitize", target)
					for _, aidx := range m.Args {
						for _, av := range resolveModelArgVals(aidx, hasRecv, paramCount, variadic, cc, argValFor) {
							if av == nil {
								continue
							}
							for _, ridx := range m.Results {
								if rn := retNodeFor(ridx); rn != "" {
									pair := edgePair{from: valNode(av), to: rn}
									if sanitizedEdges[pair] == nil {
										sanitizedEdges[pair] = map[string]bool{}
									}
									for _, c := range m.Categories {
										sanitizedEdges[pair][c] = true
									}
								}
							}
						}
					}

				case "propagator":
					overriddenBySanitizerOrPropagator = true
					propStep = makeStep(fu.ID, span, "propagator", target)
					for _, aidx := range m.Args {
						for _, av := range resolveModelArgVals(aidx, hasRecv, paramCount, variadic, cc, argValFor) {
							if av == nil {
								continue
							}
							for _, ridx := range m.Results {
								if rn := retNodeFor(ridx); rn != "" {
									propRecs = append(propRecs, propRec{av: av, rn: rn})
								}
							}
						}
					}
				}
			}

			// Emit merged sanitizer edges deterministically (AUD-05).
			if len(sanitizedEdges) > 0 {
				pairs := make([]edgePair, 0, len(sanitizedEdges))
				for p := range sanitizedEdges {
					pairs = append(pairs, p)
				}
				sort.Slice(pairs, func(i, j int) bool {
					if pairs[i].from != pairs[j].from {
						return pairs[i].from < pairs[j].from
					}
					return pairs[i].to < pairs[j].to
				})
				for _, p := range pairs {
					addEdge(p.from, p.to, sanitizerStep, sanitizedEdges[p])
				}
			}
			// Emit propagator edges only for (from, to) pairs not overridden by a sanitizer.
			for _, pr := range propRecs {
				pair := edgePair{from: valNode(pr.av), to: pr.rn}
				if sanitizedEdges[pair] == nil {
					addEdge(pair.from, pair.to, propStep, nil)
				}
				for _, loc := range sortedSet(pts[pr.av]) {
					elem := JoinFieldPath(loc, "[]")
					if allMemLocs[elem] {
						addEdge("loc:"+elem, pr.rn, propStep, sanitizedEdges[pair])
					}
					kslot := JoinFieldPath(loc, "[key]")
					if allMemLocs[kslot] {
						addEdge("loc:"+kslot, pr.rn, propStep, sanitizedEdges[pair])
					}
				}
			}
		}

		if overriddenBySanitizerOrPropagator {
			continue
		}

		// 2. Instantiate in-module callee summary (interprocedural composition without
		// cross-return confusion, AC-010/AC-011).
		if calleeSum, inMod := summaries[target]; inMod && calleeSum != nil {
			instantiateSummary(fu.ID, target, span, calleeSum, ct.mc, callVal, sig, resCount, argValFor, retNodeFor, pts, memPts, allMemLocs, inputSlots, outputSlots, valNode, addEdge, retAliases, origins, sinks, diags)
			continue
		}

		// 3. Unmodelled external call (outside module and not in policy):
		if len(models) > 0 {
			// Sink-only modelled external call (like log.Printf): propagate args->results
			// conservatively if any result exists; external source models already emitted origins.
			if !hasSource && resCount > 0 {
				propagateConservative(target)
			}
			continue
		}
		// Genuinely unmodelled external call -> explicit INCOMPLETE diagnostic + conservative propagation.
		*diags = append(*diags, frontend.Diagnostic{
			Code:     "unsupported:unknown_call",
			Message:  "unmodelled external function call: " + target,
			Function: fu.ID,
			File:     span.File,
			Line:     span.Line,
			Col:      span.Col,
		})
		propagateConservative(target)
	}
}

func resolveModelArgVals(
	aidx int,
	hasRecv bool,
	paramCount int,
	variadic bool,
	cc *ssa.CallCommon,
	argValFor func(int) ssa.Value,
) []ssa.Value {
	if !variadic || aidx < paramCount-1 {
		if v := argValFor(aidx); v != nil {
			return []ssa.Value{v}
		}
		return nil
	}
	// Variadic parameter is the last formal arg (a slice in SSA).
	if v := argValFor(paramCount - 1); v != nil {
		return []ssa.Value{v}
	}
	return nil
}

func instantiateSummary(
	callerID, calleeID string,
	callSpan frontend.Span,
	sum *FuncSummary,
	mc *ssa.MakeClosure,
	callVal ssa.Value,
	sig *types.Signature,
	resCount int,
	argValFor func(int) ssa.Value,
	retNodeFor func(int) string,
	pts map[ssa.Value]map[string]bool,
	memPts map[string]map[string]bool,
	allMemLocs map[string]bool,
	inputSlots map[string]bool,
	outputSlots map[string]bool,
	valNode func(ssa.Value) string,
	addEdge func(from, to string, step WitnessStep, blocked map[string]bool),
	retAliases *[]retAliasLink,
	origins *[]localOrigin,
	sinks *[]localSink,
	diags *[]frontend.Diagnostic,
) {
	// resolveFieldOnLoc resolves fpath (possibly containing symbolic pointer-deref "^"
	// at any segment position, AUD-04 / NEW-06) relative to baseLoc in the caller's points-to graph.
	var resolveFieldOnLoc func(baseLoc, fpath string, isOutput bool, depth int) []string
	resolveFieldOnLoc = func(baseLoc, fpath string, isOutput bool, depth int) []string {
		if depth > 6 {
			return nil
		}
		if fpath == "" {
			allMemLocs[baseLoc] = true
			if isExternalSlot(baseLoc) {
				if isOutput {
					outputSlots[baseLoc] = true
				} else {
					inputSlots[baseLoc] = true
				}
			}
			return []string{"loc:" + baseLoc}
		}
		segs := strings.Split(fpath, ".")
		derefIdx := -1
		for i, sg := range segs {
			if sg == "^" {
				derefIdx = i
				break
			}
		}
		if derefIdx >= 0 {
			prefix := strings.Join(segs[:derefIdx], ".")
			rest := strings.Join(segs[derefIdx+1:], ".")
			curLoc := baseLoc
			if prefix != "" {
				curLoc = JoinFieldPath(baseLoc, prefix)
			}
			if derefs := sortedSet(memPts[curLoc]); len(derefs) > 0 {
				var out []string
				for _, dl := range derefs {
					out = append(out, resolveFieldOnLoc(dl, rest, isOutput, depth+1)...)
				}
				return out
			}
			// No local points-to target for curLoc: preserve symbolic deref "^".
			derefLoc := JoinFieldPath(curLoc, "^")
			return resolveFieldOnLoc(derefLoc, rest, isOutput, depth+1)
		}
		mSlot := JoinFieldPath(baseLoc, fpath)
		allMemLocs[mSlot] = true
		if isExternalSlot(mSlot) {
			if isOutput {
				outputSlots[mSlot] = true
			} else {
				inputSlots[mSlot] = true
			}
		}
		return []string{"loc:" + mSlot}
	}

	mapValueSlot := func(v ssa.Value, fpath string, isOutput bool) []string {
		if v == nil {
			return nil
		}
		locs := sortedSet(pts[v])
		if fpath == "" {
			if isOutput {
				if len(locs) > 0 {
					var mapped []string
					for _, loc := range locs {
						mapped = append(mapped, resolveFieldOnLoc(loc, "", true, 0)...)
					}
					return mapped
				}
				return []string{valNode(v)}
			}
			// Input read of bare slot: include both SSA value and pointed-to cell(s)
			// so pointer parameters (&s) and captured closure cells flow cleanly.
			mapped := []string{valNode(v)}
			for _, loc := range locs {
				mapped = append(mapped, resolveFieldOnLoc(loc, "", false, 0)...)
			}
			return mapped
		}
		var mapped []string
		for _, loc := range locs {
			mapped = append(mapped, resolveFieldOnLoc(loc, fpath, isOutput, 0)...)
		}
		return mapped
	}

	reportedClosureCapture := false
	// Map a callee slot ("param:0", "param:0#Field", "ret:0", "ret:0#Field", "global:...", "freevar:i")
	// to caller graph node(s).
	mapSlot := func(slot string, isOutput bool) []string {
		root, fpath := splitSlotField(slot)
		switch {
		case strings.HasPrefix(root, "global:"):
			allMemLocs[slot] = true
			if isOutput {
				outputSlots[slot] = true
			} else {
				inputSlots[slot] = true
			}
			return []string{"loc:" + slot}

		case strings.HasPrefix(root, "param:"):
			var pidx int
			if _, err := fmt.Sscanf(root, "param:%d", &pidx); err != nil {
				return nil
			}
			return mapValueSlot(argValFor(pidx), fpath, isOutput)

		case strings.HasPrefix(root, "freevar:"):
			if mc == nil {
				// AUD-04: fail-closed when calling a closure with captured free variables
				// whose MakeClosure binding site is outside the caller function.
				if !reportedClosureCapture {
					reportedClosureCapture = true
					*diags = append(*diags, frontend.Diagnostic{
						Code:     "unsupported:closure_capture",
						Message:  "indirect call to closure with captured free variables outside defining function: " + calleeID,
						Function: callerID,
						File:     callSpan.File,
						Line:     callSpan.Line,
						Col:      callSpan.Col,
					})
				}
				return nil
			}
			var fidx int
			if _, err := fmt.Sscanf(root, "freevar:%d", &fidx); err != nil || fidx < 0 || fidx >= len(mc.Bindings) {
				return nil
			}
			return mapValueSlot(mc.Bindings[fidx], fpath, isOutput)

		case strings.HasPrefix(root, "ret:"):
			var ridx int
			if _, err := fmt.Sscanf(root, "ret:%d", &ridx); err != nil {
				return nil
			}
			rn := retNodeFor(ridx)
			if rn == "" {
				return nil
			}
			if fpath == "" {
				return []string{rn}
			}
			// Return value field: map onto call result allocation-site pts if present.
			// For multi-return calls (F-002), qualify callalloc root with @ridx so
			// separate returned structs do not conflate fields.
			var mapped []string
			if callVal != nil {
				for _, loc := range sortedSet(pts[callVal]) {
					baseLoc := loc
					if resCount > 1 {
						baseLoc = fmt.Sprintf("%s@%d", loc, ridx)
					}
					mSlot := JoinFieldPath(baseLoc, fpath)
					allMemLocs[mSlot] = true
					mapped = append(mapped, "loc:"+mSlot)
				}
			}
			if len(mapped) == 0 {
				mapped = append(mapped, rn)
			}
			return mapped
		}
		return nil
	}

	callStep := makeStep(callerID, callSpan, "call", calleeID)

	// 1. Instantiate callee Origins into caller.
	for _, orig := range sum.Origins {
		dsts := mapSlot(orig.TargetSlot, true)
		steps := buildWitness(orig.Steps, []WitnessStep{callStep}, nil)
		for _, dn := range dsts {
			*origins = append(*origins, localOrigin{
				nodeID:   dn,
				category: orig.Category,
				source:   orig.Source,
				steps:    steps,
			})
		}
	}

	// 2. Instantiate callee Flows (category-specific edges!) into caller.
	for _, fl := range sum.Flows {
		srcs := mapSlot(fl.FromSlot, false)
		dsts := mapSlot(fl.ToSlot, true)
		allowOnly := map[string]bool{"__allow_only__": true, fl.Category: true}
		for _, sn := range srcs {
			for _, dn := range dsts {
				addEdge(sn, dn, callStep, allowOnly)
			}
		}
		// NEW-08: Record generalized param -> ret sub-field forwarding (both bare identity
		// returns fPath=="" and nested struct-pointer getters fPath!="") plus reverse aliasing
		// for pointer/slice/map-typed return values, resolved after the instruction pass.
		fRoot, fPath := splitSlotField(fl.FromSlot)
		tRoot, tPath := splitSlotField(fl.ToSlot)
		if strings.HasPrefix(fRoot, "param:") && strings.HasPrefix(tRoot, "ret:") && callVal != nil {
			var pidx, ridx int
			if _, e1 := fmt.Sscanf(fRoot, "param:%d", &pidx); e1 == nil {
				if _, e2 := fmt.Sscanf(tRoot, "ret:%d", &ridx); e2 == nil {
					resType := callResultType(sig, ridx)
					if resType != nil && !isCompositeOrRefType(resType) {
						continue
					}
					if av := argValFor(pidx); av != nil {
						srcLocSet := map[string]bool{}
						if fPath == "" {
							for _, aloc := range sortedSet(pts[av]) {
								srcLocSet[aloc] = true
							}
						} else {
							for _, sn := range srcs {
								if strings.HasPrefix(sn, "loc:") {
									sl := strings.TrimPrefix(sn, "loc:")
									srcLocSet[sl] = true
									// If getter returned a pointer stored in field sl (e.g. o.In),
									// also link the pointed-to target locations in memPts[sl]!
									for _, dl := range sortedSet(memPts[sl]) {
										srcLocSet[dl] = true
									}
								}
							}
						}
						var retBases []string
						for _, rloc := range sortedSet(pts[callVal]) {
							baseRet := rloc
							if resCount > 1 {
								baseRet = fmt.Sprintf("%s@%d", rloc, ridx)
							}
							if tPath != "" {
								baseRet = JoinFieldPath(baseRet, tPath)
							}
							retBases = append(retBases, baseRet)
						}
						if len(srcLocSet) > 0 && len(retBases) > 0 {
							bidir := isAliasableRefType(callResultType(sig, ridx))
							*retAliases = append(*retAliases, retAliasLink{
								srcLocs:       sortedSet(srcLocSet),
								retBases:      retBases,
								step:          callStep,
								allowOnly:     allowOnly,
								bidirectional: bidir,
							})
						}
					}
				}
			}
		}
	}

	// 3. Instantiate callee Sinks into caller.
	for _, sk := range sum.Sinks {
		srcs := mapSlot(sk.FromSlot, false)
		tail := buildWitness([]WitnessStep{callStep}, sk.Steps, nil)
		for _, sn := range srcs {
			*sinks = append(*sinks, localSink{
				nodeID:   sn,
				accepts:  map[string]bool{sk.Category: true},
				sink:     sk.Sink,
				tailStep: tail,
			})
		}
	}
}

func handleBuiltin(
	funcID, name string,
	cc *ssa.CallCommon,
	callVal ssa.Value,
	span frontend.Span,
	pts map[ssa.Value]map[string]bool,
	allMemLocs map[string]bool,
	outputSlots map[string]bool,
	valNode func(ssa.Value) string,
	addEdge func(from, to string, step WitnessStep, blocked map[string]bool),
	copySubFields func(srcLoc, dstBase string, st WitnessStep, allowOnly map[string]bool, memSnap []string) bool,
) {
	switch name {
	case "ssa:wrapnilchk":
		// NEW-06: promoted method nil-check wrapper returns its first argument unchanged.
		if callVal == nil || len(cc.Args) == 0 {
			return
		}
		addEdge(valNode(cc.Args[0]), valNode(callVal), makeStep(funcID, span, "builtin", "wrapnilchk"), nil)

	case "min", "max", "complex", "real", "imag":
		// NEW-04: Go 1.21+ ordered min/max and complex-number builtins propagate all args to result.
		if callVal == nil {
			return
		}
		st := makeStep(funcID, span, "builtin", name)
		dst := valNode(callVal)
		for _, arg := range cc.Args {
			addEdge(valNode(arg), dst, st, nil)
		}

	case "append":
		if callVal == nil || len(cc.Args) < 2 {
			return
		}
		st := makeStep(funcID, span, "builtin", "append")
		dst := valNode(callVal)
		addEdge(valNode(cc.Args[0]), dst, st, nil)
		addEdge(valNode(cc.Args[1]), dst, st, nil)
		srcLocs := sortedSet(pts[cc.Args[1]])
		memSnap := sortedSet(allMemLocs)
		// Connect appended slice/element to backing slice element locations (incl. struct sub-fields).
		for _, loc := range sortedSet(pts[callVal]) {
			elem := JoinFieldPath(loc, "[]")
			allMemLocs[elem] = true
			if isExternalSlot(elem) {
				outputSlots[elem] = true
			}
			addEdge(valNode(cc.Args[1]), "loc:"+elem, st, nil)
			for _, srcLoc := range srcLocs {
				selem := JoinFieldPath(srcLoc, "[]")
				addEdge("loc:"+selem, "loc:"+elem, st, nil)
				copySubFields(selem, elem, st, nil, memSnap)
			}
		}
		for _, loc := range sortedSet(pts[cc.Args[0]]) {
			elem := JoinFieldPath(loc, "[]")
			allMemLocs[elem] = true
			if isExternalSlot(elem) {
				outputSlots[elem] = true
			}
			addEdge(valNode(cc.Args[1]), "loc:"+elem, st, nil)
			for _, srcLoc := range srcLocs {
				selem := JoinFieldPath(srcLoc, "[]")
				addEdge("loc:"+selem, "loc:"+elem, st, nil)
				copySubFields(selem, elem, st, nil, memSnap)
			}
		}
	case "copy":
		if len(cc.Args) < 2 {
			return
		}
		st := makeStep(funcID, span, "builtin", "copy")
		srcLocs := sortedSet(pts[cc.Args[1]])
		memSnap := sortedSet(allMemLocs)
		for _, dloc := range sortedSet(pts[cc.Args[0]]) {
			delem := JoinFieldPath(dloc, "[]")
			allMemLocs[delem] = true
			if isExternalSlot(delem) {
				outputSlots[delem] = true
			}
			addEdge(valNode(cc.Args[1]), "loc:"+delem, st, nil)
			for _, sloc := range srcLocs {
				selem := JoinFieldPath(sloc, "[]")
				addEdge("loc:"+selem, "loc:"+delem, st, nil)
				// NEW-07: propagate struct sub-fields across copy(dst, src).
				copySubFields(selem, delem, st, nil, memSnap)
			}
		}
	}
}

func computeLocalPointsTo(fn *ssa.Function) (map[ssa.Value]map[string]bool, map[string]map[string]bool, map[ssa.Value][]*ssa.MakeClosure, map[ssa.Value]bool) {
	pts := map[ssa.Value]map[string]bool{}
	memPts := map[string]map[string]bool{} // points-to stored inside heap/stack slots
	closureSet := map[ssa.Value]map[*ssa.MakeClosure]bool{}
	memClosures := map[string]map[*ssa.MakeClosure]bool{}
	nonClosureFunc := map[ssa.Value]bool{}
	memNonClosureFunc := map[string]bool{}

	addPt := func(v ssa.Value, loc string) bool {
		if v == nil || loc == "" {
			return false
		}
		if pts[v] == nil {
			pts[v] = map[string]bool{}
		}
		if pts[v][loc] {
			return false
		}
		pts[v][loc] = true
		return true
	}
	copyPts := func(dst, src ssa.Value) bool {
		changed := false
		for loc := range pts[src] {
			if addPt(dst, loc) {
				changed = true
			}
		}
		return changed
	}
	addClosure := func(v ssa.Value, mc *ssa.MakeClosure) bool {
		if v == nil || mc == nil {
			return false
		}
		if closureSet[v] == nil {
			closureSet[v] = map[*ssa.MakeClosure]bool{}
		}
		if closureSet[v][mc] {
			return false
		}
		closureSet[v][mc] = true
		return true
	}
	addNonClosure := func(v ssa.Value) bool {
		if v == nil || nonClosureFunc[v] {
			return false
		}
		nonClosureFunc[v] = true
		return true
	}

	hasRecv := fn.Signature != nil && fn.Signature.Recv() != nil
	for i, p := range fn.Params {
		addPt(p, paramSlot(hasRecv, i))
		if isFuncType(p.Type()) {
			addNonClosure(p)
		}
	}
	for i, fv := range fn.FreeVars {
		addPt(fv, fmt.Sprintf("freevar:%d", i))
		if isFuncType(fv.Type()) {
			addNonClosure(fv)
		}
	}

	// Seed allocation sites deterministically.
	allocIdx := 0
	for _, blk := range fn.Blocks {
		for _, instr := range blk.Instrs {
			switch ins := instr.(type) {
			case *ssa.Alloc:
				addPt(ins, fmt.Sprintf("alloc:%d", allocIdx))
				allocIdx++
			case *ssa.MakeSlice:
				addPt(ins, fmt.Sprintf("alloc:%d", allocIdx))
				allocIdx++
			case *ssa.MakeMap:
				addPt(ins, fmt.Sprintf("alloc:%d", allocIdx))
				allocIdx++
			case *ssa.Call:
				if bi, isBuiltin := ins.Common().Value.(*ssa.Builtin); !isBuiltin {
					addPt(ins, fmt.Sprintf("callalloc:%d", allocIdx))
					allocIdx++
					if isFuncType(ins.Type()) {
						addNonClosure(ins)
					}
				} else if bi.Name() == "append" {
					addPt(ins, fmt.Sprintf("alloc:%d", allocIdx))
					allocIdx++
				}
			case *ssa.MakeClosure:
				addClosure(ins, ins)
			}
		}
	}

	// Local points-to & closure-set fixed-point (bounded iterations).
	for iter := 0; iter < 16; iter++ {
		changed := false
		for _, blk := range fn.Blocks {
			for _, instr := range blk.Instrs {
				for _, opPtr := range instr.Operands(nil) {
					if opPtr != nil && *opPtr != nil {
						switch ov := (*opPtr).(type) {
						case *ssa.Global:
							if addPt(ov, globalSlotName(ov)) {
								changed = true
							}
						case *ssa.Function:
							if addNonClosure(ov) {
								changed = true
							}
						}
					}
				}
				switch ins := instr.(type) {
				case *ssa.FieldAddr:
					fname := structFieldName(ins.X.Type(), ins.Field)
					for loc := range pts[ins.X] {
						if addPt(ins, JoinFieldPath(loc, fname)) {
							changed = true
						}
						// If a struct value (e.g. pass-by-value param r Req) was stored
						// into loc (*t0 = r), propagate field paths onto the source root too.
						for vloc := range memPts[loc] {
							if addPt(ins, JoinFieldPath(vloc, fname)) {
								changed = true
							}
						}
					}
				case *ssa.IndexAddr:
					for loc := range pts[ins.X] {
						if addPt(ins, JoinFieldPath(loc, "[]")) {
							changed = true
						}
					}
				case *ssa.Field:
					if isFuncType(ins.Type()) && addNonClosure(ins) {
						changed = true
					}
				case *ssa.Range:
					if copyPts(ins, ins.X) {
						changed = true
					}
				case *ssa.Slice:
					if copyPts(ins, ins.X) {
						changed = true
					}
				case *ssa.SliceToArrayPointer:
					if copyPts(ins, ins.X) {
						changed = true
					}
				case *ssa.Convert:
					if copyPts(ins, ins.X) {
						changed = true
					}
				case *ssa.ChangeType:
					if copyPts(ins, ins.X) {
						changed = true
					}
					if isFuncType(ins.Type()) {
						for mc := range closureSet[ins.X] {
							if addClosure(ins, mc) {
								changed = true
							}
						}
						if nonClosureFunc[ins.X] && addNonClosure(ins) {
							changed = true
						}
					}
				case *ssa.ChangeInterface:
					if copyPts(ins, ins.X) {
						changed = true
					}
				case *ssa.MakeInterface:
					if copyPts(ins, ins.X) {
						changed = true
					}
				case *ssa.TypeAssert:
					if copyPts(ins, ins.X) {
						changed = true
					}
					if isFuncType(ins.Type()) && addNonClosure(ins) {
						changed = true
					}
				case *ssa.Phi:
					for _, e := range ins.Edges {
						if copyPts(ins, e) {
							changed = true
						}
						// NEW-05: accumulate ALL closures across Phi edges and detect non-closure merges.
						for mc := range closureSet[e] {
							if addClosure(ins, mc) {
								changed = true
							}
						}
						if nonClosureFunc[e] && addNonClosure(ins) {
							changed = true
						}
					}
				case *ssa.Store:
					for addrLoc := range pts[ins.Addr] {
						if memPts[addrLoc] == nil {
							memPts[addrLoc] = map[string]bool{}
						}
						for valLoc := range pts[ins.Val] {
							if !memPts[addrLoc][valLoc] {
								memPts[addrLoc][valLoc] = true
								changed = true
							}
						}
						for mc := range closureSet[ins.Val] {
							if memClosures[addrLoc] == nil {
								memClosures[addrLoc] = map[*ssa.MakeClosure]bool{}
							}
							if !memClosures[addrLoc][mc] {
								memClosures[addrLoc][mc] = true
								changed = true
							}
						}
						if nonClosureFunc[ins.Val] && !memNonClosureFunc[addrLoc] {
							memNonClosureFunc[addrLoc] = true
							changed = true
						}
					}
				case *ssa.MapUpdate:
					for mloc := range pts[ins.Map] {
						elem := JoinFieldPath(mloc, "[]")
						if memPts[elem] == nil {
							memPts[elem] = map[string]bool{}
						}
						for valLoc := range pts[ins.Value] {
							if !memPts[elem][valLoc] {
								memPts[elem][valLoc] = true
								changed = true
							}
						}
						keySlot := JoinFieldPath(mloc, "[key]")
						if memPts[keySlot] == nil {
							memPts[keySlot] = map[string]bool{}
						}
						for keyLoc := range pts[ins.Key] {
							if !memPts[keySlot][keyLoc] {
								memPts[keySlot][keyLoc] = true
								changed = true
							}
						}
					}
				case *ssa.Lookup:
					valType := ins.Type()
					if ins.CommaOk {
						if tup, ok := ins.Type().(*types.Tuple); ok && tup.Len() > 0 {
							valType = tup.At(0).Type()
						}
					}
					for mloc := range pts[ins.X] {
						elem := JoinFieldPath(mloc, "[]")
						for valLoc := range memPts[elem] {
							if addPt(ins, valLoc) {
								changed = true
							}
						}
						if (len(memPts[elem]) == 0 && isCompositeOrRefType(valType)) || isStructType(valType) {
							if addPt(ins, elem) {
								changed = true
							}
						}
					}
					if isFuncType(valType) && addNonClosure(ins) {
						changed = true
					}
				case *ssa.Index:
					for xloc := range pts[ins.X] {
						elem := JoinFieldPath(xloc, "[]")
						for valLoc := range memPts[elem] {
							if addPt(ins, valLoc) {
								changed = true
							}
						}
						if (len(memPts[elem]) == 0 && isCompositeOrRefType(ins.Type())) || isStructType(ins.Type()) {
							if addPt(ins, elem) {
								changed = true
							}
						}
					}
					if isFuncType(ins.Type()) && addNonClosure(ins) {
						changed = true
					}
				case *ssa.UnOp:
					if ins.Op == token.MUL {
						resIsRef := isRefType(ins.Type())
						resIsFunc := isFuncType(ins.Type())
						for addrLoc := range pts[ins.X] {
							if len(memPts[addrLoc]) > 0 {
								for valLoc := range memPts[addrLoc] {
									if addPt(ins, valLoc) {
										changed = true
									}
								}
							} else if resIsRef && isExternalSlot(addrLoc) {
								// Symbolic dereference of pointer/map/slice/array/interface parameter/global/freevar (AUD-04).
								if addPt(ins, JoinFieldPath(addrLoc, "^")) {
									changed = true
								}
							}
							if resIsFunc {
								for mc := range memClosures[addrLoc] {
									if addClosure(ins, mc) {
										changed = true
									}
								}
								if memNonClosureFunc[addrLoc] || isExternalSlot(addrLoc) || len(memClosures[addrLoc]) == 0 {
									if addNonClosure(ins) {
										changed = true
									}
								}
							}
						}
						// Dereferencing a *struct value preserves the struct's field-tracked root.
						if isStructType(ins.Type()) {
							if copyPts(ins, ins.X) {
								changed = true
							}
						}
					}
				case *ssa.Extract:
					if nxt, ok := ins.Tuple.(*ssa.Next); ok {
						// NEW-03: propagate map element/key points-to for `for k, v := range m`.
						if !nxt.IsString && (ins.Index == 1 || ins.Index == 2) {
							slotTag := "[]"
							if ins.Index == 1 {
								slotTag = "[key]"
							}
							for mloc := range pts[nxt.Iter] {
								slot := JoinFieldPath(mloc, slotTag)
								for valLoc := range memPts[slot] {
									if addPt(ins, valLoc) {
										changed = true
									}
								}
								if (len(memPts[slot]) == 0 && isCompositeOrRefType(ins.Type())) || isStructType(ins.Type()) {
									if addPt(ins, slot) {
										changed = true
									}
								}
							}
						}
						if isFuncType(ins.Type()) && addNonClosure(ins) {
							changed = true
						}
					} else if tup, ok := ins.Tuple.(ssa.Value); ok {
						for loc := range pts[tup] {
							targetLoc := loc
							if strings.HasPrefix(loc, "callalloc:") {
								targetLoc = fmt.Sprintf("%s@%d", loc, ins.Index)
							} else if ins.Index != 0 {
								continue
							}
							if addPt(ins, targetLoc) {
								changed = true
							}
						}
						if isFuncType(ins.Type()) && addNonClosure(ins) {
							changed = true
						}
					}
				case *ssa.Call:
					if bi, ok := ins.Common().Value.(*ssa.Builtin); ok {
						switch bi.Name() {
						case "ssa:wrapnilchk":
							// NEW-06: preserve points-to across promoted-method nil checks.
							if len(ins.Common().Args) > 0 && copyPts(ins, ins.Common().Args[0]) {
								changed = true
							}
						case "append":
							if len(ins.Common().Args) > 0 {
								if copyPts(ins, ins.Common().Args[0]) {
									changed = true
								}
								if len(ins.Common().Args) > 1 {
									if copyPts(ins, ins.Common().Args[1]) {
										changed = true
									}
									for dloc := range pts[ins] {
										delem := JoinFieldPath(dloc, "[]")
										if memPts[delem] == nil {
											memPts[delem] = map[string]bool{}
										}
										for sloc := range pts[ins.Common().Args[1]] {
											selem := JoinFieldPath(sloc, "[]")
											for vl := range memPts[selem] {
												if !memPts[delem][vl] {
													memPts[delem][vl] = true
													changed = true
												}
											}
										}
									}
									for dloc := range pts[ins.Common().Args[0]] {
										delem := JoinFieldPath(dloc, "[]")
										if memPts[delem] == nil {
											memPts[delem] = map[string]bool{}
										}
										for sloc := range pts[ins.Common().Args[1]] {
											selem := JoinFieldPath(sloc, "[]")
											for vl := range memPts[selem] {
												if !memPts[delem][vl] {
													memPts[delem][vl] = true
													changed = true
												}
											}
										}
									}
								}
							}
						case "copy":
							// NEW-07: propagate element points-to across copy(dst, src) for slices of pointers/structs.
							if len(ins.Common().Args) >= 2 {
								for dloc := range pts[ins.Common().Args[0]] {
									delem := JoinFieldPath(dloc, "[]")
									if memPts[delem] == nil {
										memPts[delem] = map[string]bool{}
									}
									for sloc := range pts[ins.Common().Args[1]] {
										selem := JoinFieldPath(sloc, "[]")
										for vl := range memPts[selem] {
											if !memPts[delem][vl] {
												memPts[delem][vl] = true
												changed = true
											}
										}
									}
								}
							}
						}
					}
				}
			}
		}
		if !changed {
			break
		}
	}

	// Convert closure sets to deterministically sorted deduplicated slices (NEW-05).
	closureOf := make(map[ssa.Value][]*ssa.MakeClosure, len(closureSet))
	for v, mcs := range closureSet {
		list := make([]*ssa.MakeClosure, 0, len(mcs))
		for mc := range mcs {
			list = append(list, mc)
		}
		sort.Slice(list, func(i, j int) bool {
			ai, aj := "", ""
			if f, ok := list[i].Fn.(*ssa.Function); ok {
				ai = frontend.CanonicalSSAFunc(f)
			}
			if f, ok := list[j].Fn.(*ssa.Function); ok {
				aj = frontend.CanonicalSSAFunc(f)
			}
			if ai != aj {
				return ai < aj
			}
			return list[i].Name() < list[j].Name()
		})
		closureOf[v] = list
	}
	return pts, memPts, closureOf, nonClosureFunc
}

func isRefType(t types.Type) bool {
	if t == nil {
		return false
	}
	switch t.Underlying().(type) {
	case *types.Pointer, *types.Map, *types.Slice, *types.Array, *types.Interface:
		return true
	}
	return false
}

func isAliasableRefType(t types.Type) bool {
	if t == nil {
		return false
	}
	switch t.Underlying().(type) {
	case *types.Pointer, *types.Map, *types.Slice:
		return true
	}
	return false
}

func isStructType(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Struct)
	return ok
}

func isCompositeOrRefType(t types.Type) bool {
	return isRefType(t) || isStructType(t)
}

func isFuncType(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Signature)
	return ok
}

func callResultType(sig *types.Signature, idx int) types.Type {
	if sig == nil || sig.Results() == nil || idx < 0 || idx >= sig.Results().Len() {
		return nil
	}
	return sig.Results().At(idx).Type()
}

func bfsLocal(
	start string,
	cat string,
	adj map[string][]localEdge,
	consume func() bool,
) (map[string]string, map[string]WitnessStep, []string) {
	prevNode := map[string]string{start: ""}
	prevStep := map[string]WitnessStep{}
	queue := []string{start}
	for head := 0; head < len(queue); head++ {
		if !consume() {
			return prevNode, prevStep, nil
		}
		u := queue[head]
		for _, e := range adj[u] {
			if !consume() {
				return prevNode, prevStep, nil
			}
			if e.blocked != nil {
				if e.blocked["__allow_only__"] {
					if !e.blocked[cat] {
						continue
					}
				} else if e.blocked[cat] {
					continue
				}
			}
			if _, seen := prevNode[e.to]; !seen {
				prevNode[e.to] = u
				prevStep[e.to] = e.step
				queue = append(queue, e.to)
			}
		}
	}
	return prevNode, prevStep, queue
}

func reconstructSteps(start, target string, prevNode map[string]string, prevStep map[string]WitnessStep) []WitnessStep {
	if start == target {
		return nil
	}
	var rev []WitnessStep
	for cur := target; cur != "" && cur != start; cur = prevNode[cur] {
		rev = append(rev, prevStep[cur])
		if len(rev) > MaxWitnessSteps {
			break
		}
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

func buildWitness(prefix, middle, suffix []WitnessStep) []WitnessStep {
	out := make([]WitnessStep, 0, len(prefix)+len(middle)+len(suffix))
	appendCapped := func(xs []WitnessStep) {
		for _, s := range xs {
			if len(out) >= MaxWitnessSteps {
				return
			}
			if len(out) > 0 && out[len(out)-1] == s {
				continue
			}
			out = append(out, s)
		}
	}
	appendCapped(prefix)
	appendCapped(middle)
	appendCapped(suffix)
	return out
}

func makeStep(fnID string, sp frontend.Span, kind, detail string) WitnessStep {
	return WitnessStep{
		Function:   fnID,
		File:       sp.File,
		Line:       sp.Line,
		Col:        sp.Col,
		ByteOffset: sp.ByteOffset,
		Kind:       kind,
		Detail:     detail,
	}
}

func paramSlot(hasReceiver bool, idx int) string {
	if hasReceiver {
		if idx == 0 {
			return "param:-1"
		}
		return fmt.Sprintf("param:%d", idx-1)
	}
	return fmt.Sprintf("param:%d", idx)
}

func globalSlotName(g *ssa.Global) string {
	if g.Pkg != nil && g.Pkg.Pkg != nil {
		return "global:" + g.Pkg.Pkg.Path() + "." + g.Name()
	}
	return "global:" + g.Name()
}

func structFieldName(t types.Type, fieldIdx int) string {
	if t == nil {
		return fmt.Sprintf("f%d", fieldIdx)
	}
	u := t.Underlying()
	if ptr, ok := u.(*types.Pointer); ok {
		u = ptr.Elem().Underlying()
	}
	if st, ok := u.(*types.Struct); ok && fieldIdx >= 0 && fieldIdx < st.NumFields() {
		return st.Field(fieldIdx).Name()
	}
	return fmt.Sprintf("f%d", fieldIdx)
}

func anyFieldTracked(locs []string, allMemLocs map[string]bool) bool {
	roots := map[string]bool{}
	for _, l := range locs {
		roots[SlotRoot(l)] = true
	}
	for cand := range allMemLocs {
		r, f := splitSlotField(cand)
		if f != "" && roots[r] {
			return true
		}
	}
	return false
}

func isExternalSlot(slot string) bool {
	return strings.HasPrefix(slot, "param:") || strings.HasPrefix(slot, "global:") || strings.HasPrefix(slot, "freevar:")
}

func isInitFuncID(id string) bool {
	return strings.HasSuffix(id, ".init") || strings.Contains(id, ".init#")
}

func globalSlotsOverlap(a, b string) bool {
	rA, fA := splitSlotField(a)
	rB, fB := splitSlotField(b)
	if rA != rB {
		return false
	}
	if fA == fB {
		return true
	}
	if fA != "" && fB != "" {
		return FieldPathsOverlap(fA, fB)
	}
	return false
}

// collectInitGlobalFindings connects package-level global initializers (var G = src;
// func init() { G = src }) to any module function that sinks those globals.
func collectInitGlobalFindings(sortedFuncIDs []string, summaries map[string]*FuncSummary) []SourceFinding {
	type globKey struct {
		cat    string
		slot   string
		source Endpoint
	}
	initOrigins := map[globKey]OriginFact{}
	var initGlobalFlows []FlowEdge
	for _, id := range sortedFuncIDs {
		if !isInitFuncID(id) {
			continue
		}
		s := summaries[id]
		if s == nil {
			continue
		}
		for _, o := range s.Origins {
			if !strings.HasPrefix(o.TargetSlot, "global:") {
				continue
			}
			k := globKey{cat: o.Category, slot: o.TargetSlot, source: o.Source}
			if cur, exists := initOrigins[k]; !exists || cmpSteps(o.Steps, cur.Steps) < 0 {
				initOrigins[k] = o
			}
		}
		for _, fl := range s.Flows {
			if strings.HasPrefix(fl.FromSlot, "global:") && strings.HasPrefix(fl.ToSlot, "global:") {
				initGlobalFlows = append(initGlobalFlows, fl)
			}
		}
	}
	if len(initOrigins) == 0 {
		return nil
	}
	sortOriginFacts := func(in []OriginFact) {
		sort.Slice(in, func(i, j int) bool {
			a, b := in[i], in[j]
			if a.Category != b.Category {
				return a.Category < b.Category
			}
			if a.TargetSlot != b.TargetSlot {
				return a.TargetSlot < b.TargetSlot
			}
			if a.Source.Symbol != b.Source.Symbol {
				return a.Source.Symbol < b.Source.Symbol
			}
			if a.Source.File != b.Source.File {
				return a.Source.File < b.Source.File
			}
			if a.Source.Line != b.Source.Line {
				return a.Source.Line < b.Source.Line
			}
			if a.Source.Col != b.Source.Col {
				return a.Source.Col < b.Source.Col
			}
			return cmpSteps(a.Steps, b.Steps) < 0
		})
	}
	// Propagate global->global copies across package init functions to a finite fixed point.
	for iter := 0; iter < 16 && len(initGlobalFlows) > 0; iter++ {
		changed := false
		snapshot := make([]OriginFact, 0, len(initOrigins))
		for _, o := range initOrigins {
			snapshot = append(snapshot, o)
		}
		sortOriginFacts(snapshot)
		for _, o := range snapshot {
			for _, fl := range initGlobalFlows {
				if fl.Category != o.Category || !globalSlotsOverlap(o.TargetSlot, fl.FromSlot) {
					continue
				}
				k := globKey{cat: o.Category, slot: fl.ToSlot, source: o.Source}
				cand := OriginFact{
					Source:     o.Source,
					Category:   o.Category,
					TargetSlot: fl.ToSlot,
					Steps:      o.Steps,
				}
				if cur, exists := initOrigins[k]; !exists || cmpSteps(cand.Steps, cur.Steps) < 0 {
					initOrigins[k] = cand
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}

	sortedInitOrigins := make([]OriginFact, 0, len(initOrigins))
	for _, orig := range initOrigins {
		sortedInitOrigins = append(sortedInitOrigins, orig)
	}
	sortOriginFacts(sortedInitOrigins)

	var out []SourceFinding
	for _, id := range sortedFuncIDs {
		s := summaries[id]
		if s == nil || len(s.Sinks) == 0 {
			continue
		}
		for _, sk := range s.Sinks {
			if !strings.HasPrefix(sk.FromSlot, "global:") {
				continue
			}
			for _, orig := range sortedInitOrigins {
				if orig.Category != sk.Category || !globalSlotsOverlap(orig.TargetSlot, sk.FromSlot) {
					continue
				}
				ruleID := "taintloom/" + orig.Category
				out = append(out, SourceFinding{
					ID:       FindingID(ruleID, orig.Category, orig.Source, sk.Sink),
					RuleID:   ruleID,
					Category: orig.Category,
					Source:   orig.Source,
					Sink:     sk.Sink,
					Witness:  buildWitness(orig.Steps, sk.Steps, nil),
				})
			}
		}
	}
	return out
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
