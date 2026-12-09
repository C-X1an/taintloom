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
		maxIter := len(scc)*16 + 8
		for iter := 0; iter < maxIter && !stopped; iter++ {
			changed := false
			for _, id := range scc {
				if stopped {
					break
				}
				fu := lp.Funcs[id]
				oldDigest := res.Summaries[id].Digest()
				nextSum := computeFuncSummary(lp, fu, pol, categories, res.Summaries, consume)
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
		res.Stats.SummariesComputed += len(scc)
	}

	res.Stats.Work = work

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
	pts, memPts, closureOf := computeLocalPointsTo(fn)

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
	linkWildcardRead := func(targetLoc, dstNode string, step WitnessStep) {
		root, fpath := splitSlotField(targetLoc)
		addEdge("loc:"+targetLoc, dstNode, step, nil)
		if fpath == "" {
			return
		}
		for cand := range allMemLocs {
			cRoot, cPath := splitSlotField(cand)
			if cRoot == root && cPath != "" && cand != targetLoc && FieldPathsOverlap(fpath, cPath) {
				addEdge("loc:"+cand, dstNode, step, nil)
			}
		}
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
				for _, loc := range locs {
					addEdge(src, "loc:"+loc, st, nil)
					// If storing a struct/pointer value that itself has sub-field locations,
					// copy those sub-field slots onto the destination root.
					for _, valLoc := range sortedSet(pts[ins.Val]) {
						vRoot, vPath := splitSlotField(valLoc)
						if vPath != "" {
							continue
						}
						for cand := range allMemLocs {
							cRoot, cPath := splitSlotField(cand)
							if cRoot == vRoot && cPath != "" {
								dstField := JoinFieldPath(loc, cPath)
								allMemLocs[dstField] = true
								if strings.HasPrefix(dstField, "param:") || strings.HasPrefix(dstField, "global:") {
									outputSlots[dstField] = true
								}
								addEdge("loc:"+cand, "loc:"+dstField, st, nil)
							}
						}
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
				hasFieldSlot := false
				for _, loc := range locs {
					fslot := JoinFieldPath(loc, fname)
					if isExternalSlot(loc) {
						allMemLocs[fslot] = true
						inputSlots[fslot] = true
					}
					if allMemLocs[fslot] {
						hasFieldSlot = true
					}
					linkWildcardRead(fslot, dst, st)
				}
				// Only fall back to coarse whole-struct value edge if no field-specific
				// allocation site exists for X (preserves field sensitivity!).
				if len(locs) == 0 || !hasFieldSlot {
					// Check if any field of X's alloc sites was written; if so, X is
					// field-tracked and reading an untouched sibling field must NOT taint.
					if !anyFieldTracked(locs, allMemLocs) {
						addEdge(valNode(ins.X), dst, st, nil)
					}
				}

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
				for _, loc := range sortedSet(pts[ins.Map]) {
					elemSlot := JoinFieldPath(loc, "[]")
					allMemLocs[elemSlot] = true
					if strings.HasPrefix(elemSlot, "param:") || strings.HasPrefix(elemSlot, "global:") {
						outputSlots[elemSlot] = true
					}
					addEdge(valNode(ins.Value), "loc:"+elemSlot, st, nil)
				}

			case *ssa.Slice:
				addEdge(valNode(ins.X), valNode(ins), makeStep(fu.ID, span, "slice", "slice"), nil)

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
				// Project exact tuple element index (from multi-return call, lookup, typeassert).
				if tup, ok := ins.Tuple.(ssa.Value); ok {
					addEdge(callRetNode(tup, ins.Index), valNode(ins), makeStep(fu.ID, span, "extract", fmt.Sprintf("ret:%d", ins.Index)), nil)
				}

			case *ssa.Return:
				for j, rv := range ins.Results {
					rslot := fmt.Sprintf("ret:%d", j)
					outputSlots[rslot] = true
					st := makeStep(fu.ID, span, "return", rslot)
					addEdge(valNode(rv), "loc:"+rslot, st, nil)
					// Export sub-fields of returned pointer/struct/slice/map locations.
					for _, loc := range sortedSet(pts[rv]) {
						rRoot, rPath := splitSlotField(loc)
						if rPath != "" {
							continue
						}
						for cand := range allMemLocs {
							cRoot, cPath := splitSlotField(cand)
							if cRoot == rRoot && cPath != "" {
								retField := JoinFieldPath(rslot, cPath)
								outputSlots[retField] = true
								addEdge("loc:"+cand, "loc:"+retField, st, nil)
							}
						}
					}
				}

			case *ssa.Call:
				handleCall(lp, fu, ins, ins, pol, summaries, pts, memPts, closureOf, allMemLocs, inputSlots, outputSlots, valNode, callRetNode, addEdge, &origins, &sinks, &out.Diagnostics)

			case *ssa.Defer:
				handleCall(lp, fu, ins, nil, pol, summaries, pts, memPts, closureOf, allMemLocs, inputSlots, outputSlots, valNode, callRetNode, addEdge, &origins, &sinks, &out.Diagnostics)
			}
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
	closureOf map[ssa.Value]*ssa.MakeClosure,
	allMemLocs map[string]bool,
	inputSlots map[string]bool,
	outputSlots map[string]bool,
	valNode func(ssa.Value) string,
	callRetNode func(ssa.Value, int) string,
	addEdge func(from, to string, step WitnessStep, blocked map[string]bool),
	origins *[]localOrigin,
	sinks *[]localSink,
	diags *[]frontend.Diagnostic,
) {
	cc := call.Common()
	span := lp.SpanForPos(call.Pos())

	// Handle Go builtins (append, copy, len, cap, close, delete, etc.).
	if bi, ok := cc.Value.(*ssa.Builtin); ok {
		handleBuiltin(fu.ID, bi.Name(), cc, callVal, span, pts, allMemLocs, outputSlots, valNode, addEdge)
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
			// If arg is a variadic slice, also connect its element slot!
			for _, loc := range sortedSet(pts[av]) {
				elem := JoinFieldPath(loc, "[]")
				for j := 0; j < resCount; j++ {
					addEdge("loc:"+elem, retNodeFor(j), st, nil)
				}
			}
		}
	}

	// Resolve callee targets.
	var targets []string
	var matchedClosure *ssa.MakeClosure
	if mc, ok := closureOf[cc.Value]; ok && mc != nil {
		matchedClosure = mc
	}
	if sc := cc.StaticCallee(); sc != nil {
		// Ignore Go's synthetic calls to external (stdlib/third-party) package initializers
		// (e.g. fmt.init called inside pkg.init), while keeping in-module package init calls.
		if fu.Fn.Synthetic != "" && sc.Name() == "init" {
			cid := frontend.CanonicalSSAFunc(sc)
			if _, inMod := lp.Funcs[cid]; !inMod {
				return
			}
		}
		targets = []string{frontend.CanonicalSSAFunc(sc)}
	} else if matchedClosure != nil {
		if cf, ok := matchedClosure.Fn.(*ssa.Function); ok {
			targets = []string{frontend.CanonicalSSAFunc(cf)}
		}
	} else {
		// Interface invoke or indirect function variable call: use RTA targets.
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
		targets = rtaTargets
	}

	for _, target := range targets {
		// 1. Check operator policy models by exact canonical symbol (AC-017).
		models := pol.Match(target)
		overriddenBySanitizerOrSource := false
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
					overriddenBySanitizerOrSource = true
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
							// If variadic slice arg passed to sink (e.g. log.Printf(fmt, args...)),
							// also observe elements of that slice.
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
							}
						}
					}

				case "sanitizer":
					overriddenBySanitizerOrSource = true
					blocked := map[string]bool{}
					for _, c := range m.Categories {
						blocked[c] = true
					}
					step := makeStep(fu.ID, span, "sanitize", target)
					for _, aidx := range m.Args {
						for _, av := range resolveModelArgVals(aidx, hasRecv, paramCount, variadic, cc, argValFor) {
							if av == nil {
								continue
							}
							for _, ridx := range m.Results {
								if rn := retNodeFor(ridx); rn != "" {
									addEdge(valNode(av), rn, step, blocked)
								}
							}
						}
					}

				case "propagator":
					overriddenBySanitizerOrSource = true
					step := makeStep(fu.ID, span, "propagator", target)
					for _, aidx := range m.Args {
						for _, av := range resolveModelArgVals(aidx, hasRecv, paramCount, variadic, cc, argValFor) {
							if av == nil {
								continue
							}
							for _, ridx := range m.Results {
								if rn := retNodeFor(ridx); rn != "" {
									addEdge(valNode(av), rn, step, nil)
									for _, loc := range sortedSet(pts[av]) {
										elem := JoinFieldPath(loc, "[]")
										if allMemLocs[elem] {
											addEdge("loc:"+elem, rn, step, nil)
										}
									}
								}
							}
						}
					}
				}
			}
		}

		if overriddenBySanitizerOrSource {
			continue
		}

		// 2. Instantiate in-module callee summary (interprocedural composition without
		// cross-return confusion, AC-010/AC-011).
		if calleeSum, inMod := summaries[target]; inMod && calleeSum != nil {
			instantiateSummary(fu.ID, target, span, calleeSum, matchedClosure, callVal, resCount, argValFor, retNodeFor, pts, memPts, allMemLocs, inputSlots, outputSlots, valNode, addEdge, origins, sinks)
			continue
		}

		// 3. Unmodelled external call (outside module and not in policy):
		// if policy already had a sink model for this external call (e.g. os/exec.Command
		// or log.Printf), don't flag it as unknown unless it also returns values that might propagate.
		if len(models) > 0 {
			// Sink-only modelled external call (like log.Printf): propagate args->results
			// conservatively if any result exists, without spurious unknown_call diagnostic.
			if resCount > 0 {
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
	origins *[]localOrigin,
	sinks *[]localSink,
) {
	// resolveFieldOnLoc resolves fpath (possibly starting with pointer-deref "*")
	// relative to baseLoc in the caller's points-to graph.
	var resolveFieldOnLoc func(baseLoc, fpath string, isOutput bool, depth int) []string
	resolveFieldOnLoc = func(baseLoc, fpath string, isOutput bool, depth int) []string {
		if depth > 4 {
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
		if fpath == "*" || strings.HasPrefix(fpath, "*.") {
			rest := ""
			if strings.HasPrefix(fpath, "*.") {
				rest = fpath[2:]
			}
			if derefs := sortedSet(memPts[baseLoc]); len(derefs) > 0 {
				var out []string
				for _, dl := range derefs {
					out = append(out, resolveFieldOnLoc(dl, rest, isOutput, depth+1)...)
				}
				return out
			}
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
		// Forward field-tracked sub-locations across bare param:k -> ret:j identity/generic flows.
		fRoot, fPath := splitSlotField(fl.FromSlot)
		tRoot, tPath := splitSlotField(fl.ToSlot)
		if fPath == "" && tPath == "" && strings.HasPrefix(fRoot, "param:") && strings.HasPrefix(tRoot, "ret:") && callVal != nil {
			var pidx, ridx int
			if _, e1 := fmt.Sscanf(fRoot, "param:%d", &pidx); e1 == nil {
				if _, e2 := fmt.Sscanf(tRoot, "ret:%d", &ridx); e2 == nil {
					if av := argValFor(pidx); av != nil {
						argLocs := sortedSet(pts[av])
						retLocs := sortedSet(pts[callVal])
						for _, aloc := range argLocs {
							aRoot, aSub := splitSlotField(aloc)
							if aSub != "" {
								continue
							}
							cands := sortedSet(allMemLocs)
							for _, cand := range cands {
								cRoot, cSub := splitSlotField(cand)
								if cRoot == aRoot && cSub != "" {
									for _, rloc := range retLocs {
										baseRet := rloc
										if resCount > 1 {
											baseRet = fmt.Sprintf("%s@%d", rloc, ridx)
										}
										dstField := JoinFieldPath(baseRet, cSub)
										allMemLocs[dstField] = true
										addEdge("loc:"+cand, "loc:"+dstField, callStep, allowOnly)
									}
								}
							}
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
) {
	switch name {
	case "append":
		if callVal == nil || len(cc.Args) < 2 {
			return
		}
		st := makeStep(funcID, span, "builtin", "append")
		dst := valNode(callVal)
		addEdge(valNode(cc.Args[0]), dst, st, nil)
		addEdge(valNode(cc.Args[1]), dst, st, nil)
		// Connect appended slice/element to backing slice element locations.
		for _, loc := range sortedSet(pts[callVal]) {
			elem := JoinFieldPath(loc, "[]")
			allMemLocs[elem] = true
			addEdge(valNode(cc.Args[1]), "loc:"+elem, st, nil)
			for _, srcLoc := range sortedSet(pts[cc.Args[1]]) {
				addEdge("loc:"+JoinFieldPath(srcLoc, "[]"), "loc:"+elem, st, nil)
			}
		}
		for _, loc := range sortedSet(pts[cc.Args[0]]) {
			elem := JoinFieldPath(loc, "[]")
			allMemLocs[elem] = true
			if strings.HasPrefix(elem, "param:") || strings.HasPrefix(elem, "global:") {
				outputSlots[elem] = true
			}
			addEdge(valNode(cc.Args[1]), "loc:"+elem, st, nil)
			for _, srcLoc := range sortedSet(pts[cc.Args[1]]) {
				addEdge("loc:"+JoinFieldPath(srcLoc, "[]"), "loc:"+elem, st, nil)
			}
		}
	case "copy":
		if len(cc.Args) < 2 {
			return
		}
		st := makeStep(funcID, span, "builtin", "copy")
		for _, dloc := range sortedSet(pts[cc.Args[0]]) {
			delem := JoinFieldPath(dloc, "[]")
			allMemLocs[delem] = true
			if strings.HasPrefix(delem, "param:") || strings.HasPrefix(delem, "global:") {
				outputSlots[delem] = true
			}
			addEdge(valNode(cc.Args[1]), "loc:"+delem, st, nil)
			for _, sloc := range sortedSet(pts[cc.Args[1]]) {
				addEdge("loc:"+JoinFieldPath(sloc, "[]"), "loc:"+delem, st, nil)
			}
		}
	}
}

func computeLocalPointsTo(fn *ssa.Function) (map[ssa.Value]map[string]bool, map[string]map[string]bool, map[ssa.Value]*ssa.MakeClosure) {
	pts := map[ssa.Value]map[string]bool{}
	memPts := map[string]map[string]bool{} // points-to stored inside heap/stack slots
	closureOf := map[ssa.Value]*ssa.MakeClosure{}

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

	hasRecv := fn.Signature != nil && fn.Signature.Recv() != nil
	for i, p := range fn.Params {
		addPt(p, paramSlot(hasRecv, i))
	}
	for i, fv := range fn.FreeVars {
		addPt(fv, fmt.Sprintf("freevar:%d", i))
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
				} else if bi.Name() == "append" {
					addPt(ins, fmt.Sprintf("alloc:%d", allocIdx))
					allocIdx++
				}
			case *ssa.MakeClosure:
				closureOf[ins] = ins
			}
		}
	}

	// Local points-to fixed-point (bounded iterations).
	for iter := 0; iter < 16; iter++ {
		changed := false
		for _, blk := range fn.Blocks {
			for _, instr := range blk.Instrs {
				for _, opPtr := range instr.Operands(nil) {
					if opPtr != nil && *opPtr != nil {
						if g, ok := (*opPtr).(*ssa.Global); ok {
							if addPt(g, globalSlotName(g)) {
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
				case *ssa.Slice:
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
				case *ssa.Phi:
					for _, e := range ins.Edges {
						if copyPts(ins, e) {
							changed = true
						}
						if closureOf[e] != nil && closureOf[ins] == nil {
							closureOf[ins] = closureOf[e]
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
					}
				case *ssa.Lookup:
					for mloc := range pts[ins.X] {
						elem := JoinFieldPath(mloc, "[]")
						for valLoc := range memPts[elem] {
							if addPt(ins, valLoc) {
								changed = true
							}
						}
					}
				case *ssa.Index:
					for xloc := range pts[ins.X] {
						elem := JoinFieldPath(xloc, "[]")
						for valLoc := range memPts[elem] {
							if addPt(ins, valLoc) {
								changed = true
							}
						}
					}
				case *ssa.UnOp:
					if ins.Op == token.MUL {
						_, resIsPtr := ins.Type().Underlying().(*types.Pointer)
						for addrLoc := range pts[ins.X] {
							if len(memPts[addrLoc]) > 0 {
								for valLoc := range memPts[addrLoc] {
									if addPt(ins, valLoc) {
										changed = true
									}
								}
							} else if resIsPtr && isExternalSlot(addrLoc) {
								// Symbolic dereference of pointer-to-pointer parameter/global/freevar.
								if addPt(ins, JoinFieldPath(addrLoc, "*")) {
									changed = true
								}
							}
						}
						// Dereferencing a *struct value preserves the struct's field-tracked root.
						if _, isStruct := ins.Type().Underlying().(*types.Struct); isStruct {
							if copyPts(ins, ins.X) {
								changed = true
							}
						}
					}
				case *ssa.Extract:
					if tup, ok := ins.Tuple.(ssa.Value); ok {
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
					}
				case *ssa.Call:
					if bi, ok := ins.Common().Value.(*ssa.Builtin); ok && bi.Name() == "append" && len(ins.Common().Args) > 0 {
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
						}
					}
				}
			}
		}
		if !changed {
			break
		}
	}
	return pts, memPts, closureOf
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
