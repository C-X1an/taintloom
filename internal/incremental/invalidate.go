package incremental

import (
	"context"
	"sort"

	"github.com/C-X1an/taintloom/internal/frontend"
	"github.com/C-X1an/taintloom/internal/policy"
	"github.com/C-X1an/taintloom/internal/summary"
)

// FuncDescriptor is the minimal function identity + call edge metadata used by
// the pure union old+new invalidation algorithm.
type FuncDescriptor struct {
	BodyHash string
	DepsOut  []string
}

// ComputeInvalidated computes the exact conservative set of invalidated functions
// over the UNION of OLD and NEW dependency edges plus SCCs (ADR-004, AC-013):
//
//  1. Seed dirty set with added, deleted, body-changed, or call-edge-changed functions.
//  2. Compute reverse reachability over G_old ∪ G_new.
//  3. Close under SCCs of G_new (if any SCC member is invalidated, invalidate the whole SCC).
func ComputeInvalidated(oldFuncs, newFuncs map[string]FuncDescriptor) map[string]bool {
	invalidated := map[string]bool{}
	var queue []string
	enqueue := func(id string) {
		if !invalidated[id] {
			invalidated[id] = true
			queue = append(queue, id)
		}
	}

	// 1. Seed added, deleted, modified, or call-edge-changed functions.
	for id, nf := range newFuncs {
		of, existed := oldFuncs[id]
		if !existed || of.BodyHash != nf.BodyHash || !equalStringSlices(of.DepsOut, nf.DepsOut) {
			enqueue(id)
		}
	}
	for id := range oldFuncs {
		if _, exists := newFuncs[id]; !exists {
			enqueue(id)
		}
	}

	// 2. Build reverse adjacency over UNION of OLD and NEW dependency edges!
	revAdj := map[string][]string{}
	for caller, of := range oldFuncs {
		for _, callee := range of.DepsOut {
			revAdj[callee] = append(revAdj[callee], caller)
		}
	}
	for caller, nf := range newFuncs {
		for _, callee := range nf.DepsOut {
			revAdj[callee] = append(revAdj[callee], caller)
		}
	}
	for k := range revAdj {
		sort.Strings(revAdj[k])
	}

	// Reverse BFS closure over union graph.
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for _, caller := range revAdj[cur] {
			enqueue(caller)
		}
	}

	// 3. Close under SCCs of G_new so partial SCC reuse never occurs.
	newNodes := make([]string, 0, len(newFuncs))
	newAdj := make(map[string][]string, len(newFuncs))
	for id, nf := range newFuncs {
		newNodes = append(newNodes, id)
		newAdj[id] = nf.DepsOut
	}
	sccs := summary.TarjanSCC(newNodes, newAdj)
	sccChanged := true
	for sccChanged {
		sccChanged = false
		for _, scc := range sccs {
			dirty := false
			for _, id := range scc {
				if invalidated[id] {
					dirty = true
					break
				}
			}
			if dirty {
				for _, id := range scc {
					if !invalidated[id] {
						invalidated[id] = true
						sccChanged = true
					}
				}
			}
		}
		if sccChanged {
			// Also propagate newly dirtied SCC members upward through revAdj.
			var extra []string
			for id := range invalidated {
				for _, caller := range revAdj[id] {
					if !invalidated[caller] {
						extra = append(extra, caller)
					}
				}
			}
			for _, c := range extra {
				invalidated[c] = true
			}
		}
	}

	return invalidated
}

// RunResult augments summary.Result with cache/invalidation metadata.
type RunResult struct {
	Summary          *summary.Result
	EnvDescriptor    EnvDescriptor
	EnvIdentity      string
	InvalidatedCount int
	CacheFallback    bool
	CacheWarning     string
}

// AnalyzeIncremental runs interprocedural analysis backed by Store (or cold if store == nil).
// On any cache corruption, lock contention, or env mismatch, it conservatively falls back to
// cold recomputation so warm results ALWAYS equal cold results (INV-4, AC-013/014/015).
func AnalyzeIncremental(
	ctx context.Context,
	lp *frontend.LoweredProgram,
	pol policy.Policy,
	maxWork int,
	store *Store,
) (*RunResult, error) {
	if maxWork <= 0 {
		maxWork = summary.DefaultMaxWork
	}
	desc, envID := ComputeEnvIdentity(lp, pol, maxWork)
	rr := &RunResult{
		EnvDescriptor: desc,
		EnvIdentity:   envID,
	}

	newDescs := make(map[string]FuncDescriptor, len(lp.Funcs))
	for _, id := range lp.SortedFuncIDs {
		fu := lp.Funcs[id]
		deps := append([]string(nil), fu.DirectCallees...)
		sort.Strings(deps)
		newDescs[id] = FuncDescriptor{BodyHash: fu.BodyHash, DepsOut: deps}
	}

	reused := map[string]*summary.FuncSummary{}
	reusedHashes := map[string]string{}
	if store == nil {
		rr.InvalidatedCount = len(lp.Funcs)
	} else {
		oldIdx := store.LoadIndex(envID)
		if oldIdx == nil {
			rr.InvalidatedCount = len(lp.Funcs)
			rr.CacheFallback = true
		} else {
			oldDescs := make(map[string]FuncDescriptor, len(oldIdx.Functions))
			for id, ent := range oldIdx.Functions {
				deps := append([]string(nil), ent.DepsOut...)
				sort.Strings(deps)
				oldDescs[id] = FuncDescriptor{BodyHash: ent.BodyHash, DepsOut: deps}
			}
			invalidated := ComputeInvalidated(oldDescs, newDescs)

			// Verify every non-invalidated function's cached object on disk; if ANY object is
			// missing or fails SHA256/schema verification, add it to invalidated and re-close!
			for {
				missingAny := false
				reused = map[string]*summary.FuncSummary{}
				reusedHashes = map[string]string{}
				for _, id := range lp.SortedFuncIDs {
					if invalidated[id] {
						continue
					}
					ent, ok := oldIdx.Functions[id]
					if !ok {
						invalidated[id] = true
						missingAny = true
						continue
					}
					obj, valid := store.LoadObject(ent.ObjectHash, envID, id, lp.Funcs[id].BodyHash)
					if !valid {
						invalidated[id] = true
						missingAny = true
						continue
					}
					reused[id] = obj.Summary
					reusedHashes[id] = ent.ObjectHash
				}
				if !missingAny {
					break
				}
				// Propagate newly missing/corrupt functions upward through union reverse deps + SCCs!
				expandInvalidation(invalidated, oldDescs, newDescs)
			}

			for _, id := range lp.SortedFuncIDs {
				if invalidated[id] {
					rr.InvalidatedCount++
				}
			}
		}
	}

	res, err := summary.Analyze(ctx, lp, pol, summary.Options{
		MaxWork:         maxWork,
		ReusedSummaries: reused,
	})
	if err != nil {
		return nil, err
	}
	rr.Summary = res

	// Publish newly computed summaries to cache ONLY if run did NOT hit work_budget or
	// cancellation (never cache partial budget-truncated summaries!).
	// Already-verified reused summaries keep their existing immutable object hashes
	// without redundant serialization or fsync overhead.
	if store != nil && !hasTruncationReason(res.Reasons) {
		newIdx := &CacheIndex{
			SchemaVersion: CacheSchemaVersion,
			EnvIdentity:   envID,
			Functions:     make(map[string]IndexEntry, len(lp.Funcs)),
		}
		keepHashes := map[string]bool{}
		pubOK := true
		publishedNew := false
		for _, id := range lp.SortedFuncIDs {
			if existingHash, ok := reusedHashes[id]; ok {
				keepHashes[existingHash] = true
				newIdx.Functions[id] = IndexEntry{
					ObjectHash: existingHash,
					BodyHash:   newDescs[id].BodyHash,
					DepsOut:    newDescs[id].DepsOut,
				}
				continue
			}
			sum := res.Summaries[id]
			if sum == nil {
				pubOK = false
				break
			}
			h, pubErr := store.PublishObject(envID, sum, newDescs[id].DepsOut)
			if pubErr != nil {
				pubOK = false
				rr.CacheWarning = "cache publication interrupted: " + pubErr.Error()
				break
			}
			publishedNew = true
			keepHashes[h] = true
			newIdx.Functions[id] = IndexEntry{
				ObjectHash: h,
				BodyHash:   newDescs[id].BodyHash,
				DepsOut:    newDescs[id].DepsOut,
			}
		}
		if pubOK && (publishedNew || rr.CacheFallback || len(newIdx.Functions) != len(reusedHashes)) {
			if publishedNew {
				_ = store.SyncObjectsDir()
			}
			if idxErr := store.PublishIndex(newIdx); idxErr != nil {
				rr.CacheWarning = "cache index publication interrupted: " + idxErr.Error()
			} else if publishedNew {
				_ = store.Evict(keepHashes)
			}
		}
	}
	return rr, nil
}

func expandInvalidation(invalidated map[string]bool, oldFuncs, newFuncs map[string]FuncDescriptor) {
	revAdj := map[string][]string{}
	for caller, of := range oldFuncs {
		for _, callee := range of.DepsOut {
			revAdj[callee] = append(revAdj[callee], caller)
		}
	}
	for caller, nf := range newFuncs {
		for _, callee := range nf.DepsOut {
			revAdj[callee] = append(revAdj[callee], caller)
		}
	}
	var q []string
	for id := range invalidated {
		q = append(q, id)
	}
	for head := 0; head < len(q); head++ {
		for _, caller := range revAdj[q[head]] {
			if !invalidated[caller] {
				invalidated[caller] = true
				q = append(q, caller)
			}
		}
	}
	newNodes := make([]string, 0, len(newFuncs))
	newAdj := make(map[string][]string, len(newFuncs))
	for id, nf := range newFuncs {
		newNodes = append(newNodes, id)
		newAdj[id] = nf.DepsOut
	}
	for _, scc := range summary.TarjanSCC(newNodes, newAdj) {
		dirty := false
		for _, id := range scc {
			if invalidated[id] {
				dirty = true
				break
			}
		}
		if dirty {
			for _, id := range scc {
				invalidated[id] = true
			}
		}
	}
}

func hasTruncationReason(reasons []string) bool {
	for _, r := range reasons {
		if r == "work_budget" || r == "cancelled" || r == "scc_iteration_budget" {
			return true
		}
	}
	return false
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
