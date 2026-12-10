package incremental

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"runtime"
	"sort"
	"strings"

	"github.com/C-X1an/taintloom/internal/frontend"
	"github.com/C-X1an/taintloom/internal/policy"
	"github.com/C-X1an/taintloom/internal/summary"
)

// ErrNeedFullLoad signals that a metadata-only function from the incremental frontend
// fast-path was invalidated (e.g. corrupt/missing cached object) and full Load+Lower is needed.
var ErrNeedFullLoad = errors.New("cached objects incomplete; full load required")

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

// AnalyzeSnapshot executes the complete source analysis pipeline on a validated
// snapshot. When store != nil and a verified FrontendManifest matches the current
// environment and body-only edit preconditions, it uses the incremental frontend
// fast-path; on ANY structural/env/policy/dynamic change or cache corruption, it
// transparently falls back to full isolated frontend.Load + frontend.Lower so
// warm == cold equality is strictly preserved (INV-4, AC-013/014/015/020).
func AnalyzeSnapshot(
	ctx context.Context,
	snap *frontend.Snapshot,
	loadOpts frontend.LoadOptions,
	pol policy.Policy,
	maxWork int,
	store *Store,
) (*frontend.LoweredProgram, *RunResult, error) {
	if maxWork <= 0 {
		maxWork = summary.DefaultMaxWork
	}
	if store != nil {
		if lp, rr, ok, err := tryFastAnalyze(ctx, snap, loadOpts, pol, maxWork, store); err != nil {
			return nil, nil, err
		} else if ok {
			return lp, rr, nil
		}
	}

	loaded, err := frontend.Load(ctx, snap, loadOpts)
	if err != nil {
		return nil, nil, err
	}
	lp, err := frontend.Lower(loaded)
	if err != nil {
		return nil, nil, err
	}
	var manifest *frontend.FrontendManifest
	if store != nil {
		manifest = frontend.BuildManifest(loaded, lp)
	}
	rr, err := AnalyzeIncrementalWithManifest(ctx, lp, manifest, pol, maxWork, store)
	if err != nil {
		return nil, nil, err
	}
	return lp, rr, nil
}

func tryFastAnalyze(
	ctx context.Context,
	snap *frontend.Snapshot,
	loadOpts frontend.LoadOptions,
	pol policy.Policy,
	maxWork int,
	store *Store,
) (*frontend.LoweredProgram, *RunResult, bool, error) {
	if ctx.Err() != nil {
		return nil, nil, false, ctx.Err()
	}
	// Always verify trusted Go toolchain and OS network isolation policy even on fast path
	// so AC-014 (toolchain change) and AC-016 (isolation required) remain identical to cold.
	_, _, goVer, err := frontend.ResolveTrustedGoInfo(loadOpts.GoBin, snap.RootAbs)
	if err != nil {
		return nil, nil, false, nil
	}
	isoMode, _, isoErr := frontend.ProbeLinuxNetNS(ctx)
	if isoErr != nil {
		if !loadOpts.AllowUnisolated {
			return nil, nil, false, isoErr
		}
		isoMode = "env_scrub_only_unisolated"
	}

	goos := loadOpts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := loadOpts.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	tags := append([]string(nil), loadOpts.BuildTags...)
	sort.Strings(tags)
	if tags == nil {
		tags = []string{}
	}
	tc := frontend.ToolchainInfo{
		GoVersion:     goVer,
		XToolsVersion: frontend.XToolsVersion(),
		GOOS:          goos,
		GOARCH:        goarch,
		BuildTags:     tags,
		Isolation:     isoMode,
	}

	// Fast-path eligible manifests always have empty dynamic universe & empty globals init.
	const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	expectedDesc := EnvDescriptor{
		CacheSchemaVersion:  CacheSchemaVersion,
		AnalyzerVersion:     AnalyzerVersion,
		GoVersion:           tc.GoVersion,
		XToolsVersion:       tc.XToolsVersion,
		GOOS:                tc.GOOS,
		GOARCH:              tc.GOARCH,
		BuildTags:           tags,
		ModulePath:          snap.ModulePath,
		GoModSHA256:         snap.GoModSHA256,
		GoSumSHA256:         snap.GoSumSHA256,
		PolicySHA256:        pol.SHA256(),
		DynamicUniverseHash: emptyHash,
		GlobalsInitHash:     emptyHash,
		MaxWork:             maxWork,
	}
	eb, _ := json.Marshal(expectedDesc)
	esum := sha256.Sum256(eb)
	expectedEnvID := hex.EncodeToString(esum[:])

	oldIdx := store.LoadIndex(expectedEnvID)
	if oldIdx == nil || oldIdx.ManifestHash == "" {
		return nil, nil, false, nil
	}
	manifest, ok := store.LoadManifest(oldIdx.ManifestHash, expectedEnvID)
	if !ok || manifest == nil || !manifest.FastPathEligible {
		return nil, nil, false, nil
	}

	oldDescs := make(map[string]FuncDescriptor, len(oldIdx.Functions))
	for id, ent := range oldIdx.Functions {
		deps := append([]string(nil), ent.DepsOut...)
		sort.Strings(deps)
		oldDescs[id] = FuncDescriptor{BodyHash: ent.BodyHash, DepsOut: deps}
	}

	fs, ferr := frontend.StartFastSession(snap, tc, manifest)
	if ferr != nil {
		return nil, nil, false, nil
	}

	// Fast no-op path: zero changed files — verify all cached objects directly.
	if len(fs.ChangedFiles) == 0 {
		lp, updatedManifest, berr := fs.BuildLoweredProgram()
		if berr != nil {
			return nil, nil, false, nil
		}
		rr, aerr := AnalyzeIncrementalWithManifest(ctx, lp, updatedManifest, pol, maxWork, store)
		if aerr != nil {
			if errors.Is(aerr, ErrNeedFullLoad) {
				return nil, nil, false, nil
			}
			return nil, nil, false, aerr
		}
		return lp, rr, true, nil
	}

	// Phase 1: Evaluate directly changed functions first and check for early cutoff
	// (ARCHITECTURE.md: "Queue only dependents whose summary changed").
	lp1, updatedMan1, berr := fs.BuildLoweredProgram()
	if berr != nil {
		return nil, nil, false, nil
	}
	newDescs := make(map[string]FuncDescriptor, len(lp1.Funcs))
	for _, id := range lp1.SortedFuncIDs {
		fu := lp1.Funcs[id]
		deps := append([]string(nil), fu.DirectCallees...)
		sort.Strings(deps)
		newDescs[id] = FuncDescriptor{BodyHash: fu.BodyHash, DepsOut: deps}
	}

	// Identify functions whose BodyHash or DepsOut actually changed.
	directDirty := map[string]bool{}
	for id, nf := range newDescs {
		of, existed := oldDescs[id]
		if !existed || nf.BodyHash != of.BodyHash || !equalStringSlices(nf.DepsOut, of.DepsOut) {
			directDirty[id] = true
		}
	}
	for id := range oldDescs {
		if _, exists := newDescs[id]; !exists {
			directDirty[id] = true
		}
	}

	// Check whether every SCC containing a directDirty function consists solely of
	// already-materialized functions (Fn != nil), and load verified cached objects for
	// all non-dirty functions plus previous versions of dirty functions for comparison.
	newAdj := make(map[string][]string, len(lp1.Funcs))
	for id, nf := range newDescs {
		newAdj[id] = nf.DepsOut
	}
	sccPartial := false
	for _, scc := range summary.TarjanSCC(lp1.SortedFuncIDs, newAdj) {
		hasDirty := false
		for _, id := range scc {
			if directDirty[id] {
				hasDirty = true
				break
			}
		}
		if hasDirty {
			for _, id := range scc {
				directDirty[id] = true
				if fu := lp1.Funcs[id]; fu == nil || fu.Fn == nil {
					sccPartial = true
				}
			}
		}
	}

	var phase1Reused map[string]*summary.FuncSummary
	var phase1ReusedHashes map[string]string
	var phase1Computed map[string]*summary.FuncSummary

	if !sccPartial && len(directDirty) > 0 {
		// Verify all non-dirty functions have valid cached objects on disk!
		reused := make(map[string]*summary.FuncSummary, len(lp1.Funcs))
		reusedHashes := make(map[string]string, len(lp1.Funcs))
		oldDirtySummaries := make(map[string]*summary.FuncSummary, len(directDirty))
		allCleanValid := true
		for _, id := range lp1.SortedFuncIDs {
			ent, ok := oldIdx.Functions[id]
			if !ok {
				if !directDirty[id] {
					allCleanValid = false
					break
				}
				continue
			}
			if directDirty[id] {
				if obj, valid := store.LoadObject(ent.ObjectHash, expectedEnvID, id, ent.BodyHash); valid {
					oldDirtySummaries[id] = obj.Summary
				}
				continue
			}
			obj, valid := store.LoadObject(ent.ObjectHash, expectedEnvID, id, lp1.Funcs[id].BodyHash)
			if !valid {
				allCleanValid = false
				break
			}
			reused[id] = obj.Summary
			reusedHashes[id] = ent.ObjectHash
		}

		if allCleanValid {
			// Solve ONLY the directly changed functions using verified cached callees.
			res1, serr := summary.Analyze(ctx, lp1, pol, summary.Options{
				MaxWork:         maxWork,
				ReusedSummaries: reused,
			})
			if serr != nil {
				return nil, nil, false, serr
			}
			// AUD-10: if cold-equivalent cumulative work reaches maxWork or any budget
			// truncation occurred, abort fast-path and fall back to cold full analysis so
			// partial findings and work_budget match cold byte-for-byte (INV-4 / AC-013).
			if res1.EquivalentWork >= maxWork || hasTruncationReason(res1.Reasons) {
				return nil, nil, false, nil
			}
			// Check exact early-cutoff condition: EVERY changed function produced an
			// identical exported summary interface (Origins, Flows, Sinks) and zero new diagnostics!
			earlyCutoffOK := true
			for id := range directDirty {
				newSum := res1.Summaries[id]
				oldSum := oldDirtySummaries[id]
				if oldSum != nil && len(oldSum.Diagnostics) > 0 {
					earlyCutoffOK = false
					break
				}
				if newSum == nil || oldSum == nil || len(newSum.Diagnostics) > 0 || !summaryInterfaceEqual(oldSum, newSum) {
					earlyCutoffOK = false
					break
				}
			}
			if earlyCutoffOK {
				rr := &RunResult{
					Summary:          res1,
					EnvDescriptor:    expectedDesc,
					EnvIdentity:      expectedEnvID,
					InvalidatedCount: len(directDirty),
				}
				publishCacheUpdate(store, expectedEnvID, lp1, newDescs, res1, reusedHashes, updatedMan1, rr)
				return lp1, rr, true, nil
			}
			phase1Reused = reused
			phase1ReusedHashes = reusedHashes
			phase1Computed = make(map[string]*summary.FuncSummary, len(directDirty))
			for id := range directDirty {
				if s := res1.Summaries[id]; s != nil {
					phase1Computed[id] = s
				}
			}
		}
	}

	// Phase 2: A changed function altered its summary interface (or SCC/cache needed callers) ->
	// materialize ONLY the invalidated caller files (e.g. main.go) reusing Phase 1 packages!
	invalidated := ComputeInvalidated(oldDescs, newDescs)
	funcFileByID := make(map[string]string, len(manifest.Funcs))
	for _, fm := range manifest.Funcs {
		funcFileByID[fm.ID] = fm.File
	}
	extraFiles := map[string]bool{}
	for id := range invalidated {
		if fu := lp1.Funcs[id]; fu != nil && fu.Fn != nil {
			continue
		}
		rel := funcFileByID[id]
		if rel == "" {
			if strings.HasSuffix(id, ".init") {
				continue
			}
			return nil, nil, false, nil
		}
		extraFiles[rel] = true
	}
	if err := fs.MaterializeFiles(extraFiles); err != nil {
		return nil, nil, false, nil
	}
	lp2, updatedMan2, berr2 := fs.BuildLoweredProgram()
	if berr2 != nil {
		return nil, nil, false, nil
	}

	// If Phase 1 already verified every clean object and computed all directDirty leaf summaries
	// (none of which share an SCC with newly materialized callers), avoid re-reading 100s of
	// cache objects or re-solving the directDirty leaves a second time!
	if phase1Reused != nil && len(phase1Computed) > 0 {
		newDescs2 := make(map[string]FuncDescriptor, len(lp2.Funcs))
		for _, id := range lp2.SortedFuncIDs {
			fu := lp2.Funcs[id]
			deps := append([]string(nil), fu.DirectCallees...)
			sort.Strings(deps)
			newDescs2[id] = FuncDescriptor{BodyHash: fu.BodyHash, DepsOut: deps}
		}
		seedSummaries := make(map[string]*summary.FuncSummary, len(phase1Reused)+len(phase1Computed))
		cleanHashes := make(map[string]string, len(phase1ReusedHashes))
		canSeedAll := true
		for _, id := range lp2.SortedFuncIDs {
			if !invalidated[id] {
				s, ok := phase1Reused[id]
				if !ok || s == nil {
					canSeedAll = false
					break
				}
				seedSummaries[id] = s
				cleanHashes[id] = phase1ReusedHashes[id]
			} else if s, ok := phase1Computed[id]; ok {
				seedSummaries[id] = s
			} else if lp2.Funcs[id].Fn == nil {
				canSeedAll = false
				break
			}
		}
		if canSeedAll {
			res2, serr := summary.Analyze(ctx, lp2, pol, summary.Options{
				MaxWork:         maxWork,
				ReusedSummaries: seedSummaries,
			})
			if serr != nil {
				return nil, nil, false, serr
			}
			// AUD-10: if cold-equivalent cumulative work (Phase 1 + Phase 2 + reused) reaches
			// maxWork or triggers truncation, fall back to full cold run for exact INV-4 equality.
			if res2.EquivalentWork >= maxWork || hasTruncationReason(res2.Reasons) {
				return nil, nil, false, nil
			}
			// Report true counts: phase1Computed were freshly computed this run, not cache hits.
			res2.Stats.SummariesReused = len(cleanHashes)
			res2.Stats.SummariesComputed = len(lp2.Funcs) - len(cleanHashes)
			res2.Stats.CacheHit = len(cleanHashes) > 0
			rr := &RunResult{
				Summary:          res2,
				EnvDescriptor:    expectedDesc,
				EnvIdentity:      expectedEnvID,
				InvalidatedCount: len(lp2.Funcs) - len(cleanHashes),
			}
			publishCacheUpdate(store, expectedEnvID, lp2, newDescs2, res2, cleanHashes, updatedMan2, rr)
			return lp2, rr, true, nil
		}
	}

	rr, aerr := AnalyzeIncrementalWithManifest(ctx, lp2, updatedMan2, pol, maxWork, store)
	if aerr != nil {
		if errors.Is(aerr, ErrNeedFullLoad) {
			return nil, nil, false, nil
		}
		return nil, nil, false, aerr
	}
	return lp2, rr, true, nil
}

func summaryInterfaceEqual(a, b *summary.FuncSummary) bool {
	if a == nil || b == nil {
		return false
	}
	if len(a.Origins) != len(b.Origins) || len(a.Flows) != len(b.Flows) || len(a.Sinks) != len(b.Sinks) {
		return false
	}
	type iface struct {
		Origins []summary.OriginFact `json:"o"`
		Flows   []summary.FlowEdge   `json:"f"`
		Sinks   []summary.SinkEdge   `json:"s"`
	}
	ba, e1 := json.Marshal(iface{Origins: a.Origins, Flows: a.Flows, Sinks: a.Sinks})
	bb, e2 := json.Marshal(iface{Origins: b.Origins, Flows: b.Flows, Sinks: b.Sinks})
	return e1 == nil && e2 == nil && bytes.Equal(ba, bb)
}

func publishCacheUpdate(
	store *Store,
	envID string,
	lp *frontend.LoweredProgram,
	newDescs map[string]FuncDescriptor,
	res *summary.Result,
	reusedHashes map[string]string,
	manifest *frontend.FrontendManifest,
	rr *RunResult,
) {
	if store == nil || hasTruncationReason(res.Reasons) {
		return
	}
	newIdx := &CacheIndex{
		SchemaVersion: CacheSchemaVersion,
		EnvIdentity:   envID,
		Functions:     make(map[string]IndexEntry, len(lp.Funcs)),
	}
	keepHashes := map[string]bool{}
	bp := store.NewBatch()
	defer bp.Abort()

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
		h, pubErr := bp.StageObject(envID, sum, newDescs[id].DepsOut)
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
	manifestHash := ""
	if pubOK && manifest != nil {
		mh, merr := bp.StageManifest(envID, manifest)
		if merr != nil {
			pubOK = false
			rr.CacheWarning = "cache manifest publication interrupted: " + merr.Error()
		} else {
			manifestHash = mh
			newIdx.ManifestHash = mh
		}
	}
	if pubOK && (publishedNew || rr.CacheFallback || manifestHash != "" || len(newIdx.Functions) != len(reusedHashes)) {
		if commitErr := bp.Commit(); commitErr != nil {
			rr.CacheWarning = "cache batch commit interrupted: " + commitErr.Error()
			return
		}
		if idxErr := store.PublishIndex(newIdx); idxErr != nil {
			rr.CacheWarning = "cache index publication interrupted: " + idxErr.Error()
		} else {
			if publishedNew {
				_ = store.Evict(keepHashes)
			}
			if manifestHash != "" {
				store.PruneManifests(manifestHash)
			}
		}
	}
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
	return AnalyzeIncrementalWithManifest(ctx, lp, nil, pol, maxWork, store)
}

// AnalyzeIncrementalWithManifest runs interprocedural analysis backed by Store and
// publishes an optional FrontendManifest alongside the updated index.
func AnalyzeIncrementalWithManifest(
	ctx context.Context,
	lp *frontend.LoweredProgram,
	manifest *frontend.FrontendManifest,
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
					if lp.Funcs[id].Fn == nil {
						return nil, ErrNeedFullLoad
					}
				}
			}
		}
	}
	if store == nil || rr.CacheFallback {
		for _, id := range lp.SortedFuncIDs {
			if lp.Funcs[id].Fn == nil {
				return nil, ErrNeedFullLoad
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
	// AUD-10: when cache reuse occurred and cumulative cold-equivalent work reaches maxWork
	// or any work_budget truncation occurred, fall back cleanly to cold analysis so partial
	// findings and work_budget status match cold byte-for-byte (INV-4 / AC-013).
	if len(reused) > 0 && (res.EquivalentWork >= maxWork || hasTruncationReason(res.Reasons)) {
		for _, id := range lp.SortedFuncIDs {
			if lp.Funcs[id].Fn == nil {
				return nil, ErrNeedFullLoad
			}
		}
		res, err = summary.Analyze(ctx, lp, pol, summary.Options{
			MaxWork:         maxWork,
			ReusedSummaries: nil,
		})
		if err != nil {
			return nil, err
		}
		rr.CacheFallback = true
		rr.InvalidatedCount = len(lp.Funcs)
		reusedHashes = map[string]string{}
	}
	rr.Summary = res

	// Publish newly computed summaries to cache ONLY if run did NOT hit work_budget or
	// cancellation (never cache partial budget-truncated summaries!).
	publishCacheUpdate(store, envID, lp, newDescs, res, reusedHashes, manifest, rr)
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
