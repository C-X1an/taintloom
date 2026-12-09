package frontend

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/gcexportdata"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

const FrontendManifestVersion = 1

// emptySHA256 is sha256("") — used to verify zero dynamic targets and zero global initializers.
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// ErrFastPathIneligible indicates the incremental frontend cannot soundly reuse cached
// package metadata for this edit and the caller must fall back to full isolated Load+Lower.
var ErrFastPathIneligible = errors.New("incremental frontend fast-path ineligible; fall back to full load")

// FileMeta stores the verified declaration surface and stub for one snapshotted Go file.
type FileMeta struct {
	RelPath    string   `json:"rel_path"`
	PkgPath    string   `json:"pkg_path"`
	SHA256     string   `json:"sha256"`
	DeclDigest string   `json:"decl_digest"`
	DeclStub   string   `json:"decl_stub"`
	FuncIDs    []string `json:"func_ids"`
}

// PkgMeta records the package layout and imports for one in-module Go package.
type PkgMeta struct {
	PkgPath string   `json:"pkg_path"`
	Name    string   `json:"name"`
	Files   []string `json:"files"`
	Imports []string `json:"imports"`
}

// FuncMeta stores the cached metadata header for one function (used when its SSA is skipped).
type FuncMeta struct {
	ID            string   `json:"id"`
	PkgPath       string   `json:"pkg_path"`
	File          string   `json:"file"`
	BodyHash      string   `json:"body_hash"`
	HasReceiver   bool     `json:"has_receiver"`
	ParamCount    int      `json:"param_count"`
	ResultCount   int      `json:"result_count"`
	Variadic      bool     `json:"variadic"`
	DirectCallees []string `json:"direct_callees"`
}

// FrontendManifest is a checksummed, disposable cache artifact that enables sound
// file-level incremental typechecking/SSA on body-only edits while falling back to
// full isolated packages.Load on any structural, signature, import, or dynamic change.
type FrontendManifest struct {
	Version             int               `json:"version"`
	ModulePath          string            `json:"module_path"`
	GoModSHA256         string            `json:"go_mod_sha256"`
	GoSumSHA256         string            `json:"go_sum_sha256"`
	Toolchain           ToolchainInfo     `json:"toolchain"`
	DynamicUniverseHash string            `json:"dynamic_universe_hash"`
	GlobalsInitHash     string            `json:"globals_init_hash"`
	FastPathEligible    bool              `json:"fast_path_eligible"`
	AllSnapshotFiles    map[string]string `json:"all_snapshot_files"`
	Packages            []PkgMeta         `json:"packages"`
	Files               []FileMeta        `json:"files"`
	Funcs               []FuncMeta        `json:"funcs"`
	ExtExportData       map[string][]byte `json:"ext_export_data,omitempty"`
}

// BuildManifest extracts a deterministic FrontendManifest from a full Load+Lower run.
func BuildManifest(loaded *LoadedPackages, lp *LoweredProgram) *FrontendManifest {
	if loaded == nil || lp == nil || loaded.Snapshot == nil {
		return nil
	}
	snap := loaded.Snapshot
	m := &FrontendManifest{
		Version:             FrontendManifestVersion,
		ModulePath:          snap.ModulePath,
		GoModSHA256:         snap.GoModSHA256,
		GoSumSHA256:         snap.GoSumSHA256,
		Toolchain:           loaded.Toolchain,
		DynamicUniverseHash: lp.DynamicUniverseHash,
		GlobalsInitHash:     lp.GlobalsInitHash,
		FastPathEligible:    true,
		AllSnapshotFiles:    make(map[string]string, len(snap.Files)),
		ExtExportData:       map[string][]byte{},
	}
	if m.Toolchain.BuildTags == nil {
		m.Toolchain.BuildTags = []string{}
	}
	fileHashes := make(map[string]string, len(snap.Files))
	for _, fr := range snap.Files {
		m.AllSnapshotFiles[fr.RelPath] = fr.SHA256
		fileHashes[fr.RelPath] = fr.SHA256
	}

	// Fast-path requires clean complete load with zero dynamic/interface targets,
	// zero non-trivial global initializers, and zero diagnostics.
	if len(loaded.Diagnostics) > 0 || len(lp.Diagnostics) > 0 ||
		len(lp.DynamicTargets) > 0 ||
		lp.DynamicUniverseHash != emptySHA256 ||
		lp.GlobalsInitHash != emptySHA256 {
		m.FastPathEligible = false
	}

	// Collect per-file function IDs and check for generics/synthetics that require full RTA.
	funcsByFile := map[string][]string{}
	for _, id := range lp.SortedFuncIDs {
		fu := lp.Funcs[id]
		if fu == nil {
			continue
		}
		if fu.Fn != nil {
			if fu.Fn.TypeParams().Len() > 0 || fu.Fn.Origin() != nil || fu.Fn.Parent() != nil ||
				(fu.Fn.Synthetic != "" && fu.Fn.Synthetic != "package initializer") ||
				strings.Contains(id, "$bound") || strings.Contains(id, "$thunk") {
				m.FastPathEligible = false
			}
		}
		m.Funcs = append(m.Funcs, FuncMeta{
			ID:            fu.ID,
			PkgPath:       fu.PkgPath,
			File:          fu.Span.File,
			BodyHash:      fu.BodyHash,
			HasReceiver:   fu.HasReceiver,
			ParamCount:    fu.ParamCount,
			ResultCount:   fu.ResultCount,
			Variadic:      fu.Variadic,
			DirectCallees: append([]string(nil), fu.DirectCallees...),
		})
		if fu.Span.File != "" {
			funcsByFile[fu.Span.File] = append(funcsByFile[fu.Span.File], fu.ID)
		}
	}

	isModPkg := func(pkgPath string) bool {
		return pkgPath == snap.ModulePath || strings.HasPrefix(pkgPath, snap.ModulePath+"/")
	}

	seenPkgs := map[string]bool{}
	packages.Visit(loaded.Packages, func(p *packages.Package) bool {
		if p == nil || p.Types == nil || !isModPkg(p.PkgPath) || seenPkgs[p.PkgPath] {
			return true
		}
		seenPkgs[p.PkgPath] = true
		var pkgFiles []string
		var pkgImports []string
		for impPath, impPkg := range p.Imports {
			pkgImports = append(pkgImports, impPath)
			if !isModPkg(impPath) && m.FastPathEligible {
				if _, already := m.ExtExportData[impPath]; !already {
					if impPkg == nil || impPkg.Types == nil {
						m.FastPathEligible = false
					} else {
						var buf bytes.Buffer
						if err := gcexportdata.Write(&buf, p.Fset, impPkg.Types); err != nil {
							m.FastPathEligible = false
						} else {
							m.ExtExportData[impPath] = buf.Bytes()
						}
					}
				}
			}
		}
		sort.Strings(pkgImports)

		for _, af := range p.Syntax {
			if af == nil {
				continue
			}
			pos := p.Fset.Position(af.Package)
			rel, err := filepath.Rel(snap.SnapDir, pos.Filename)
			if err != nil || strings.HasPrefix(rel, "..") {
				m.FastPathEligible = false
				continue
			}
			relSlash := filepath.ToSlash(rel)
			pkgFiles = append(pkgFiles, relSlash)
			raw, rerr := readRegularBounded(pos.Filename, DefaultLimits().MaxFileBytes)
			if rerr != nil {
				m.FastPathEligible = false
				continue
			}
			digest, stub, eligible := extractDeclDigestAndStub(p.Fset, af, raw)
			if !eligible {
				m.FastPathEligible = false
			}
			fids := append([]string(nil), funcsByFile[relSlash]...)
			sort.Strings(fids)
			m.Files = append(m.Files, FileMeta{
				RelPath:    relSlash,
				PkgPath:    p.PkgPath,
				SHA256:     fileHashes[relSlash],
				DeclDigest: digest,
				DeclStub:   stub,
				FuncIDs:    fids,
			})
		}
		sort.Strings(pkgFiles)
		m.Packages = append(m.Packages, PkgMeta{
			PkgPath: p.PkgPath,
			Name:    p.Name,
			Files:   pkgFiles,
			Imports: pkgImports,
		})
		return true
	}, nil)

	sort.Slice(m.Packages, func(i, j int) bool { return m.Packages[i].PkgPath < m.Packages[j].PkgPath })
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].RelPath < m.Files[j].RelPath })
	if !m.FastPathEligible {
		// Drop bulky stubs/export data when ineligible to keep manifest small.
		for i := range m.Files {
			m.Files[i].DeclStub = ""
		}
		m.ExtExportData = nil
	}
	return m
}

// FastSession holds incremental parsing/typechecking/SSA state across Phase 1
// (changed files) and optional Phase 2 (unchanged caller files when a callee's
// summary interface actually changed).
type FastSession struct {
	Snap          *Snapshot
	Toolchain     ToolchainInfo
	Manifest      *FrontendManifest
	NewFileHashes map[string]string
	ChangedFiles  map[string]bool
	ChangedFuncs  map[string]*FuncUnit

	fset          *token.FileSet
	parsedFull    map[string]*ast.File
	fullFiles     map[string]bool
	pkgByPath     map[string]PkgMeta
	fileMetaByRel map[string]FileMeta
	checkedPkgs   map[string]*types.Package
	extPkgs       map[string]*types.Package
	createdExtSSA map[string]bool
	ssaBuiltPkgs  map[string]bool
	prog          *ssa.Program
	realizedFuncs map[string]*FuncUnit
}

// StartFastSession validates that snap is eligible for incremental frontend reuse
// against manifest, parses/typechecks/SSA-lowers ONLY the edited .go files (Phase 1),
// and returns a FastSession ready for early-cutoff summary evaluation.
func StartFastSession(snap *Snapshot, tc ToolchainInfo, manifest *FrontendManifest) (*FastSession, error) {
	if snap == nil || manifest == nil || manifest.Version != FrontendManifestVersion || !manifest.FastPathEligible {
		return nil, ErrFastPathIneligible
	}
	if len(snap.PreDiagnostics) > 0 {
		return nil, ErrFastPathIneligible
	}
	if manifest.ModulePath != snap.ModulePath ||
		manifest.GoModSHA256 != snap.GoModSHA256 ||
		manifest.GoSumSHA256 != snap.GoSumSHA256 ||
		manifest.Toolchain.GoVersion != tc.GoVersion ||
		manifest.Toolchain.XToolsVersion != tc.XToolsVersion ||
		manifest.Toolchain.GOOS != tc.GOOS ||
		manifest.Toolchain.GOARCH != tc.GOARCH ||
		!equalStringSlice(manifest.Toolchain.BuildTags, tc.BuildTags) {
		return nil, ErrFastPathIneligible
	}

	if len(snap.Files) != len(manifest.AllSnapshotFiles) {
		return nil, ErrFastPathIneligible
	}
	fileMetaByRel := make(map[string]FileMeta, len(manifest.Files))
	for _, fm := range manifest.Files {
		fileMetaByRel[fm.RelPath] = fm
	}
	pkgByPath := make(map[string]PkgMeta, len(manifest.Packages))
	for _, pm := range manifest.Packages {
		pkgByPath[pm.PkgPath] = pm
	}
	changedGoFiles := map[string]bool{}
	newFileHashes := make(map[string]string, len(snap.Files))
	for _, fr := range snap.Files {
		newFileHashes[fr.RelPath] = fr.SHA256
		oldHash, existed := manifest.AllSnapshotFiles[fr.RelPath]
		if !existed {
			return nil, ErrFastPathIneligible
		}
		if oldHash == fr.SHA256 {
			continue
		}
		if _, isTrackedGo := fileMetaByRel[fr.RelPath]; !isTrackedGo {
			return nil, ErrFastPathIneligible
		}
		changedGoFiles[fr.RelPath] = true
	}

	fset := token.NewFileSet()
	fs := &FastSession{
		Snap:          snap,
		Toolchain:     tc,
		Manifest:      manifest,
		NewFileHashes: newFileHashes,
		ChangedFiles:  changedGoFiles,
		ChangedFuncs:  map[string]*FuncUnit{},
		fset:          fset,
		parsedFull:    map[string]*ast.File{},
		fullFiles:     map[string]bool{},
		pkgByPath:     pkgByPath,
		fileMetaByRel: fileMetaByRel,
		checkedPkgs:   map[string]*types.Package{},
		extPkgs:       map[string]*types.Package{},
		createdExtSSA: map[string]bool{},
		ssaBuiltPkgs:  map[string]bool{},
		prog:          ssa.NewProgram(fset, ssa.InstantiateGenerics),
		realizedFuncs: map[string]*FuncUnit{},
	}
	if len(changedGoFiles) == 0 {
		return fs, nil
	}

	// Parse ONLY the changed Go files and verify identical declaration digests & clean AST bodies.
	for rel := range changedGoFiles {
		absPath := filepath.Join(snap.SnapDir, filepath.FromSlash(rel))
		raw, err := readRegularBounded(absPath, DefaultLimits().MaxFileBytes)
		if err != nil {
			return nil, ErrFastPathIneligible
		}
		af, err := parser.ParseFile(fset, absPath, raw, parser.ParseComments)
		if err != nil {
			return nil, ErrFastPathIneligible
		}
		newDigest, _, eligible := extractDeclDigestAndStub(fset, af, raw)
		if !eligible || newDigest != fileMetaByRel[rel].DeclDigest {
			return nil, ErrFastPathIneligible
		}
		if bodyHasUnsupportedOrDynamicAST(af) {
			return nil, ErrFastPathIneligible
		}
		fs.parsedFull[rel] = af
		fs.fullFiles[rel] = true
	}

	if err := fs.buildPackagesForFiles(changedGoFiles); err != nil {
		return nil, ErrFastPathIneligible
	}
	for id, fu := range fs.realizedFuncs {
		fs.ChangedFuncs[id] = fu
	}
	return fs, nil
}

// MaterializeFiles parses, type-checks, and builds SSA ONLY for additional unchanged
// files (e.g., invalidated callers like main.go) reusing already-checked packages.
func (fs *FastSession) MaterializeFiles(extraFiles map[string]bool) error {
	toBuild := map[string]bool{}
	for rel := range extraFiles {
		if fs.fullFiles[rel] {
			continue
		}
		fm, ok := fs.fileMetaByRel[rel]
		if !ok {
			return ErrFastPathIneligible
		}
		// If a package was already checked with stubs in Phase 1 and now needs another
		// file materialized inside that same package, fall back cleanly to full load.
		if fs.checkedPkgs[fm.PkgPath] != nil {
			return ErrFastPathIneligible
		}
		absPath := filepath.Join(fs.Snap.SnapDir, filepath.FromSlash(rel))
		raw, err := readRegularBounded(absPath, DefaultLimits().MaxFileBytes)
		if err != nil {
			return ErrFastPathIneligible
		}
		af, err := parser.ParseFile(fs.fset, absPath, raw, parser.ParseComments)
		if err != nil {
			return ErrFastPathIneligible
		}
		fs.parsedFull[rel] = af
		fs.fullFiles[rel] = true
		toBuild[rel] = true
	}
	if len(toBuild) == 0 {
		return nil
	}
	return fs.buildPackagesForFiles(toBuild)
}

// BuildLoweredProgram constructs a LoweredProgram combining realized SSA FuncUnits
// with verified cached FuncUnit headers for untouched functions.
func (fs *FastSession) BuildLoweredProgram() (*LoweredProgram, *FrontendManifest, error) {
	lp := buildMetadataOnlyLP(fs.Snap, fs.Toolchain, fs.Manifest)
	lp.Prog = fs.prog
	for id, fu := range fs.realizedFuncs {
		if len(fu.Diagnostics) > 0 {
			return nil, nil, ErrFastPathIneligible
		}
		if _, existed := lp.Funcs[id]; !existed {
			return nil, nil, ErrFastPathIneligible
		}
		lp.Funcs[id] = fu
	}
	lp.SortedFuncIDs = make([]string, 0, len(lp.Funcs))
	for id := range lp.Funcs {
		lp.SortedFuncIDs = append(lp.SortedFuncIDs, id)
	}
	sort.Strings(lp.SortedFuncIDs)
	updated := cloneManifestWithHashes(fs.Manifest, fs.Toolchain, fs.NewFileHashes, lp.Funcs)
	return lp, updated, nil
}

func (fs *FastSession) buildPackagesForFiles(targetFiles map[string]bool) error {
	ssaPkgSet := map[string]bool{}
	for rel := range targetFiles {
		if fm, ok := fs.fileMetaByRel[rel]; ok {
			ssaPkgSet[fm.PkgPath] = true
		}
	}
	neededPkgs := map[string]bool{}
	var markDeps func(p string)
	markDeps = func(p string) {
		if neededPkgs[p] || fs.checkedPkgs[p] != nil {
			return
		}
		pm, ok := fs.pkgByPath[p]
		if !ok {
			return
		}
		neededPkgs[p] = true
		for _, imp := range pm.Imports {
			if _, inMod := fs.pkgByPath[imp]; inMod {
				markDeps(imp)
			}
		}
	}
	for p := range ssaPkgSet {
		markDeps(p)
	}

	var topo []string
	visited := map[string]int{}
	var dfs func(p string) error
	dfs = func(p string) error {
		if visited[p] == 2 {
			return nil
		}
		if visited[p] == 1 {
			return ErrFastPathIneligible
		}
		visited[p] = 1
		pm := fs.pkgByPath[p]
		for _, imp := range pm.Imports {
			if neededPkgs[imp] {
				if err := dfs(imp); err != nil {
					return err
				}
			}
		}
		visited[p] = 2
		topo = append(topo, p)
		return nil
	}
	neededSorted := make([]string, 0, len(neededPkgs))
	for p := range neededPkgs {
		neededSorted = append(neededSorted, p)
	}
	sort.Strings(neededSorted)
	for _, p := range neededSorted {
		if err := dfs(p); err != nil {
			return err
		}
	}

	imp := &fastImporter{
		fset:        fs.fset,
		checkedPkgs: fs.checkedPkgs,
		extPkgs:     fs.extPkgs,
		extData:     fs.Manifest.ExtExportData,
	}

	var newSSAPkgs []*ssa.Package
	for _, pkgPath := range topo {
		pm := fs.pkgByPath[pkgPath]
		var astFiles []*ast.File
		for _, rel := range pm.Files {
			if fs.fullFiles[rel] {
				af := fs.parsedFull[rel]
				if af == nil {
					return ErrFastPathIneligible
				}
				astFiles = append(astFiles, af)
			} else {
				fm := fs.fileMetaByRel[rel]
				stubPath := filepath.Join(fs.Snap.SnapDir, filepath.FromSlash(rel))
				af, err := parser.ParseFile(fs.fset, stubPath, fm.DeclStub, 0)
				if err != nil {
					return ErrFastPathIneligible
				}
				astFiles = append(astFiles, af)
			}
		}

		info := &types.Info{
			Types:      map[ast.Expr]types.TypeAndValue{},
			Defs:       map[*ast.Ident]types.Object{},
			Uses:       map[*ast.Ident]types.Object{},
			Implicits:  map[ast.Node]types.Object{},
			Instances:  map[*ast.Ident]types.Instance{},
			Selections: map[*ast.SelectorExpr]*types.Selection{},
			Scopes:     map[ast.Node]*types.Scope{},
		}
		tcfg := &types.Config{
			Importer:                 imp,
			DisableUnusedImportCheck: true,
		}
		tp, err := tcfg.Check(pkgPath, fs.fset, astFiles, info)
		if err != nil {
			return err
		}
		fs.checkedPkgs[pkgPath] = tp

		for _, ext := range tp.Imports() {
			if _, inMod := fs.pkgByPath[ext.Path()]; !inMod && !fs.createdExtSSA[ext.Path()] {
				fs.createdExtSSA[ext.Path()] = true
				fs.prog.CreatePackage(ext, nil, nil, true)
			}
		}
		if ssaPkgSet[pkgPath] {
			sp := fs.prog.CreatePackage(tp, astFiles, info, true)
			newSSAPkgs = append(newSSAPkgs, sp)
			fs.ssaBuiltPkgs[pkgPath] = true
		} else {
			fs.prog.CreatePackage(tp, nil, nil, true)
		}
	}

	for _, sp := range newSSAPkgs {
		sp.Build()
	}

	tmpLP := &LoweredProgram{
		Snapshot:       fs.Snap,
		Toolchain:      fs.Toolchain,
		Prog:           fs.prog,
		Funcs:          map[string]*FuncUnit{},
		DynamicTargets: map[ssa.CallInstruction][]string{},
	}
	seenFn := map[*ssa.Function]bool{}
	for _, sp := range newSSAPkgs {
		var collectAndLower func(f *ssa.Function) error
		collectAndLower = func(f *ssa.Function) error {
			if f == nil || seenFn[f] {
				return nil
			}
			seenFn[f] = true
			span := tmpLP.SpanForPos(f.Pos())
			if !targetFiles[span.File] {
				return nil
			}
			for _, blk := range f.Blocks {
				for _, ins := range blk.Instrs {
					switch x := ins.(type) {
					case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.TypeAssert,
						*ssa.MakeClosure, *ssa.Go, *ssa.Send, *ssa.Select, *ssa.MakeChan:
						return ErrFastPathIneligible
					case *ssa.Call:
						cc := x.Common()
						if _, isBuiltin := cc.Value.(*ssa.Builtin); !isBuiltin && cc.StaticCallee() == nil {
							return ErrFastPathIneligible
						}
					case *ssa.Defer:
						cc := x.Common()
						if _, isBuiltin := cc.Value.(*ssa.Builtin); !isBuiltin && cc.StaticCallee() == nil {
							return ErrFastPathIneligible
						}
					}
				}
			}
			id := CanonicalSSAFunc(f)
			sig := f.Signature
			hasRecv := sig != nil && sig.Recv() != nil
			paramCount, resultCount, variadic := 0, 0, false
			if sig != nil {
				paramCount = sig.Params().Len()
				resultCount = sig.Results().Len()
				variadic = sig.Variadic()
			}
			fu := &FuncUnit{
				ID:          id,
				PkgPath:     sp.Pkg.Path(),
				Fn:          f,
				Span:        span,
				HasReceiver: hasRecv,
				ParamCount:  paramCount,
				ResultCount: resultCount,
				Variadic:    variadic,
			}
			callees := map[string]bool{}
			for _, blk := range f.Blocks {
				for _, ins := range blk.Instrs {
					tmpLP.inspectInstr(fu, ins, callees)
				}
			}
			for c := range callees {
				fu.DirectCallees = append(fu.DirectCallees, c)
			}
			sort.Strings(fu.DirectCallees)
			fu.Diagnostics = SortDiagnostics(fu.Diagnostics)
			fu.BodyHash = hashFuncBody(tmpLP, fu)
			fs.realizedFuncs[id] = fu
			for _, anon := range f.AnonFuncs {
				if err := collectAndLower(anon); err != nil {
					return err
				}
			}
			return nil
		}
		for _, mem := range sp.Members {
			switch m := mem.(type) {
			case *ssa.Function:
				if err := collectAndLower(m); err != nil {
					return err
				}
			case *ssa.Type:
				for _, mset := range []*types.MethodSet{
					fs.prog.MethodSets.MethodSet(m.Type()),
					fs.prog.MethodSets.MethodSet(types.NewPointer(m.Type())),
				} {
					for i := 0; i < mset.Len(); i++ {
						if mf := fs.prog.MethodValue(mset.At(i)); mf != nil {
							if err := collectAndLower(mf); err != nil {
								return err
							}
						}
					}
				}
			}
		}
	}
	return nil
}

// FastLowerIncremental is a convenience wrapper running both phases of FastSession.
func FastLowerIncremental(
	snap *Snapshot,
	tc ToolchainInfo,
	manifest *FrontendManifest,
	computeInvalidated func(changedDescs map[string]FuncMeta) map[string]bool,
) (*LoweredProgram, *FrontendManifest, error) {
	fs, err := StartFastSession(snap, tc, manifest)
	if err != nil {
		return nil, nil, err
	}
	if len(fs.ChangedFiles) == 0 {
		return fs.BuildLoweredProgram()
	}
	changedMeta := make(map[string]FuncMeta, len(fs.ChangedFuncs))
	for id, fu := range fs.ChangedFuncs {
		if len(fu.Diagnostics) > 0 {
			return nil, nil, ErrFastPathIneligible
		}
		changedMeta[id] = FuncMeta{
			ID:            fu.ID,
			PkgPath:       fu.PkgPath,
			File:          fu.Span.File,
			BodyHash:      fu.BodyHash,
			HasReceiver:   fu.HasReceiver,
			ParamCount:    fu.ParamCount,
			ResultCount:   fu.ResultCount,
			Variadic:      fu.Variadic,
			DirectCallees: append([]string(nil), fu.DirectCallees...),
		}
	}
	invalidated := computeInvalidated(changedMeta)
	funcFileByID := make(map[string]string, len(manifest.Funcs))
	for _, fm := range manifest.Funcs {
		funcFileByID[fm.ID] = fm.File
	}
	extraFiles := map[string]bool{}
	for id := range invalidated {
		if _, already := fs.ChangedFuncs[id]; already {
			continue
		}
		rel := funcFileByID[id]
		if rel == "" {
			if strings.HasSuffix(id, ".init") {
				continue
			}
			return nil, nil, ErrFastPathIneligible
		}
		extraFiles[rel] = true
	}
	if err := fs.MaterializeFiles(extraFiles); err != nil {
		return nil, nil, err
	}
	return fs.BuildLoweredProgram()
}

type fastImporter struct {
	fset        *token.FileSet
	checkedPkgs map[string]*types.Package
	extPkgs     map[string]*types.Package
	extData     map[string][]byte
}

func (fi *fastImporter) Import(path string) (*types.Package, error) {
	if p, ok := fi.checkedPkgs[path]; ok {
		return p, nil
	}
	if p, ok := fi.extPkgs[path]; ok {
		return p, nil
	}
	raw, ok := fi.extData[path]
	if !ok {
		return nil, fmt.Errorf("external package %s not in cached export data", path)
	}
	p, err := gcexportdata.Read(bytes.NewReader(raw), fi.fset, fi.extPkgs, path)
	if err != nil {
		return nil, err
	}
	fi.extPkgs[path] = p
	return p, nil
}

func buildMetadataOnlyLP(snap *Snapshot, tc ToolchainInfo, m *FrontendManifest) *LoweredProgram {
	lp := &LoweredProgram{
		Snapshot:            snap,
		Toolchain:           tc,
		Funcs:               make(map[string]*FuncUnit, len(m.Funcs)),
		DynamicTargets:      map[ssa.CallInstruction][]string{},
		DynamicUniverseHash: m.DynamicUniverseHash,
		GlobalsInitHash:     m.GlobalsInitHash,
		PackageCount:        len(m.Packages),
		Diagnostics:         []Diagnostic{},
	}
	for _, fm := range m.Funcs {
		lp.Funcs[fm.ID] = &FuncUnit{
			ID:            fm.ID,
			PkgPath:       fm.PkgPath,
			Span:          Span{File: fm.File},
			BodyHash:      fm.BodyHash,
			HasReceiver:   fm.HasReceiver,
			ParamCount:    fm.ParamCount,
			ResultCount:   fm.ResultCount,
			Variadic:      fm.Variadic,
			DirectCallees: append([]string(nil), fm.DirectCallees...),
		}
		lp.SortedFuncIDs = append(lp.SortedFuncIDs, fm.ID)
	}
	sort.Strings(lp.SortedFuncIDs)
	return lp
}

func cloneManifestWithHashes(
	old *FrontendManifest,
	tc ToolchainInfo,
	newFileHashes map[string]string,
	updatedFuncs map[string]*FuncUnit,
) *FrontendManifest {
	cp := *old
	cp.Toolchain = tc
	if cp.Toolchain.BuildTags == nil {
		cp.Toolchain.BuildTags = []string{}
	}
	cp.AllSnapshotFiles = make(map[string]string, len(newFileHashes))
	for k, v := range newFileHashes {
		cp.AllSnapshotFiles[k] = v
	}
	cp.Files = make([]FileMeta, len(old.Files))
	for i, fm := range old.Files {
		fm.SHA256 = newFileHashes[fm.RelPath]
		cp.Files[i] = fm
	}
	cp.Funcs = make([]FuncMeta, len(old.Funcs))
	for i, fm := range old.Funcs {
		if updatedFuncs != nil {
			if fu, ok := updatedFuncs[fm.ID]; ok && fu != nil {
				fm.BodyHash = fu.BodyHash
				fm.DirectCallees = append([]string(nil), fu.DirectCallees...)
			}
		}
		cp.Funcs[i] = fm
	}
	return &cp
}

// extractDeclDigestAndStub hashes all package-level declarations, imports, build
// constraints, and function signatures, and synthesizes a minimal body-stubbed
// Go source file for fast type-checking of unchanged sibling files.
func extractDeclDigestAndStub(fset *token.FileSet, af *ast.File, raw []byte) (string, string, bool) {
	if af == nil {
		return "", "", false
	}
	var buildLines []string
	for _, line := range strings.Split(string(raw), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "//go:build") || strings.HasPrefix(trim, "// +build") {
			buildLines = append(buildLines, trim)
		} else if strings.HasPrefix(trim, "//go:") {
			// Special compiler directives (//go:linkname, //go:embed, //go:cgo_*, etc.) fall back to full load.
			return "", "", false
		}
	}

	// Reject dot imports or user init() or generic declarations from fast-path.
	for _, imp := range af.Imports {
		if imp.Name != nil && imp.Name.Name == "." {
			return "", "", false
		}
	}

	// Build a shallow copy of af with all function bodies replaced by `{ panic("") }`.
	stubFile := &ast.File{
		Name:    af.Name,
		Imports: af.Imports,
	}
	h := sha256.New()
	fmt.Fprintf(h, "pkg=%s\n", af.Name.Name)
	for _, bl := range buildLines {
		fmt.Fprintf(h, "build=%s\n", bl)
	}

	// Collect package-level imports & declarations canonically.
	var impLines []string
	for _, imp := range af.Imports {
		alias := ""
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		impLines = append(impLines, alias+" "+imp.Path.Value)
	}
	sort.Strings(impLines)
	for _, il := range impLines {
		fmt.Fprintf(h, "imp=%s\n", il)
	}

	panicBody := &ast.BlockStmt{
		List: []ast.Stmt{
			&ast.ExprStmt{
				X: &ast.CallExpr{
					Fun:  ast.NewIdent("panic"),
					Args: []ast.Expr{&ast.BasicLit{Kind: token.STRING, Value: `""`}},
				},
			},
		},
	}

	// Track identifiers referenced in top-level declarations/signatures to keep only needed imports in DeclStub.
	usedIdents := map[string]bool{}
	collectSelectorPkgs := func(n ast.Node) {
		if n == nil {
			return
		}
		ast.Inspect(n, func(cur ast.Node) bool {
			if sel, ok := cur.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok {
					usedIdents[id.Name] = true
				}
			}
			return true
		})
	}

	var keptImportSpecs []ast.Spec
	for _, decl := range af.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			if d.Tok == token.IMPORT {
				continue
			}
			if d.Tok == token.VAR {
				// Top-level package variables may trigger init logic -> fall back to full load.
				return "", "", false
			}
			for _, spec := range d.Specs {
				if ts, ok := spec.(*ast.TypeSpec); ok && ts.TypeParams != nil && len(ts.TypeParams.List) > 0 {
					return "", "", false
				}
			}
			collectSelectorPkgs(d)
			stubFile.Decls = append(stubFile.Decls, d)
			var buf bytes.Buffer
			if err := format.Node(&buf, fset, d); err != nil {
				return "", "", false
			}
			h.Write([]byte("gen:\n"))
			h.Write(buf.Bytes())
			h.Write([]byte{'\n'})

		case *ast.FuncDecl:
			if d.Name.Name == "init" {
				return "", "", false
			}
			if d.Type != nil && d.Type.TypeParams != nil && len(d.Type.TypeParams.List) > 0 {
				return "", "", false
			}
			if d.Body == nil {
				// Bodyless/assembly extern -> fall back to full load.
				return "", "", false
			}
			if d.Recv != nil {
				collectSelectorPkgs(d.Recv)
			}
			if d.Type != nil {
				collectSelectorPkgs(d.Type)
			}
			stubFn := &ast.FuncDecl{
				Recv: d.Recv,
				Name: d.Name,
				Type: d.Type,
				Body: panicBody,
			}
			stubFile.Decls = append(stubFile.Decls, stubFn)
			sigOnly := &ast.FuncDecl{
				Recv: d.Recv,
				Name: d.Name,
				Type: d.Type,
			}
			var buf bytes.Buffer
			if err := format.Node(&buf, fset, sigOnly); err != nil {
				return "", "", false
			}
			h.Write([]byte("fn:\n"))
			h.Write(buf.Bytes())
			h.Write([]byte{'\n'})
		}
	}

	// Keep only imports referenced in top-level declarations/signatures inside DeclStub.
	for _, imp := range af.Imports {
		pkgRef := ""
		if imp.Name != nil {
			pkgRef = imp.Name.Name
		} else if unq, err := strconv.Unquote(imp.Path.Value); err == nil {
			parts := strings.Split(unq, "/")
			pkgRef = parts[len(parts)-1]
		}
		if pkgRef != "" && usedIdents[pkgRef] {
			keptImportSpecs = append(keptImportSpecs, imp)
		}
	}
	if len(keptImportSpecs) > 0 {
		impDecl := &ast.GenDecl{Tok: token.IMPORT, Specs: keptImportSpecs}
		stubFile.Decls = append([]ast.Decl{impDecl}, stubFile.Decls...)
	}

	var stubBuf bytes.Buffer
	if err := format.Node(&stubBuf, fset, stubFile); err != nil {
		return "", "", false
	}
	return hex.EncodeToString(h.Sum(nil)), stubBuf.String(), true
}

func bodyHasUnsupportedOrDynamicAST(af *ast.File) bool {
	found := false
	ast.Inspect(af, func(n ast.Node) bool {
		if found || n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.GoStmt, *ast.ChanType, *ast.SendStmt, *ast.SelectStmt, *ast.InterfaceType:
			found = true
			return false
		case *ast.UnaryExpr:
			if x.Op == token.ARROW {
				found = true
				return false
			}
		case *ast.FuncLit:
			// Closures can change the function set or capture variables -> full load handles cleanly.
			found = true
			return false
		}
		return true
	})
	return found
}

func equalStringSlice(a, b []string) bool {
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
