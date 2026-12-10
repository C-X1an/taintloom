package frontend

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/C-X1an/taintloom/internal/policy"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// MaxDynamicTargets bounds interface/indirect call target fan-out.
const MaxDynamicTargets = 16

// Span identifies a deterministic module-relative source location.
type Span struct {
	File       string `json:"file"`
	Line       int    `json:"line"`
	Col        int    `json:"col"`
	ByteOffset int    `json:"byte_offset"`
}

// FuncUnit holds one in-module lowered SSA function plus its deterministic identity.
type FuncUnit struct {
	ID            string
	PkgPath       string
	Fn            *ssa.Function
	Span          Span
	BodyHash      string
	HasReceiver   bool
	ParamCount    int
	ResultCount   int
	Variadic      bool
	DirectCallees []string
	Diagnostics   []Diagnostic
}

// LoweredProgram is the typed SSA, callgraph, and coverage artifact handed to
// summary analysis and incremental invalidation.
type LoweredProgram struct {
	Snapshot            *Snapshot
	Toolchain           ToolchainInfo
	Prog                *ssa.Program
	Funcs               map[string]*FuncUnit
	SortedFuncIDs       []string
	DynamicTargets      map[ssa.CallInstruction][]string
	DynamicUniverseHash string
	GlobalsInitHash     string
	PackageCount        int
	Diagnostics         []Diagnostic
}

// Lower constructs typed SSA, resolves bounded RTA interface/indirect call
// targets, computes per-function body hashes, and emits explicit diagnostics
// for all unsupported Go features (AC-009, AC-011, AC-012).
func Lower(loaded *LoadedPackages) (*LoweredProgram, error) {
	if loaded == nil || loaded.Snapshot == nil {
		return nil, fmt.Errorf("loaded packages required")
	}
	prog, ssaPkgs := ssautil.AllPackages(loaded.Packages, ssa.InstantiateGenerics)
	prog.Build()

	lp := &LoweredProgram{
		Snapshot:       loaded.Snapshot,
		Toolchain:      loaded.Toolchain,
		Prog:           prog,
		Funcs:          map[string]*FuncUnit{},
		DynamicTargets: map[ssa.CallInstruction][]string{},
		Diagnostics:    append([]Diagnostic(nil), loaded.Diagnostics...),
	}

	modPath := loaded.Snapshot.ModulePath
	isModPkg := func(pkgPath string) bool {
		return pkgPath == modPath || strings.HasPrefix(pkgPath, modPath+"/")
	}

	// Check package imports for unsupported packages (reflect, unsafe) using real
	// source file spans from AST syntax (NEW-14) and count module packages.
	modPkgCount := 0
	for _, sp := range ssaPkgs {
		if sp == nil || sp.Pkg == nil || !isModPkg(sp.Pkg.Path()) {
			continue
		}
		modPkgCount++
	}
	lp.PackageCount = modPkgCount

	seenImportPkgs := map[string]bool{}
	packages.Visit(loaded.Packages, func(p *packages.Package) bool {
		if p == nil || !isModPkg(p.PkgPath) || seenImportPkgs[p.PkgPath] {
			return true
		}
		seenImportPkgs[p.PkgPath] = true
		for _, af := range p.Syntax {
			if af == nil {
				continue
			}
			for _, imp := range af.Imports {
				if imp == nil || imp.Path == nil {
					continue
				}
				impPath, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					impPath = strings.Trim(imp.Path.Value, "\"`")
				}
				if impPath != "unsafe" && impPath != "reflect" {
					continue
				}
				pos := p.Fset.Position(imp.Pos())
				file := pos.Filename
				if loaded.Snapshot != nil && loaded.Snapshot.SnapDir != "" {
					if rel, rerr := filepath.Rel(loaded.Snapshot.SnapDir, file); rerr == nil && !strings.HasPrefix(rel, "..") {
						file = filepath.ToSlash(rel)
					} else {
						file = filepath.ToSlash(file)
					}
				}
				switch impPath {
				case "unsafe":
					lp.Diagnostics = append(lp.Diagnostics, Diagnostic{
						Code:    "unsupported:unsafe",
						Message: "package imports unsafe; memory/pointer reinterpretation is outside supported v1 subset",
						File:    file,
						Line:    pos.Line,
						Col:     pos.Column,
					})
				case "reflect":
					lp.Diagnostics = append(lp.Diagnostics, Diagnostic{
						Code:    "unsupported:reflection",
						Message: "package imports reflect; dynamic reflection is outside supported v1 subset",
						File:    file,
						Line:    pos.Line,
						Col:     pos.Column,
					})
				}
			}
		}
		return true
	}, nil)

	// Collect ALL in-module functions via ssautil.AllFunctions(prog): package funcs,
	// methods, init, closures, instantiated generic functions/methods, and synthetic
	// $bound/$thunk/promoted method wrappers belonging to the target module.
	// Uninstantiated generic templates (TypeParams > 0 && Origin == nil && Blocks == nil)
	// are excluded so they are not misreported as bodyless assembly externs.
	isModFunc := func(fn *ssa.Function) bool {
		if fn == nil {
			return false
		}
		if fn.TypeParams().Len() > 0 && fn.Origin() == nil && fn.Blocks == nil {
			return false
		}
		if fn.Pkg != nil && fn.Pkg.Pkg != nil && isModPkg(fn.Pkg.Pkg.Path()) {
			return true
		}
		if fn.Origin() != nil && fn.Origin().Pkg != nil && fn.Origin().Pkg.Pkg != nil && isModPkg(fn.Origin().Pkg.Pkg.Path()) {
			return true
		}
		if fn.Parent() != nil && fn.Parent().Pkg != nil && fn.Parent().Pkg.Pkg != nil && isModPkg(fn.Parent().Pkg.Pkg.Path()) {
			return true
		}
		if fn.Object() != nil && fn.Object().Pkg() != nil && isModPkg(fn.Object().Pkg().Path()) {
			return true
		}
		if fn.Synthetic != "" {
			if fn.Signature != nil && fn.Signature.Recv() != nil {
				if p := namedTypePkgPath(fn.Signature.Recv().Type()); p != "" && isModPkg(p) {
					return true
				}
			}
			for _, fv := range fn.FreeVars {
				if p := namedTypePkgPath(fv.Type()); p != "" && isModPkg(p) {
					return true
				}
			}
			if fn.Signature != nil && fn.Signature.Params().Len() > 0 {
				if p := namedTypePkgPath(fn.Signature.Params().At(0).Type()); p != "" && isModPkg(p) {
					return true
				}
			}
		}
		return false
	}

	var allModFns []*ssa.Function
	visited := map[*ssa.Function]bool{}
	for fn := range ssautil.AllFunctions(prog) {
		if !visited[fn] && isModFunc(fn) {
			visited[fn] = true
			allModFns = append(allModFns, fn)
		}
	}
	// Also ensure any bodyless in-module declarations (e.g. assembly externs) in sp.Members
	// are included even if unreachable from AllFunctions.
	for _, sp := range ssaPkgs {
		if sp == nil || sp.Pkg == nil || !isModPkg(sp.Pkg.Path()) {
			continue
		}
		for _, mem := range sp.Members {
			if fn, ok := mem.(*ssa.Function); ok && !visited[fn] && isModFunc(fn) {
				visited[fn] = true
				allModFns = append(allModFns, fn)
			}
		}
	}
	// Sort deterministically so function lowering and RTA roots never depend on map order.
	sort.Slice(allModFns, func(i, j int) bool {
		return CanonicalSSAFunc(allModFns[i]) < CanonicalSSAFunc(allModFns[j])
	})

	// Build RTA callgraph rooted at all non-abstract in-module functions so both
	// binaries and library modules get bounded concrete-type resolution.
	var rtaRoots []*ssa.Function
	for _, fn := range allModFns {
		if fn.Blocks != nil {
			rtaRoots = append(rtaRoots, fn)
		}
	}
	var cg *callgraph.Graph
	if len(rtaRoots) > 0 {
		res := rta.Analyze(rtaRoots, true)
		if res != nil {
			cg = res.CallGraph
		}
	}

	// Extract RTA dynamic/indirect call targets deterministically.
	universeRows := []string{}
	if cg != nil {
		for fn, node := range cg.Nodes {
			if fn == nil || !visited[fn] {
				continue
			}
			bySite := map[ssa.CallInstruction]map[string]bool{}
			for _, edge := range node.Out {
				if edge.Site == nil || edge.Callee == nil || edge.Callee.Func == nil {
					continue
				}
				// Only need dynamic/indirect map when StaticCallee is nil.
				if edge.Site.Common().StaticCallee() != nil {
					continue
				}
				cid := CanonicalSSAFunc(edge.Callee.Func)
				if bySite[edge.Site] == nil {
					bySite[edge.Site] = map[string]bool{}
				}
				bySite[edge.Site][cid] = true
			}
			for site, targetSet := range bySite {
				targets := make([]string, 0, len(targetSet))
				for t := range targetSet {
					targets = append(targets, t)
				}
				sort.Strings(targets)
				lp.DynamicTargets[site] = targets
				siteKey := CanonicalSSAFunc(fn) + "@" + site.Common().Description() + "->" + strings.Join(targets, ",")
				universeRows = append(universeRows, siteKey)
			}
		}
	}
	sort.Strings(universeRows)
	uh := sha256.New()
	for _, r := range universeRows {
		uh.Write([]byte(r))
		uh.Write([]byte{'\n'})
	}
	lp.DynamicUniverseHash = hex.EncodeToString(uh.Sum(nil))

	// Lower each in-module function into a FuncUnit with deterministic BodyHash and diagnostics.
	initHashes := []string{}
	for _, fn := range allModFns {
		id := CanonicalSSAFunc(fn)
		span := lp.SpanForPos(fn.Pos())
		sig := fn.Signature
		hasRecv := sig != nil && sig.Recv() != nil
		paramCount := 0
		resultCount := 0
		variadic := false
		if sig != nil {
			paramCount = sig.Params().Len()
			resultCount = sig.Results().Len()
			variadic = sig.Variadic()
		}
		pkgPath := ""
		if fn.Pkg != nil && fn.Pkg.Pkg != nil {
			pkgPath = fn.Pkg.Pkg.Path()
		}
		fu := &FuncUnit{
			ID:          id,
			PkgPath:     pkgPath,
			Fn:          fn,
			Span:        span,
			HasReceiver: hasRecv,
			ParamCount:  paramCount,
			ResultCount: resultCount,
			Variadic:    variadic,
		}
		callees := map[string]bool{}
		if fn.Blocks == nil && fn.Synthetic == "" {
			d := Diagnostic{
				Code:     "unsupported:assembly_extern",
				Message:  "bodyless function declaration (likely assembly/linkname) is unsupported",
				Function: id,
				File:     span.File,
				Line:     span.Line,
				Col:      span.Col,
			}
			fu.Diagnostics = append(fu.Diagnostics, d)
		}
		for _, blk := range fn.Blocks {
			for _, instr := range blk.Instrs {
				lp.inspectInstr(fu, instr, callees)
			}
		}
		for c := range callees {
			fu.DirectCallees = append(fu.DirectCallees, c)
		}
		sort.Strings(fu.DirectCallees)
		fu.Diagnostics = SortDiagnostics(fu.Diagnostics)
		fu.BodyHash = hashFuncBody(lp, fu)

		lp.Funcs[id] = fu
		lp.Diagnostics = append(lp.Diagnostics, fu.Diagnostics...)
		if strings.HasPrefix(fn.Name(), "init#") {
			// User-declared func init(): full body affects global initialization.
			initHashes = append(initHashes, id+"="+fu.BodyHash)
		} else if fn.Name() == "init" {
			// Synthetic package initializer: hash only actual global initializers
			// (stores/calls other than importedPkg.init()) so adding a stateless import
			// does not spuriously bust unrelated package summaries.
			if gh := hashSyntheticInitGlobals(lp, fu); gh != "" {
				initHashes = append(initHashes, id+"="+gh)
			}
		}
	}

	sort.Strings(initHashes)
	ih := sha256.New()
	for _, row := range initHashes {
		ih.Write([]byte(row))
		ih.Write([]byte{'\n'})
	}
	lp.GlobalsInitHash = hex.EncodeToString(ih.Sum(nil))

	lp.SortedFuncIDs = make([]string, 0, len(lp.Funcs))
	for id := range lp.Funcs {
		lp.SortedFuncIDs = append(lp.SortedFuncIDs, id)
	}
	sort.Strings(lp.SortedFuncIDs)
	lp.Diagnostics = SortDiagnostics(lp.Diagnostics)
	return lp, nil
}

// SpanForPos resolves a token.Pos into a module-relative Span.
func (lp *LoweredProgram) SpanForPos(pos token.Pos) Span {
	if !pos.IsValid() || lp.Prog == nil || lp.Prog.Fset == nil {
		return Span{}
	}
	p := lp.Prog.Fset.Position(pos)
	file := p.Filename
	if lp.Snapshot != nil && lp.Snapshot.SnapDir != "" {
		if rel, err := filepath.Rel(lp.Snapshot.SnapDir, file); err == nil && !strings.HasPrefix(rel, "..") {
			file = filepath.ToSlash(rel)
		} else {
			file = filepath.ToSlash(file)
		}
	}
	return Span{
		File:       file,
		Line:       p.Line,
		Col:        p.Column,
		ByteOffset: p.Offset,
	}
}

func (lp *LoweredProgram) inspectInstr(fu *FuncUnit, instr ssa.Instruction, callees map[string]bool) {
	span := lp.SpanForPos(instr.Pos())
	switch ins := instr.(type) {
	case *ssa.Go:
		fu.Diagnostics = append(fu.Diagnostics, Diagnostic{
			Code:     "unsupported:goroutine",
			Message:  "goroutine launch (go statement) is outside supported v1 sequential subset",
			Function: fu.ID,
			File:     span.File,
			Line:     span.Line,
			Col:      span.Col,
		})
		lp.recordCallCallees(ins, callees)
	case *ssa.MakeChan:
		fu.Diagnostics = append(fu.Diagnostics, Diagnostic{
			Code:     "unsupported:channel",
			Message:  "channel creation is outside supported v1 subset",
			Function: fu.ID,
			File:     span.File,
			Line:     span.Line,
			Col:      span.Col,
		})
	case *ssa.Send:
		fu.Diagnostics = append(fu.Diagnostics, Diagnostic{
			Code:     "unsupported:channel",
			Message:  "channel send is outside supported v1 subset",
			Function: fu.ID,
			File:     span.File,
			Line:     span.Line,
			Col:      span.Col,
		})
	case *ssa.Select:
		fu.Diagnostics = append(fu.Diagnostics, Diagnostic{
			Code:     "unsupported:channel",
			Message:  "channel select is outside supported v1 subset",
			Function: fu.ID,
			File:     span.File,
			Line:     span.Line,
			Col:      span.Col,
		})
	case *ssa.UnOp:
		if ins.Op == token.ARROW {
			fu.Diagnostics = append(fu.Diagnostics, Diagnostic{
				Code:     "unsupported:channel",
				Message:  "channel receive is outside supported v1 subset",
				Function: fu.ID,
				File:     span.File,
				Line:     span.Line,
				Col:      span.Col,
			})
		}
	case *ssa.Convert:
		if isUnsafeType(ins.Type()) || isUnsafeType(ins.X.Type()) {
			fu.Diagnostics = append(fu.Diagnostics, Diagnostic{
				Code:     "unsupported:unsafe",
				Message:  "unsafe.Pointer conversion is outside supported v1 subset",
				Function: fu.ID,
				File:     span.File,
				Line:     span.Line,
				Col:      span.Col,
			})
		}
	case *ssa.Call:
		lp.recordCallCallees(ins, callees)
		lp.checkSpecialCallee(fu, ins.Common(), span)
	case *ssa.Defer:
		lp.recordCallCallees(ins, callees)
		lp.checkSpecialCallee(fu, ins.Common(), span)
	}
}

func (lp *LoweredProgram) recordCallCallees(call ssa.CallInstruction, callees map[string]bool) {
	if sc := call.Common().StaticCallee(); sc != nil {
		callees[CanonicalSSAFunc(sc)] = true
		return
	}
	for _, tgt := range lp.DynamicTargets[call] {
		callees[tgt] = true
	}
}

func (lp *LoweredProgram) checkSpecialCallee(fu *FuncUnit, cc *ssa.CallCommon, span Span) {
	if bi, ok := cc.Value.(*ssa.Builtin); ok && bi.Name() == "recover" {
		fu.Diagnostics = append(fu.Diagnostics, Diagnostic{
			Code:     "unsupported:recover",
			Message:  "builtin recover() panic-value transfer is outside supported v1 subset",
			Function: fu.ID,
			File:     span.File,
			Line:     span.Line,
			Col:      span.Col,
		})
		return
	}
	if sc := cc.StaticCallee(); sc != nil && sc.Pkg != nil && sc.Pkg.Pkg != nil {
		// Synthetic package init calling imported stdlib package init (e.g. reflect.init)
		// has no user call site and is already covered by package import diagnostics.
		if fu.Fn.Synthetic != "" && sc.Name() == "init" {
			return
		}
		switch sc.Pkg.Pkg.Path() {
		case "reflect":
			fu.Diagnostics = append(fu.Diagnostics, Diagnostic{
				Code:     "unsupported:reflection",
				Message:  "call to reflect package is outside supported v1 subset",
				Function: fu.ID,
				File:     span.File,
				Line:     span.Line,
				Col:      span.Col,
			})
		case "unsafe":
			fu.Diagnostics = append(fu.Diagnostics, Diagnostic{
				Code:     "unsupported:unsafe",
				Message:  "call to unsafe package is outside supported v1 subset",
				Function: fu.ID,
				File:     span.File,
				Line:     span.Line,
				Col:      span.Col,
			})
		}
	}
}

func isUnsafeType(t types.Type) bool {
	if t == nil {
		return false
	}
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.UnsafePointer
}

// CanonicalSSAFunc produces the canonical fully qualified symbol for an ssa.Function,
// aligned with policy.CanonicalSymbol.
func CanonicalSSAFunc(fn *ssa.Function) string {
	if fn == nil {
		return ""
	}
	raw := fn.String()
	if canon, err := policy.CanonicalSymbol(raw); err == nil {
		return canon
	}
	return raw
}

func namedTypePkgPath(t types.Type) string {
	for t != nil {
		switch u := t.(type) {
		case *types.Named:
			if u.Obj() != nil && u.Obj().Pkg() != nil {
				return u.Obj().Pkg().Path()
			}
			return ""
		case *types.Pointer:
			t = u.Elem()
		case *types.Alias:
			t = types.Unalias(u)
		default:
			return ""
		}
	}
	return ""
}

func hashFuncBody(lp *LoweredProgram, fu *FuncUnit) string {
	h := sha256.New()
	fmt.Fprintf(h, "id=%s\nspan=%s:%d:%d\nsig=%v\n", fu.ID, fu.Span.File, fu.Span.Line, fu.Span.Col, fu.Fn.Signature)
	for _, p := range fu.Fn.Params {
		fmt.Fprintf(h, "param=%s:%v\n", p.Name(), p.Type())
	}
	for _, fv := range fu.Fn.FreeVars {
		fmt.Fprintf(h, "freevar=%s:%v\n", fv.Name(), fv.Type())
	}
	for _, c := range fu.DirectCallees {
		fmt.Fprintf(h, "callee=%s\n", c)
	}
	for _, d := range fu.Diagnostics {
		fmt.Fprintf(h, "diag=%s|%s|%d|%d\n", d.Code, d.File, d.Line, d.Col)
	}
	for bi, blk := range fu.Fn.Blocks {
		fmt.Fprintf(h, "B%d:\n", bi)
		for _, ins := range blk.Instrs {
			sp := lp.SpanForPos(ins.Pos())
			var valName string
			if v, ok := ins.(ssa.Value); ok {
				valName = v.Name() + " = "
			}
			fmt.Fprintf(h, "  %s%s @%s:%d:%d\n", valName, ins.String(), sp.File, sp.Line, sp.Col)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func hashSyntheticInitGlobals(lp *LoweredProgram, fu *FuncUnit) string {
	var parts []string
	for bi, blk := range fu.Fn.Blocks {
		for _, ins := range blk.Instrs {
			switch x := ins.(type) {
			case *ssa.Call:
				// Ignore synthetic importedPkg.init() calls (each in-module package's
				// own init/init#* is independently hashed into GlobalsInitHash).
				if sc := x.Common().StaticCallee(); sc != nil && sc.Name() == "init" {
					continue
				}
			case *ssa.Store:
				if g, ok := x.Addr.(*ssa.Global); ok && g.Name() == "init$guard" {
					continue
				}
			case *ssa.UnOp:
				if g, ok := x.X.(*ssa.Global); ok && g.Name() == "init$guard" {
					continue
				}
			case *ssa.If, *ssa.Jump, *ssa.Return:
				continue
			}
			var valName string
			if v, ok := ins.(ssa.Value); ok {
				valName = v.Name() + " = "
			}
			parts = append(parts, fmt.Sprintf("B%d:%s%s", bi, valName, ins.String()))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}
