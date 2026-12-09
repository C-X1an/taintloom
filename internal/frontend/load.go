package frontend

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"golang.org/x/tools/go/packages"
)

var (
	ErrIsolationUnavailable = errors.New("OS network isolation (unshare -r -n) is unavailable")
	ErrLoadFailed           = errors.New("failed to load Go packages")
)

// LoadOptions configures the bounded, offline Go package loader.
type LoadOptions struct {
	BuildTags       []string
	GOOS            string
	GOARCH          string
	GoBin           string
	GoCacheDir      string
	GoModCacheDir   string
	TmpDir          string
	AllowUnisolated bool
	Patterns        []string
}

// ToolchainInfo captures exact toolchain/environment identity for caching and reports.
type ToolchainInfo struct {
	GoVersion     string   `json:"go_version"`
	XToolsVersion string   `json:"x_tools_version"`
	GOOS          string   `json:"goos"`
	GOARCH        string   `json:"goarch"`
	BuildTags     []string `json:"build_tags"`
	Isolation     string   `json:"isolation"`
}

// LoadedPackages holds type-checked Go packages and loader diagnostics.
type LoadedPackages struct {
	Snapshot    *Snapshot
	Packages    []*packages.Package
	Toolchain   ToolchainInfo
	Diagnostics []Diagnostic
}

// ResolveTrustedGo locates the installed trusted Go binary and verifies it is
// outside the untrusted target snapshot.
func ResolveTrustedGo(requested, snapRoot string) (string, string, error) {
	goBin, goRoot, _, err := ResolveTrustedGoInfo(requested, snapRoot)
	return goBin, goRoot, err
}

// ResolveTrustedGoInfo locates the installed trusted Go binary outside snapRoot
// and returns (absGoBin, GOROOT, GOVERSION) in a single subprocess query.
func ResolveTrustedGoInfo(requested, snapRoot string) (string, string, string, error) {
	goBin := requested
	if goBin == "" {
		var err error
		goBin, err = exec.LookPath("go")
		if err != nil {
			return "", "", "", fmt.Errorf("trusted go binary not found: %w", err)
		}
	}
	absGo, err := filepath.EvalSymlinks(goBin)
	if err != nil {
		return "", "", "", fmt.Errorf("cannot resolve go binary: %w", err)
	}
	st, err := os.Stat(absGo)
	if err != nil || !st.Mode().IsRegular() {
		return "", "", "", errors.New("go binary is not a regular file")
	}
	if snapRoot != "" {
		if rel, err := filepath.Rel(snapRoot, absGo); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return "", "", "", errors.New("refusing go binary located inside target source root")
		}
	}
	// Resolve GOROOT and GOVERSION from trusted binary with minimal safe env in one call.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, absGo, "env", "GOROOT", "GOVERSION")
	cmd.Env = []string{
		"PATH=" + filepath.Dir(absGo),
		"GOTOOLCHAIN=local",
		"GOPROXY=off",
		"GOSUMDB=off",
		"GOENV=off",
	}
	out, err := cmd.Output()
	if err != nil {
		return "", "", "", fmt.Errorf("failed to query trusted go env: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		return "", "", "", errors.New("unexpected go env output")
	}
	goVer := strings.TrimSpace(lines[1])
	if goVer == "" {
		goVer = runtime.Version()
	}
	return absGo, strings.TrimSpace(lines[0]), goVer, nil
}

// QueryGoVersion queries the exact GOVERSION of absGo.
func QueryGoVersion(absGo string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, absGo, "env", "GOVERSION")
	cmd.Env = []string{"PATH=" + filepath.Dir(absGo), "GOTOOLCHAIN=local", "GOENV=off"}
	out, err := cmd.Output()
	if err != nil {
		return runtime.Version()
	}
	v := strings.TrimSpace(string(out))
	if v == "" {
		return runtime.Version()
	}
	return v
}

// XToolsVersion returns the pinned golang.org/x/tools version embedded in build info.
func XToolsVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, dep := range bi.Deps {
		if dep.Path == "golang.org/x/tools" {
			return dep.Version
		}
	}
	return "unknown"
}

// ProbeLinuxNetNS tests whether unprivileged Linux network namespace isolation works
// via unshare or Bubblewrap (which is permitted under Ubuntu 24.04 AppArmor without
// weakening kernel userns restrictions). Returns (mode, binaryPath, error).
func ProbeLinuxNetNS(ctx context.Context) (string, string, error) {
	if runtime.GOOS != "linux" {
		return "", "", fmt.Errorf("%w: non-linux OS %s", ErrIsolationUnavailable, runtime.GOOS)
	}
	if unsharePath, err := exec.LookPath("unshare"); err == nil {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		cmd := exec.CommandContext(pctx, unsharePath, "-r", "-n", "true")
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		runErr := cmd.Run()
		cancel()
		if runErr == nil {
			return "linux_netns", unsharePath, nil
		}
	}
	if bwrapPath, err := exec.LookPath("bwrap"); err == nil {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		cmd := exec.CommandContext(pctx, bwrapPath, "--unshare-net", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--", "true")
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		runErr := cmd.Run()
		cancel()
		if runErr == nil {
			return "linux_netns_bwrap", bwrapPath, nil
		}
	}
	return "", "", fmt.Errorf("%w: neither unshare -r -n nor bwrap --unshare-net succeeded", ErrIsolationUnavailable)
}

// Load parses and type-checks the snapshotted Go module offline using a strict
// environment allowlist and Linux OS network namespace isolation.
func Load(ctx context.Context, snap *Snapshot, opts LoadOptions) (*LoadedPackages, error) {
	if snap == nil {
		return nil, errors.New("snapshot is required")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	goBin, goRoot, goVer, err := ResolveTrustedGoInfo(opts.GoBin, snap.RootAbs)
	if err != nil {
		return nil, err
	}

	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	tags := append([]string(nil), opts.BuildTags...)
	sort.Strings(tags)

	tmpBase := opts.TmpDir
	if tmpBase == "" {
		tmpBase = os.TempDir()
	}
	if err := os.MkdirAll(tmpBase, 0700); err != nil {
		return nil, err
	}
	runTmp, err := os.MkdirTemp(tmpBase, "taintloom-load-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(runTmp)

	ownedHome := filepath.Join(runTmp, "home")
	ownedSubTmp := filepath.Join(runTmp, "tmp")
	_ = os.MkdirAll(ownedHome, 0700)
	_ = os.MkdirAll(ownedSubTmp, 0700)

	goCache := opts.GoCacheDir
	if goCache == "" {
		// Reuse operator-owned GOCACHE if configured and safely outside target snapshot
		// (avoids recompiling stdlib export data on every invocation while keeping
		// caches strictly bounded to the operator's owned root).
		if envGC := os.Getenv("GOCACHE"); envGC != "" && !pathInside(envGC, snap.RootAbs) {
			if info, statErr := os.Lstat(envGC); statErr == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
				goCache = envGC
			}
		}
	}
	if goCache == "" {
		goCache = filepath.Join(runTmp, "gocache")
		_ = os.MkdirAll(goCache, 0700)
	}
	goModCache := opts.GoModCacheDir
	if goModCache == "" {
		goModCache = filepath.Join(runTmp, "gomodcache")
		_ = os.MkdirAll(goModCache, 0700)
	}

	// Enforce OS network namespace boundary (SEC-001 / AC-016).
	isolationMode, isoBin, isoErr := ProbeLinuxNetNS(ctx)
	execPathDir := filepath.Dir(goBin)
	if isoErr != nil {
		if !opts.AllowUnisolated {
			return nil, isoErr
		}
		isolationMode = "env_scrub_only_unisolated"
	} else {
		// Create a minimal trusted shim directory containing ONLY "go", wrapped in
		// an isolated Linux kernel network namespace (unshare -r -n or bwrap --unshare-net).
		if strings.ContainsAny(goBin, "'\n\r\x00") || strings.ContainsAny(isoBin, "'\n\r\x00") {
			return nil, errors.New("unsafe characters in toolchain path")
		}
		shimDir := filepath.Join(runTmp, "shim")
		if err := os.MkdirAll(shimDir, 0700); err != nil {
			return nil, err
		}
		shimPath := filepath.Join(shimDir, "go")
		var shimBody string
		if isolationMode == "linux_netns_bwrap" {
			// Mount root filesystem read-only and allow writes ONLY to owned cache/tmp/home directories.
			writableDirs := []string{ownedHome, ownedSubTmp, goCache, goModCache}
			var binds strings.Builder
			for _, wd := range writableDirs {
				absWD, aerr := filepath.Abs(wd)
				if aerr != nil || strings.ContainsAny(absWD, "'\n\r\x00") {
					return nil, errors.New("unsafe characters in sandbox bind path")
				}
				_ = os.MkdirAll(absWD, 0700)
				fmt.Fprintf(&binds, " --bind '%s' '%s'", absWD, absWD)
			}
			shimBody = fmt.Sprintf("#!/bin/sh\nexec '%s' --unshare-net --ro-bind / / --dev /dev --proc /proc%s -- '%s' \"$@\"\n", isoBin, binds.String(), goBin)
		} else {
			shimBody = fmt.Sprintf("#!/bin/sh\nexec '%s' -r -n -- '%s' \"$@\"\n", isoBin, goBin)
		}
		if err := os.WriteFile(shimPath, []byte(shimBody), 0700); err != nil {
			return nil, err
		}
		execPathDir = shimDir
	}

	// Strict allowlisted environment — never inherit caller env (blocks GOPACKAGESDRIVER,
	// GOFLAGS=-toolexec, LD_PRELOAD, GOPROXY, CC/CXX, etc.).
	env := []string{
		"PATH=" + execPathDir,
		"HOME=" + ownedHome,
		"GOROOT=" + goRoot,
		"GOTOOLCHAIN=local",
		"GOPROXY=off",
		"GOSUMDB=off",
		"CGO_ENABLED=0",
		"GOWORK=off",
		"GOENV=off",
		"GOPACKAGESDRIVER=off",
		"GOFLAGS=",
		"GOCACHE=" + goCache,
		"GOMODCACHE=" + goModCache,
		"TMPDIR=" + ownedSubTmp,
		"GOOS=" + goos,
		"GOARCH=" + goarch,
		"GOMAXPROCS=2",
	}

	var buildFlags []string
	if len(tags) > 0 {
		buildFlags = append(buildFlags, "-tags="+strings.Join(tags, ","))
	}

	patterns := opts.Patterns
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}

	mode := packages.NeedName |
		packages.NeedFiles |
		packages.NeedCompiledGoFiles |
		packages.NeedImports |
		packages.NeedDeps |
		packages.NeedTypes |
		packages.NeedSyntax |
		packages.NeedTypesInfo |
		packages.NeedModule

	cfg := &packages.Config{
		Mode:       mode,
		Context:    ctx,
		Dir:        snap.SnapDir,
		Env:        env,
		BuildFlags: buildFlags,
		Tests:      false,
	}

	pkgs, err := packages.Load(cfg, patterns...)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %v", ErrLoadFailed, sanitizeErr(err, snap.SnapDir))
	}

	diags := append([]Diagnostic(nil), snap.PreDiagnostics...)
	validModPkgs := 0
	hasBlockingLoadErr := false
	var firstErrMsg string

	packages.Visit(pkgs, func(p *packages.Package) bool {
		isMod := p.PkgPath == snap.ModulePath || strings.HasPrefix(p.PkgPath, snap.ModulePath+"/")
		if isMod && len(p.CompiledGoFiles) > 0 && p.Types != nil {
			validModPkgs++
		}
		for _, pe := range p.Errors {
			msg := sanitizeStr(pe.Msg, snap.SnapDir)
			// If cgo was already detected, build-constraint exclusion of cgo-only files
			// is expected and recorded as unsupported:cgo + incomplete rather than fatal crash.
			if strings.Contains(msg, "build constraints exclude all Go files") && hasCgoDiag(diags) {
				diags = append(diags, Diagnostic{
					Code:    "unsupported:cgo_excluded_package",
					Message: msg,
					File:    sanitizeStr(pe.Pos, snap.SnapDir),
				})
				continue
			}
			diags = append(diags, Diagnostic{
				Code:    "load:package_error",
				Message: msg,
				File:    sanitizeStr(pe.Pos, snap.SnapDir),
			})
			if firstErrMsg == "" {
				firstErrMsg = msg
			}
			if pe.Kind == packages.ListError || pe.Kind == packages.ParseError {
				hasBlockingLoadErr = true
			}
		}
		return true
	}, nil)

	diags = SortDiagnostics(diags)
	if validModPkgs == 0 && !hasCgoDiag(diags) {
		if firstErrMsg == "" {
			firstErrMsg = "no Go packages loaded"
		}
		return nil, fmt.Errorf("%w: %s", ErrLoadFailed, firstErrMsg)
	}
	if hasBlockingLoadErr && validModPkgs == 0 && !hasCgoDiag(diags) {
		return nil, fmt.Errorf("%w: %s", ErrLoadFailed, firstErrMsg)
	}

	return &LoadedPackages{
		Snapshot: snap,
		Packages: pkgs,
		Toolchain: ToolchainInfo{
			GoVersion:     goVer,
			XToolsVersion: XToolsVersion(),
			GOOS:          goos,
			GOARCH:        goarch,
			BuildTags:     tags,
			Isolation:     isolationMode,
		},
		Diagnostics: diags,
	}, nil
}

func hasCgoDiag(ds []Diagnostic) bool {
	for _, d := range ds {
		if d.Code == "unsupported:cgo" {
			return true
		}
	}
	return false
}

func pathInside(candidate, root string) bool {
	if candidate == "" || root == "" {
		return false
	}
	ac, err1 := filepath.Abs(candidate)
	ar, err2 := filepath.Abs(root)
	if err1 != nil || err2 != nil {
		return true
	}
	rel, err := filepath.Rel(ar, ac)
	if err != nil {
		return true
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

func sanitizeErr(err error, snapDir string) string {
	return sanitizeStr(err.Error(), snapDir)
}

func sanitizeStr(s, snapDir string) string {
	if snapDir != "" {
		s = strings.ReplaceAll(s, snapDir+string(os.PathSeparator), "")
		s = strings.ReplaceAll(s, snapDir, ".")
	}
	s = strings.TrimSpace(string(bytes.ToValidUTF8([]byte(s), []byte("?"))))
	if len(s) > 256 {
		s = s[:256]
	}
	return s
}
