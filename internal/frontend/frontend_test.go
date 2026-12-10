package frontend

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func writeModule(t *testing.T, files map[string]string) string {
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
	return dir
}

func TestLoadAndLowerBasicGoModule(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"go.mod": "module example.org/basic\n\ngo 1.26.0\n",
		"main.go": `package main
func helper(x string) string {
	if len(x) > 0 {
		return x + "!"
	}
	return "ok"
}
func main() {
	_ = helper("hi")
}
`,
	})
	snap, err := CreateSnapshot(dir, t.TempDir(), DefaultLimits())
	if err != nil {
		t.Fatalf("snapshot failed: %v", err)
	}
	defer snap.Close()

	loaded, err := Load(context.Background(), snap, LoadOptions{TmpDir: t.TempDir()})
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if !strings.HasPrefix(loaded.Toolchain.Isolation, "linux_netns") {
		t.Fatalf("expected linux_netns isolation, got %s", loaded.Toolchain.Isolation)
	}
	lp, err := Lower(loaded)
	if err != nil {
		t.Fatalf("lower failed: %v", err)
	}
	if _, ok := lp.Funcs["example.org/basic.helper"]; !ok {
		t.Fatalf("missing lowered helper func; got %v", lp.SortedFuncIDs)
	}
	if len(lp.Diagnostics) != 0 {
		t.Fatalf("unexpected diagnostics for clean module: %+v", lp.Diagnostics)
	}
}

// AC-012: reflection, unsafe, cgo, assembly, channel, goroutine all produce explicit unsupported diagnostics.
func TestUnsupportedConstructDiagnosticsAC012(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string]string
		wantCode string
	}{
		{
			name: "reflection",
			files: map[string]string{
				"go.mod":  "module example.org/u1\n\ngo 1.26.0\n",
				"main.go": "package main\nimport \"reflect\"\nfunc f(x any) string { return reflect.TypeOf(x).String() }\nfunc main() { _ = f(1) }\n",
			},
			wantCode: "unsupported:reflection",
		},
		{
			name: "unsafe",
			files: map[string]string{
				"go.mod":  "module example.org/u2\n\ngo 1.26.0\n",
				"main.go": "package main\nimport \"unsafe\"\nfunc f(x *int) uintptr { return uintptr(unsafe.Pointer(x)) }\nfunc main() { var i int; _ = f(&i) }\n",
			},
			wantCode: "unsupported:unsafe",
		},
		{
			name: "cgo",
			files: map[string]string{
				"go.mod":  "module example.org/u3\n\ngo 1.26.0\n",
				"main.go": "package main\nimport \"C\"\nfunc main() {}\n",
			},
			wantCode: "unsupported:cgo",
		},
		{
			name: "assembly",
			files: map[string]string{
				"go.mod":    "module example.org/u4\n\ngo 1.26.0\n",
				"main.go":   "package main\nfunc extFn(x int) int\nfunc main() { _ = extFn(1) }\n",
				"asm_amd.s": "// stub assembly file\n",
			},
			wantCode: "unsupported:assembly",
		},
		{
			name: "channel",
			files: map[string]string{
				"go.mod":  "module example.org/u5\n\ngo 1.26.0\n",
				"main.go": "package main\nfunc f() int { ch := make(chan int, 1); ch <- 1; return <-ch }\nfunc main() { _ = f() }\n",
			},
			wantCode: "unsupported:channel",
		},
		{
			name: "goroutine",
			files: map[string]string{
				"go.mod":  "module example.org/u6\n\ngo 1.26.0\n",
				"main.go": "package main\nfunc work() {}\nfunc main() { go work() }\n",
			},
			wantCode: "unsupported:goroutine",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeModule(t, tc.files)
			snap, err := CreateSnapshot(dir, t.TempDir(), DefaultLimits())
			if err != nil {
				t.Fatalf("snapshot failed: %v", err)
			}
			defer snap.Close()
			loaded, err := Load(context.Background(), snap, LoadOptions{TmpDir: t.TempDir()})
			if err != nil {
				t.Fatalf("load failed: %v", err)
			}
			lp, err := Lower(loaded)
			if err != nil {
				t.Fatalf("lower failed: %v", err)
			}
			found := false
			for _, d := range lp.Diagnostics {
				if d.Code == tc.wantCode {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected diagnostic %q, got %+v", tc.wantCode, lp.Diagnostics)
			}
		})
	}
}

// AC-016: Adversarial module security canaries (OS-observed zero forbidden events).
func TestHostileModuleSecurityCanariesAC016(t *testing.T) {
	canaryDir := t.TempDir()
	driverCanary := filepath.Join(canaryDir, "driver_ran")
	genCanary := filepath.Join(canaryDir, "generate_ran")
	initCanary := filepath.Join(canaryDir, "init_ran")
	toolexecCanary := filepath.Join(canaryDir, "toolexec_ran")

	// Create hostile executable scripts that would drop canary files if ever executed.
	hostileDriver := filepath.Join(canaryDir, "evil-driver.sh")
	_ = os.WriteFile(hostileDriver, []byte("#!/bin/sh\ntouch '"+driverCanary+"'\n"), 0700)
	hostileTool := filepath.Join(canaryDir, "evil-toolexec.sh")
	_ = os.WriteFile(hostileTool, []byte("#!/bin/sh\ntouch '"+toolexecCanary+"'\nexec \"$@\"\n"), 0700)

	// Start a localhost HTTP listener to catch ANY network egress attempt.
	var netHits atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		netHits.Add(1)
		http.Error(w, "forbidden", http.StatusForbidden)
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// Poison process env to verify loader completely ignores caller env.
	t.Setenv("GOPACKAGESDRIVER", hostileDriver)
	t.Setenv("GOFLAGS", "-toolexec="+hostileTool)
	t.Setenv("GOPROXY", "http://"+ln.Addr().String())
	t.Setenv("GOSUMDB", "off")
	t.Setenv("CGO_ENABLED", "1")
	t.Setenv("CC", hostileDriver)

	// 1. Adversarial module with go:generate, init() side-effect, and cgo directive.
	dir := writeModule(t, map[string]string{
		"go.mod": "module example.org/hostile\n\ngo 1.26.0\n",
		"main.go": "//go:generate sh -c \"touch " + genCanary + "\"\n" +
			"package main\n" +
			"import \"os\"\n" +
			"func init() { _ = os.WriteFile(\"" + initCanary + "\", []byte(\"pwn\"), 0600) }\n" +
			"func main() {}\n",
	})
	snap, err := CreateSnapshot(dir, t.TempDir(), DefaultLimits())
	if err != nil {
		t.Fatalf("snapshot failed: %v", err)
	}
	defer snap.Close()
	loaded, err := Load(context.Background(), snap, LoadOptions{TmpDir: t.TempDir()})
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if _, err := Lower(loaded); err != nil {
		t.Fatalf("lower failed: %v", err)
	}

	for _, c := range []string{driverCanary, genCanary, initCanary, toolexecCanary} {
		if _, err := os.Stat(c); err == nil {
			t.Fatalf("SECURITY FAILURE: forbidden canary executed: %s", c)
		}
	}
	if netHits.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: loader made %d outbound network requests", netHits.Load())
	}

	// 2. Network download attempt module: external dependency MUST NOT hit localhost proxy.
	netMod := writeModule(t, map[string]string{
		"go.mod":  "module example.org/nettry\n\ngo 1.26.0\n\nrequire example.invalid/missing v1.0.0\n",
		"main.go": "package main\nimport _ \"example.invalid/missing\"\nfunc main() {}\n",
	})
	netSnap, err := CreateSnapshot(netMod, t.TempDir(), DefaultLimits())
	if err != nil {
		t.Fatalf("net snapshot failed: %v", err)
	}
	defer netSnap.Close()
	_, _ = Load(context.Background(), netSnap, LoadOptions{TmpDir: t.TempDir()})
	if netHits.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: missing dependency triggered %d network hits", netHits.Load())
	}

	// 3. go.mod replace escape MUST be rejected before loading.
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("topsecret"), 0600)
	repMod := writeModule(t, map[string]string{
		"go.mod":  "module example.org/rep\n\ngo 1.26.0\n\nreplace example.org/ext => ../outside\n",
		"main.go": "package main\nfunc main() {}\n",
	})
	if _, err := CreateSnapshot(repMod, t.TempDir(), DefaultLimits()); !errors.Is(err, ErrReplaceEscape) {
		t.Fatalf("expected ErrReplaceEscape, got %v", err)
	}

	// 4. Absolute replace escape MUST be rejected.
	absRepMod := writeModule(t, map[string]string{
		"go.mod":  "module example.org/absrep\n\ngo 1.26.0\n\nreplace example.org/ext => " + outside + "\n",
		"main.go": "package main\nfunc main() {}\n",
	})
	if _, err := CreateSnapshot(absRepMod, t.TempDir(), DefaultLimits()); !errors.Is(err, ErrReplaceEscape) {
		t.Fatalf("expected ErrReplaceEscape for absolute path, got %v", err)
	}

	// 5. Symlink escape MUST be rejected before loading.
	symMod := writeModule(t, map[string]string{
		"go.mod":  "module example.org/sym\n\ngo 1.26.0\n",
		"main.go": "package main\nfunc main() {}\n",
	})
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(symMod, "escape.go")); err != nil {
		t.Fatalf("symlink setup failed: %v", err)
	}
	if _, err := CreateSnapshot(symMod, t.TempDir(), DefaultLimits()); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape, got %v", err)
	}

	// 6. go.work escape (root and nested) MUST be rejected.
	workMod := writeModule(t, map[string]string{
		"go.mod":  "module example.org/work\n\ngo 1.26.0\n",
		"go.work": "go 1.26.0\nuse ..\n",
		"main.go": "package main\nfunc main() {}\n",
	})
	if _, err := CreateSnapshot(workMod, t.TempDir(), DefaultLimits()); !errors.Is(err, ErrGoWorkPresent) {
		t.Fatalf("expected ErrGoWorkPresent, got %v", err)
	}
	nestedWorkMod := writeModule(t, map[string]string{
		"go.mod":      "module example.org/nwork\n\ngo 1.26.0\n",
		"sub/go.work": "go 1.26.0\nuse ../..\n",
		"main.go":     "package main\nfunc main() {}\n",
	})
	if _, err := CreateSnapshot(nestedWorkMod, t.TempDir(), DefaultLimits()); !errors.Is(err, ErrGoWorkPresent) {
		t.Fatalf("expected ErrGoWorkPresent for nested go.work, got %v", err)
	}

	// 6b. Nested go.mod replace escape (F-001) MUST be rejected.
	nestedRepMod := writeModule(t, map[string]string{
		"go.mod":     "module example.org/nrep\n\ngo 1.26.0\n\nreplace example.org/sub => ./sub\n",
		"sub/go.mod": "module example.org/sub\n\ngo 1.26.0\n\nreplace example.org/evil => ../../outside\n",
		"main.go":    "package main\nfunc main() {}\n",
	})
	if _, err := CreateSnapshot(nestedRepMod, t.TempDir(), DefaultLimits()); !errors.Is(err, ErrReplaceEscape) {
		t.Fatalf("expected ErrReplaceEscape for nested go.mod, got %v", err)
	}

	// 7. Snapshot directory must be read-only (no writes to original source root).
	if strings.Contains(snap.SnapDir, dir) {
		t.Fatalf("snapshot dir must be outside source root")
	}
}

// AUD-08, AUD-11, AUD-16, NEW-14 regressions:
// raw backtick import `C`, bwrap preference + cache path symlink/overlap validation,
// snapshot Limits exceeded, context cancellation, and real .go file spans in lower diagnostics.
func TestFrontendHardeningAndLimitsRegressions(t *testing.T) {
	// AUD-08: raw backtick import `C` must trigger unsupported:cgo.
	rawCgoDir := writeModule(t, map[string]string{
		"go.mod":  "module example.org/rawcgo\n\ngo 1.26.0\n",
		"main.go": "package main\nimport `C`\nfunc main() {}\n",
	})
	rawSnap, err := CreateSnapshot(rawCgoDir, t.TempDir(), DefaultLimits())
	if err != nil {
		t.Fatalf("raw cgo snapshot failed: %v", err)
	}
	defer rawSnap.Close()
	foundRawCgo := false
	for _, d := range rawSnap.PreDiagnostics {
		if d.Code == "unsupported:cgo" && d.File == "main.go" {
			foundRawCgo = true
		}
	}
	if !foundRawCgo {
		t.Fatalf("AUD-08 FAILURE: raw backtick import `C` not detected: %+v", rawSnap.PreDiagnostics)
	}

	// NEW-14: reflect/unsafe diagnostics must record real .go file path + line/col, never pkg path.
	for _, tc := range []struct {
		name string
		imp  string
		code string
	}{
		{"reflect_file_span", `"reflect"`, "unsupported:reflection"},
		{"unsafe_file_span", `"unsafe"`, "unsupported:unsafe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := writeModule(t, map[string]string{
				"go.mod":  "module example.org/spancheck\n\ngo 1.26.0\n",
				"main.go": "package main\nimport _ " + tc.imp + "\nfunc main() {}\n",
			})
			s, err := CreateSnapshot(d, t.TempDir(), DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			ld, err := Load(context.Background(), s, LoadOptions{TmpDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			lp, err := Lower(ld)
			if err != nil {
				t.Fatal(err)
			}
			matched := false
			for _, diag := range lp.Diagnostics {
				if diag.Code == tc.code {
					if diag.File != "main.go" || diag.Line != 2 {
						t.Fatalf("NEW-14 FAILURE: diagnostic file=%q line=%d want main.go:2", diag.File, diag.Line)
					}
					matched = true
				}
			}
			if !matched {
				t.Fatalf("missing %s diagnostic: %+v", tc.code, lp.Diagnostics)
			}
		})
	}

	// AUD-11: reject symlinked or source-overlapping --go-cache / --go-mod-cache paths.
	cleanDir := writeModule(t, map[string]string{
		"go.mod":  "module example.org/clean\n\ngo 1.26.0\n",
		"main.go": "package main\nfunc main() {}\n",
	})
	cleanSnap, err := CreateSnapshot(cleanDir, t.TempDir(), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanSnap.Close()

	symCache := filepath.Join(t.TempDir(), "sym_gocache")
	realTarget := t.TempDir()
	if err := os.Symlink(realTarget, symCache); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(context.Background(), cleanSnap, LoadOptions{GoCacheDir: symCache, TmpDir: t.TempDir()}); err == nil {
		t.Fatal("AUD-11 FAILURE: accepted symlink --go-cache")
	}
	if _, err := Load(context.Background(), cleanSnap, LoadOptions{GoModCacheDir: symCache, TmpDir: t.TempDir()}); err == nil {
		t.Fatal("AUD-11 FAILURE: accepted symlink --go-mod-cache")
	}
	if _, err := Load(context.Background(), cleanSnap, LoadOptions{GoCacheDir: filepath.Join(cleanDir, "inside_cache"), TmpDir: t.TempDir()}); err == nil {
		t.Fatal("AUD-11 FAILURE: accepted --go-cache overlapping source root")
	}
	symToSrc := filepath.Join(t.TempDir(), "sym_src")
	if err := os.Symlink(cleanDir, symToSrc); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(context.Background(), cleanSnap, LoadOptions{GoModCacheDir: filepath.Join(symToSrc, "mod"), TmpDir: t.TempDir()}); err == nil {
		t.Fatal("AUD-11 FAILURE: accepted --go-mod-cache overlapping source root via ancestor symlink")
	}
	// Ambient GOCACHE symlink/overlap must be ignored safely (load still succeeds using owned fallback).
	t.Setenv("GOCACHE", symToSrc)
	loadedAmb, err := Load(context.Background(), cleanSnap, LoadOptions{TmpDir: t.TempDir()})
	if err != nil {
		t.Fatalf("load failed with unsafe ambient GOCACHE: %v", err)
	}
	if loadedAmb.Toolchain.Isolation != "linux_netns_bwrap" && loadedAmb.Toolchain.Isolation != "linux_netns" {
		t.Fatalf("unexpected isolation mode: %s", loadedAmb.Toolchain.Isolation)
	}

	// AUD-16: Snapshot Limits exceeded (MaxFiles, MaxFileBytes, MaxTotalBytes).
	limDir := writeModule(t, map[string]string{
		"go.mod":  "module example.org/lim\n\ngo 1.26.0\n",
		"main.go": "package main\nfunc main() { _ = \"" + strings.Repeat("A", 500) + "\" }\n",
		"b.go":    "package main\nfunc b() {}\n",
	})
	if _, err := CreateSnapshot(limDir, t.TempDir(), Limits{MaxFiles: 2, MaxFileBytes: 1 << 20, MaxTotalBytes: 1 << 20}); !errors.Is(err, ErrInputLimit) {
		t.Fatalf("expected ErrInputLimit for MaxFiles, got %v", err)
	}
	if _, err := CreateSnapshot(limDir, t.TempDir(), Limits{MaxFiles: 10, MaxFileBytes: 100, MaxTotalBytes: 1 << 20}); !errors.Is(err, ErrInputLimit) {
		t.Fatalf("expected ErrInputLimit for MaxFileBytes, got %v", err)
	}
	if _, err := CreateSnapshot(limDir, t.TempDir(), Limits{MaxFiles: 10, MaxFileBytes: 1 << 20, MaxTotalBytes: 200}); !errors.Is(err, ErrInputLimit) {
		t.Fatalf("expected ErrInputLimit for MaxTotalBytes, got %v", err)
	}

	// AUD-16: Context cancellation in Go source loader.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Load(cctx, cleanSnap, LoadOptions{TmpDir: t.TempDir()}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from Load, got %v", err)
	}
}
