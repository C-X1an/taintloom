package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIExitCoverage(t *testing.T) {
	cases := []struct {
		name, body string
		exit       int
	}{
		{"empty", `{"version":1,"nodes":[],"edges":[]}`, 0},
		{"flow", `{"version":1,"nodes":[{"id":"s","kind":"source","labels":["x"]},{"id":"t","kind":"sink"}],"edges":[{"from":"s","to":"t"}]}`, 1},
		{"invalid", `{"version":1,"version":2}`, 2},
		{"unknown", `{"version":1,"nodes":[{"id":"u","kind":"unknown"}],"edges":[]}`, 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "g.json")
			if e := os.WriteFile(p, []byte(c.body), 0600); e != nil {
				t.Fatal(e)
			}
			var out, err bytes.Buffer
			code := run(context.Background(), []string{"analyze-ir", "--input", p}, &out, &err)
			if code != c.exit {
				t.Fatalf("exit %d want %d: %s", code, c.exit, err.String())
			}
			if code != 2 && !json.Valid(out.Bytes()) {
				t.Fatal("invalid output JSON")
			}
			if code == 3 && !bytes.Contains(out.Bytes(), []byte(`"coverage":"INCOMPLETE"`)) {
				t.Fatal("incomplete status hidden")
			}
		})
	}
}

func TestCLIInvalidOptions(t *testing.T) {
	var out, err bytes.Buffer
	for _, a := range [][]string{{}, {"source"}, {"analyze-ir"}, {"analyze-ir", "--bogus"}, {"analyze"}, {"explain"}, {"cache"}} {
		if code := run(context.Background(), a, &out, &err); code != 2 {
			t.Fatal(code)
		}
	}
}

func TestCLIRejectSymlinkAndDirectory(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if e := os.WriteFile(target, []byte(`{"version":1}`), 0600); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(target, link); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{link, dir} {
		var out, err bytes.Buffer
		if code := run(context.Background(), []string{"analyze-ir", "--input", path}, &out, &err); code != 2 {
			t.Fatal("nonregular input accepted")
		}
	}
}

func TestCLISourceAnalyzeExplainAndCache(t *testing.T) {
	srcDir := t.TempDir()
	cacheDir := t.TempDir()
	outDir := t.TempDir()
	polPath := filepath.Join(t.TempDir(), "policy.json")

	files := map[string]string{
		"go.mod":    "module example.org/cliapp\n\ngo 1.26.0\n",
		"io/io.go":  "package io\nfunc Read() string { return \"\" }\n",
		"sink/k.go": "package sink\nfunc Exec(s string) {}\n",
		"main.go": `package main
import ("example.org/cliapp/io"; "example.org/cliapp/sink")
func forward(x string) string { return x }
func main() { sink.Exec(forward(io.Read())) }
`,
	}
	for rel, body := range files {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	pol := `{
  "version": 1,
  "models": [
    {"symbol":"example.org/cliapp/io.Read","kind":"source","results":[0],"categories":["untrusted"]},
    {"symbol":"example.org/cliapp/sink.Exec","kind":"sink","args":[0],"categories":["untrusted"]}
  ]
}`
	if err := os.WriteFile(polPath, []byte(pol), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Refuse writing output inside source root!
	var out, errBuf bytes.Buffer
	if code := run(context.Background(), []string{
		"analyze", "--root", srcDir, "--policy", polPath, "--output", filepath.Join(srcDir, "evil.json"),
	}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 when output inside source root, got %d", code)
	}

	// 2. Run JSON analysis with cache -> exit 1 (COMPLETE with 1 finding).
	jsonOut := filepath.Join(outDir, "report.json")
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{
		"analyze", "--root", srcDir, "--policy", polPath, "--cache-dir", cacheDir, "--format", "json", "--output", jsonOut,
	}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1, got %d stderr=%s", code, errBuf.String())
	}
	raw, err := os.ReadFile(jsonOut)
	if err != nil || !json.Valid(raw) {
		t.Fatalf("invalid report JSON: %v", err)
	}
	var rep struct {
		Coverage string `json:"coverage"`
		Findings []struct {
			ID string `json:"id"`
		} `json:"findings"`
	}
	_ = json.Unmarshal(raw, &rep)
	if rep.Coverage != "COMPLETE" || len(rep.Findings) != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// 3. Run explain on finding ID.
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"explain", "--report", jsonOut, "--finding", rep.Findings[0].ID}, &out, &errBuf); code != 0 {
		t.Fatalf("explain failed: %d %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Witness") || !strings.Contains(out.String(), rep.Findings[0].ID) {
		t.Fatalf("unexpected explain output: %s", out.String())
	}

	// 4. Render SARIF and HTML.
	for _, fmtName := range []string{"sarif", "html"} {
		dst := filepath.Join(outDir, "report."+fmtName)
		out.Reset()
		errBuf.Reset()
		if code := run(context.Background(), []string{
			"analyze", "--root", srcDir, "--policy", polPath, "--cache-dir", cacheDir, "--format", fmtName, "--output", dst,
		}, &out, &errBuf); code != 1 {
			t.Fatalf("%s failed: %d %s", fmtName, code, errBuf.String())
		}
		b, err := os.ReadFile(dst)
		if err != nil || len(b) == 0 {
			t.Fatalf("missing %s output", fmtName)
		}
	}

	// 5. Cache inspect & clear.
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"cache", "inspect", "--cache-dir", cacheDir}, &out, &errBuf); code != 0 {
		t.Fatalf("cache inspect failed: %d %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"initialized":true`) {
		t.Fatalf("unexpected inspect output: %s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"cache", "clear", "--cache-dir", cacheDir}, &out, &errBuf); code != 0 {
		t.Fatalf("cache clear failed: %d %s", code, errBuf.String())
	}

	// 6. Security regression: refuse ancestor symlink redirecting --output or --cache-dir inside sourceRoot.
	symToSrc := filepath.Join(t.TempDir(), "sym_src")
	if err := os.Symlink(srcDir, symToSrc); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{
		"analyze", "--root", srcDir, "--policy", polPath, "--no-cache",
		"--output", filepath.Join(symToSrc, "nested", "escaped.json"),
	}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for ancestor symlink output escape, got %d", code)
	}
	if _, err := os.Stat(filepath.Join(srcDir, "nested", "escaped.json")); err == nil {
		t.Fatal("SECURITY FAILURE: report written inside sourceRoot via ancestor symlink")
	}
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{
		"analyze", "--root", srcDir, "--policy", polPath,
		"--cache-dir", filepath.Join(symToSrc, "escaped_cache"),
	}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for ancestor symlink cache escape, got %d", code)
	}
	if _, err := os.Stat(filepath.Join(srcDir, "escaped_cache")); err == nil {
		t.Fatal("SECURITY FAILURE: cache created inside sourceRoot via ancestor symlink")
	}

	// 7. Tiny --max-output-bytes below minimal envelope must reject cleanly with exit 2 (never exceed cap).
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{
		"analyze", "--root", srcDir, "--policy", polPath, "--no-cache", "--max-output-bytes", "64",
	}, &out, &errBuf); code != 2 || out.Len() != 0 {
		t.Fatalf("expected exit 2 and empty stdout for tiny cap, got code=%d outLen=%d", code, out.Len())
	}

	// 8. NEW-12 regression: reject --output beneath ANY symlinked ancestor directory
	// (even when pointing outside sourceRoot and when intermediate subdirs do not exist yet).
	outsideTarget := t.TempDir()
	existingSub := filepath.Join(outsideTarget, "existing_sub")
	if err := os.MkdirAll(existingSub, 0700); err != nil {
		t.Fatal(err)
	}
	symOut := filepath.Join(t.TempDir(), "sym_out")
	if err := os.Symlink(outsideTarget, symOut); err != nil {
		t.Fatal(err)
	}
	for _, badOut := range []string{
		filepath.Join(symOut, "nonexistent_sub", "report.json"),
		filepath.Join(symOut, "existing_sub", "report.json"),
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(context.Background(), []string{
			"analyze", "--root", srcDir, "--policy", polPath, "--no-cache", "--output", badOut,
		}, &out, &errBuf); code != 2 {
			t.Fatalf("NEW-12 FAILURE: expected exit 2 for symlink ancestor output %s, got %d", badOut, code)
		}
	}
	if _, err := os.Stat(filepath.Join(outsideTarget, "nonexistent_sub")); err == nil {
		t.Fatal("NEW-12 FAILURE: created subdirectory through symlinked ancestor")
	}
	if _, err := os.Stat(filepath.Join(existingSub, "report.json")); err == nil {
		t.Fatal("NEW-12 FAILURE: wrote report through symlinked ancestor")
	}
}
