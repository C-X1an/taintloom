package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/C-X1an/taintloom/internal/flow"
	"github.com/C-X1an/taintloom/internal/frontend"
	"github.com/C-X1an/taintloom/internal/incremental"
	"github.com/C-X1an/taintloom/internal/policy"
	"github.com/C-X1an/taintloom/internal/report"
	"github.com/C-X1an/taintloom/internal/summary"
)

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
type errorEnvelope struct {
	Error errorDetail `json:"error"`
}

func reject(w io.Writer, code, message string) int {
	if len(message) > 300 {
		message = message[:300]
	}
	_ = json.NewEncoder(w).Encode(errorEnvelope{errorDetail{code, message}})
	return 2
}

func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		return reject(errOut, "invalid_argument", "usage: taintloom <analyze-ir|analyze|explain|cache> [options]")
	}
	switch args[0] {
	case "analyze-ir":
		return runAnalyzeIR(ctx, args[1:], out, errOut)
	case "analyze":
		return runAnalyzeSource(ctx, args[1:], out, errOut)
	case "explain":
		return runExplain(args[1:], out, errOut)
	case "cache":
		return runCache(args[1:], out, errOut)
	default:
		return reject(errOut, "invalid_argument", "unknown subcommand; expected analyze-ir, analyze, explain, or cache")
	}
}

func runAnalyzeIR(ctx context.Context, args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("analyze-ir", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	input := flags.String("input", "", "graph file")
	budget := flags.Int("max-work", flow.DefaultWork, "work budget")
	maxOut := flags.Int("max-output-bytes", flow.MaxOutputBytes, "maximum output bytes")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *input == "" {
		return reject(errOut, "invalid_argument", "invalid or missing option")
	}
	if *maxOut <= 0 || *maxOut > flow.MaxOutputBytes {
		return reject(errOut, "invalid_argument", "max-output-bytes outside supported range")
	}
	info, err := os.Lstat(*input)
	if err != nil || !info.Mode().IsRegular() {
		return reject(errOut, "read_failed", "input must be a regular non-symlink file")
	}
	// Nonblocking open prevents a raced replacement by a FIFO from hanging.
	f, err := os.OpenFile(*input, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return reject(errOut, "read_failed", "cannot open input file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return reject(errOut, "read_failed", "input must be a regular file")
	}
	g, err := flow.Decode(f)
	if err != nil {
		return reject(errOut, "invalid_graph", err.Error())
	}
	result, err := flow.Analyze(ctx, g, *budget)
	if err != nil {
		return reject(errOut, "invalid_argument", err.Error())
	}
	raw, capped, err := flow.CapJSON(result, *maxOut)
	if err != nil {
		if errors.Is(err, flow.ErrOutputBudgetTooSmall) {
			return reject(errOut, "invalid_argument", err.Error())
		}
		return reject(errOut, "write_failed", "cannot encode result")
	}
	if _, err = out.Write(raw); err != nil {
		return reject(errOut, "write_failed", "cannot write result")
	}
	if capped.Coverage == "INCOMPLETE" {
		return 3
	}
	if len(capped.Findings) > 0 {
		return 1
	}
	return 0
}

func runAnalyzeSource(ctx context.Context, args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("analyze", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	rootDir := flags.String("root", "", "Go module root directory")
	policyPath := flags.String("policy", "", "trusted policy JSON file")
	format := flags.String("format", "json", "output format: json|sarif|html")
	cacheDir := flags.String("cache-dir", "", "optional incremental cache directory")
	noCache := flags.Bool("no-cache", false, "disable incremental cache (cold oracle)")
	deadline := flags.Duration("deadline", 60*time.Second, "analysis wall-time deadline (<=300s)")
	maxWork := flags.Int("max-work", summary.DefaultMaxWork, "work budget")
	maxOut := flags.Int("max-output-bytes", report.MaxOutputBytes, "maximum output bytes (<=16MiB)")
	outputPath := flags.String("output", "", "optional output file path")
	tagsRaw := flags.String("tags", "", "comma-separated build tags")
	goCache := flags.String("go-cache", "", "optional Go build cache directory")
	goModCache := flags.String("go-mod-cache", "", "optional pre-resolved Go module cache")
	allowUnisolated := flags.Bool("allow-unisolated-loader", false, "allow fallback if OS network namespace is unavailable")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return reject(errOut, "invalid_argument", "invalid analyze options")
	}
	if *rootDir == "" || *policyPath == "" {
		return reject(errOut, "invalid_argument", "--root and --policy are required")
	}
	if *format != "json" && *format != "sarif" && *format != "html" {
		return reject(errOut, "invalid_argument", "--format must be json, sarif, or html")
	}
	if *maxWork <= 0 || *maxWork > summary.MaxWorkLimit {
		return reject(errOut, "invalid_argument", "--max-work outside supported range")
	}
	if *maxOut <= 0 || *maxOut > report.MaxOutputBytes {
		return reject(errOut, "invalid_argument", "--max-output-bytes outside supported range")
	}
	if *deadline <= 0 || *deadline > 300*time.Second {
		return reject(errOut, "invalid_argument", "--deadline must be >0 and <=300s")
	}

	// Validate output destination BEFORE doing expensive work: reject source-root overlap & symlinks.
	if *outputPath != "" {
		if err := validateOutputPath(*outputPath, *rootDir); err != nil {
			return reject(errOut, "invalid_argument", err.Error())
		}
	}

	pol, err := policy.DecodeFile(*policyPath)
	if err != nil {
		return reject(errOut, "policy_invalid", err.Error())
	}

	runCtx, cancel := context.WithTimeout(ctx, *deadline)
	defer cancel()

	lim := frontend.DefaultLimits()
	snap, err := frontend.CreateSnapshot(*rootDir, os.TempDir(), lim)
	if err != nil {
		return reject(errOut, "load_failed", err.Error())
	}
	defer snap.Close()

	var tags []string
	if strings.TrimSpace(*tagsRaw) != "" {
		for _, t := range strings.Split(*tagsRaw, ",") {
			t = strings.TrimSpace(t)
			if t != "" {
				tags = append(tags, t)
			}
		}
	}

	var store *incremental.Store
	if !*noCache && *cacheDir != "" {
		st, err := incremental.Open(*cacheDir, *rootDir, incremental.DefaultMaxBytes)
		if err != nil {
			if errors.Is(err, incremental.ErrCachePathUnsafe) {
				return reject(errOut, "invalid_argument", err.Error())
			}
			// Lock contention or cache I/O issue -> fall back conservatively to cold computation.
			fmt.Fprintf(errOut, "taintloom cache fallback: %v\n", err)
		} else {
			store = st
			defer store.Close()
		}
	}

	lp, rr, err := incremental.AnalyzeSnapshot(runCtx, snap, frontend.LoadOptions{
		BuildTags:       tags,
		GoCacheDir:      *goCache,
		GoModCacheDir:   *goModCache,
		TmpDir:          os.TempDir(),
		AllowUnisolated: *allowUnisolated,
	}, pol, *maxWork, store)
	if err != nil {
		if errors.Is(err, frontend.ErrIsolationUnavailable) {
			return reject(errOut, "unsupported_environment", err.Error())
		}
		return reject(errOut, "load_failed", err.Error())
	}

	rep := report.Build(lp, rr, pol.SHA256(), report.LimitsInfo{
		MaxWork:        *maxWork,
		MaxOutputBytes: *maxOut,
		DeadlineSec:    int(deadline.Seconds()),
		MaxFiles:       lim.MaxFiles,
		MaxBytes:       lim.MaxTotalBytes,
	})

	var rendered []byte
	var finalRep report.SourceReport
	switch *format {
	case "json":
		rendered, finalRep, err = report.RenderJSON(rep, *maxOut)
	case "sarif":
		rendered, finalRep, err = report.RenderSARIF(rep, *maxOut)
	case "html":
		rendered, finalRep, err = report.RenderHTML(rep, *maxOut)
	}
	if err != nil {
		if errors.Is(err, report.ErrOutputBudgetTooSmall) {
			return reject(errOut, "invalid_argument", err.Error())
		}
		return reject(errOut, "write_failed", "cannot render report")
	}

	if *outputPath != "" {
		if err := atomicWriteFile(*outputPath, rendered); err != nil {
			return reject(errOut, "write_failed", err.Error())
		}
	} else {
		if _, err := out.Write(rendered); err != nil {
			return reject(errOut, "write_failed", "cannot write output")
		}
	}

	if finalRep.Coverage == "INCOMPLETE" {
		return 3
	}
	if len(finalRep.Findings) > 0 {
		return 1
	}
	return 0
}

func runExplain(args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("explain", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	reportPath := flags.String("report", "", "source JSON report file")
	findingID := flags.String("finding", "", "finding ID")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *reportPath == "" || *findingID == "" {
		return reject(errOut, "invalid_argument", "usage: taintloom explain --report FILE --finding ID")
	}
	info, err := os.Lstat(*reportPath)
	if err != nil || !info.Mode().IsRegular() {
		return reject(errOut, "read_failed", "report must be a regular non-symlink file")
	}
	f, err := os.OpenFile(*reportPath, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return reject(errOut, "read_failed", "cannot open report file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return reject(errOut, "read_failed", "report must be a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, report.MaxOutputBytes+1))
	if err != nil || len(data) > report.MaxOutputBytes {
		return reject(errOut, "read_failed", "report exceeds byte limit")
	}
	var rep report.SourceReport
	if err := json.Unmarshal(data, &rep); err != nil || rep.Version != report.ReportSchemaVersion {
		return reject(errOut, "invalid_argument", "invalid TaintLoom v1 report JSON")
	}
	for _, fn := range rep.Findings {
		if fn.ID == *findingID {
			fmt.Fprintf(out, "Finding: %s (%s)\n", fn.ID, fn.RuleID)
			fmt.Fprintf(out, "Category: %s\n", fn.Category)
			fmt.Fprintf(out, "Coverage: %s — %s\n", rep.Coverage, rep.Disclaimer)
			fmt.Fprintf(out, "Source: %s at %s:%d:%d (%s)\n", fn.Source.Symbol, fn.Source.File, fn.Source.Line, fn.Source.Col, fn.Source.Function)
			fmt.Fprintf(out, "Sink:   %s at %s:%d:%d (%s)\n", fn.Sink.Symbol, fn.Sink.File, fn.Sink.Line, fn.Sink.Col, fn.Sink.Function)
			fmt.Fprintf(out, "Witness (%d steps; abstract path, not confirmed exploit):\n", len(fn.Witness))
			for i, st := range fn.Witness {
				fmt.Fprintf(out, "  %d. [%s] %s (%s:%d:%d) %s\n", i+1, st.Kind, st.Function, st.File, st.Line, st.Col, st.Detail)
			}
			return 0
		}
	}
	return reject(errOut, "invalid_argument", "finding ID not found in report")
}

func runCache(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		return reject(errOut, "invalid_argument", "usage: taintloom cache <inspect|clear> --cache-dir DIR")
	}
	sub := args[0]
	flags := flag.NewFlagSet("cache "+sub, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cacheDir := flags.String("cache-dir", "", "cache directory")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *cacheDir == "" {
		return reject(errOut, "invalid_argument", "usage: taintloom cache <inspect|clear> --cache-dir DIR")
	}
	switch sub {
	case "inspect":
		rep, err := incremental.Inspect(*cacheDir)
		if err != nil {
			return reject(errOut, "read_failed", err.Error())
		}
		_ = json.NewEncoder(out).Encode(rep)
		return 0
	case "clear":
		if err := incremental.Clear(*cacheDir); err != nil {
			return reject(errOut, "invalid_argument", err.Error())
		}
		_ = json.NewEncoder(out).Encode(map[string]string{"status": "cleared", "cache_dir": *cacheDir})
		return 0
	default:
		return reject(errOut, "invalid_argument", "unknown cache subcommand; expected inspect or clear")
	}
}

func validateOutputPath(outPath, rootDir string) error {
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return err
	}
	resolvedOut, err := resolveOutputAncestors(absOut)
	if err != nil {
		return err
	}
	absRoot, err := filepath.Abs(rootDir)
	if err == nil {
		if evalRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
			absRoot = evalRoot
		}
		for _, cand := range []string{absOut, resolvedOut} {
			if rel, err := filepath.Rel(absRoot, cand); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return errors.New("refusing to write report output inside analyzed source root")
			}
		}
	}
	if info, err := os.Lstat(absOut); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
			return errors.New("refusing to write output to symlink or directory")
		}
	}
	// Reject any symlink along existing ancestors of outPath (NEW-12).
	for cur := filepath.Dir(absOut); ; {
		if info, err := os.Lstat(cur); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return errors.New("refusing to write output under symlink ancestor directory")
			}
			if !info.IsDir() {
				return errors.New("output parent path is not a directory")
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

func resolveOutputAncestors(absPath string) (string, error) {
	cur := filepath.Clean(absPath)
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", err
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return absPath, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func atomicWriteFile(dstPath string, data []byte) error {
	absDst, err := filepath.Abs(dstPath)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(absDst); err == nil && (info.Mode()&os.ModeSymlink != 0 || info.IsDir()) {
		return errors.New("refusing to overwrite symlink or directory")
	}
	dir := filepath.Dir(absDst)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if dinfo, err := os.Lstat(dir); err != nil || dinfo.Mode()&os.ModeSymlink != 0 || !dinfo.IsDir() {
		return errors.New("refusing to write output under symlink or non-directory")
	}
	tmp, err := os.CreateTemp(dir, ".taintloom-out-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, absDst); err != nil {
		return err
	}
	ok = true
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	if code < 0 {
		fmt.Fprintln(os.Stderr, "unexpected exit status")
		code = 2
	}
	os.Exit(code)
}
