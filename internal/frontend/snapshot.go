// Package frontend implements bounded, immutable Go source snapshotting,
// OS-isolated offline loading, typed SSA lowering, and explicit unsupported
// feature diagnostics (FR-004, FR-006, SEC-001, AC-009, AC-012, AC-016).
package frontend

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/mod/modfile"
)

var (
	ErrSymlinkEscape = errors.New("symlink detected inside source root")
	ErrReplaceEscape = errors.New("go.mod replace directive escapes source root")
	ErrGoWorkPresent = errors.New("go.work file is not permitted in isolated module snapshot")
	ErrInputLimit    = errors.New("source snapshot exceeds input limits")
)

// Limits enforces bounded source ingestion (PRD NFR-002 / SEC-003).
type Limits struct {
	MaxFiles      int
	MaxTotalBytes int64
	MaxFileBytes  int64
}

// DefaultLimits returns the v1 PRD ingestion bounds.
func DefaultLimits() Limits {
	return Limits{
		MaxFiles:      10000,
		MaxTotalBytes: 100 << 20, // 100 MiB
		MaxFileBytes:  1 << 20,   // 1 MiB
	}
}

// Diagnostic records an explicit unsupported construct or analysis limitation.
type Diagnostic struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Function string `json:"function,omitempty"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Col      int    `json:"col,omitempty"`
}

// FileRecord records one snapshotted regular file.
type FileRecord struct {
	RelPath string
	SHA256  string
	Size    int64
}

// Snapshot is an immutable, read-only copy of a validated Go module tree.
type Snapshot struct {
	RootAbs        string
	SnapDir        string
	ModulePath     string
	SnapshotSHA256 string
	GoModSHA256    string
	GoSumSHA256    string
	Files          []FileRecord
	PreDiagnostics []Diagnostic
	TotalBytes     int64
	FileCount      int
}

// Close removes the owned temporary snapshot copy (never touches RootAbs).
func (s *Snapshot) Close() error {
	if s == nil || s.SnapDir == "" {
		return nil
	}
	// Restore write bits on owned snapshot copy so RemoveAll succeeds cleanly.
	_ = filepath.WalkDir(s.SnapDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(path, 0700)
		} else {
			_ = os.Chmod(path, 0600)
		}
		return nil
	})
	return os.RemoveAll(s.SnapDir)
}

// CreateSnapshot validates rootDir without following symlinks, checks go.mod
// replace directives for path escape, scans for cgo/assembly indicators, and
// materializes an immutable read-only copy under tmpParent.
func CreateSnapshot(rootDir, tmpParent string, lim Limits) (*Snapshot, error) {
	if lim.MaxFiles <= 0 {
		lim.MaxFiles = DefaultLimits().MaxFiles
	}
	if lim.MaxTotalBytes <= 0 {
		lim.MaxTotalBytes = DefaultLimits().MaxTotalBytes
	}
	if lim.MaxFileBytes <= 0 {
		lim.MaxFileBytes = DefaultLimits().MaxFileBytes
	}
	if rootDir == "" {
		return nil, errors.New("root directory is required")
	}
	linfo, err := os.Lstat(rootDir)
	if err != nil {
		return nil, fmt.Errorf("cannot stat root directory: %w", err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: root directory is a symlink", ErrSymlinkEscape)
	}
	if !linfo.IsDir() {
		return nil, errors.New("root path is not a directory")
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}
	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, err
	}
	if tmpParent == "" {
		tmpParent = os.TempDir()
	}
	if err := os.MkdirAll(tmpParent, 0700); err != nil {
		return nil, err
	}
	snapDir, err := os.MkdirTemp(tmpParent, "taintloom-snap-*")
	if err != nil {
		return nil, err
	}
	snap := &Snapshot{
		RootAbs: resolvedRoot,
		SnapDir: snapDir,
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = snap.Close()
		}
	}()

	type goModFile struct {
		relDir string
		data   []byte
	}
	var allGoMods []goModFile
	var goModBytes []byte
	var goSumBytes []byte
	hasGoMod := false
	var dirsCreated []string
	var filesCreated []string

	err = filepath.WalkDir(resolvedRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == resolvedRoot {
			return nil
		}
		rel, err := filepath.Rel(resolvedRoot, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == ".." || strings.HasPrefix(relSlash, "../") {
			return ErrSymlinkEscape
		}
		// Always Lstat to catch symlinks even if DirEntry cached type differs.
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlinkEscape, relSlash)
		}
		base := filepath.Base(path)
		if info.IsDir() {
			if base == ".git" || base == ".work" {
				return filepath.SkipDir
			}
			dstDir := filepath.Join(snapDir, rel)
			if err := os.MkdirAll(dstDir, 0700); err != nil {
				return err
			}
			dirsCreated = append(dirsCreated, dstDir)
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular file rejected in source root: %s", relSlash)
		}
		if filepath.Base(relSlash) == "go.work" {
			return ErrGoWorkPresent
		}
		snap.FileCount++
		if snap.FileCount > lim.MaxFiles {
			return fmt.Errorf("%w: file count exceeds %d", ErrInputLimit, lim.MaxFiles)
		}
		if info.Size() > lim.MaxFileBytes {
			return fmt.Errorf("%w: file %s exceeds %d bytes", ErrInputLimit, relSlash, lim.MaxFileBytes)
		}
		snap.TotalBytes += info.Size()
		if snap.TotalBytes > lim.MaxTotalBytes {
			return fmt.Errorf("%w: total size exceeds %d bytes", ErrInputLimit, lim.MaxTotalBytes)
		}

		data, err := readRegularBounded(path, lim.MaxFileBytes)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		digest := hex.EncodeToString(sum[:])

		dstPath := filepath.Join(snapDir, rel)
		if err := os.MkdirAll(filepath.Dir(dstPath), 0700); err != nil {
			return err
		}
		if err := os.WriteFile(dstPath, data, 0600); err != nil {
			return err
		}
		filesCreated = append(filesCreated, dstPath)
		snap.Files = append(snap.Files, FileRecord{
			RelPath: relSlash,
			SHA256:  digest,
			Size:    int64(len(data)),
		})

		if filepath.Base(relSlash) == "go.mod" {
			allGoMods = append(allGoMods, goModFile{relDir: filepath.Dir(rel), data: data})
		}
		if relSlash == "go.mod" {
			hasGoMod = true
			goModBytes = data
			snap.GoModSHA256 = digest
		} else if relSlash == "go.sum" {
			goSumBytes = data
			snap.GoSumSHA256 = digest
		}

		lowerExt := strings.ToLower(filepath.Ext(relSlash))
		if lowerExt == ".s" || lowerExt == ".syso" {
			snap.PreDiagnostics = append(snap.PreDiagnostics, Diagnostic{
				Code:    "unsupported:assembly",
				Message: "assembly or binary object file is outside supported v1 Go subset",
				File:    relSlash,
			})
		} else if lowerExt == ".go" {
			scanGoFilePreDiagnostics(relSlash, data, &snap.PreDiagnostics)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !hasGoMod {
		return nil, errors.New("source root must contain a go.mod file")
	}

	mf, err := modfile.Parse("go.mod", goModBytes, nil)
	if err != nil || mf.Module == nil || mf.Module.Mod.Path == "" {
		return nil, errors.New("invalid go.mod file")
	}
	snap.ModulePath = mf.Module.Mod.Path
	_ = goSumBytes

	// Validate every replace directive in EVERY go.mod file (root and nested)
	// strictly stays within the snapshot root (F-001 / AC-016).
	for _, gm := range allGoMods {
		gmf, perr := modfile.Parse("go.mod", gm.data, nil)
		if perr != nil {
			return nil, fmt.Errorf("invalid nested go.mod in %s", filepath.ToSlash(gm.relDir))
		}
		baseDir := filepath.Join(resolvedRoot, gm.relDir)
		for _, rep := range gmf.Replace {
			target := rep.New.Path
			if modfile.IsDirectoryPath(target) || filepath.IsAbs(target) || strings.HasPrefix(target, ".") || strings.HasPrefix(target, "/") || strings.HasPrefix(target, "\\") {
				if filepath.IsAbs(target) {
					return nil, fmt.Errorf("%w: absolute replace path %q", ErrReplaceEscape, target)
				}
				cleaned := filepath.Clean(filepath.Join(baseDir, target))
				rel, err := filepath.Rel(resolvedRoot, cleaned)
				if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
					return nil, fmt.Errorf("%w: replace target %q escapes root", ErrReplaceEscape, target)
				}
			}
		}
	}

	// Sort files & diagnostics deterministically and compute snapshot hash.
	sort.Slice(snap.Files, func(i, j int) bool { return snap.Files[i].RelPath < snap.Files[j].RelPath })
	SortDiagnostics(snap.PreDiagnostics)

	h := sha256.New()
	for _, f := range snap.Files {
		h.Write([]byte(f.RelPath))
		h.Write([]byte{0})
		h.Write([]byte(f.SHA256))
		h.Write([]byte{'\n'})
	}
	snap.SnapshotSHA256 = hex.EncodeToString(h.Sum(nil))

	// Lock down snapshot permissions read-only (0400 files, 0500 dirs bottom-up).
	for _, fp := range filesCreated {
		_ = os.Chmod(fp, 0400)
	}
	sort.Slice(dirsCreated, func(i, j int) bool { return len(dirsCreated[i]) > len(dirsCreated[j]) })
	for _, dp := range dirsCreated {
		_ = os.Chmod(dp, 0500)
	}
	_ = os.Chmod(snapDir, 0500)

	cleanupOnErr = false
	return snap, nil
}

func readRegularBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("file changed to non-regular during snapshot")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: file grew past %d bytes", ErrInputLimit, maxBytes)
	}
	return data, nil
}

func scanGoFilePreDiagnostics(relSlash string, data []byte, out *[]Diagnostic) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relSlash, data, parser.ImportsOnly)
	if err != nil {
		return
	}
	for _, imp := range file.Imports {
		val, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			val = strings.Trim(imp.Path.Value, "\"`")
		}
		if val == "C" {
			pos := fset.Position(imp.Pos())
			*out = append(*out, Diagnostic{
				Code:    "unsupported:cgo",
				Message: "cgo import \"C\" is disabled and outside supported v1 Go subset",
				File:    relSlash,
				Line:    pos.Line,
				Col:     pos.Column,
			})
		}
	}
}

// SortDiagnostics sorts diagnostics deterministically and deduplicates identical entries.
func SortDiagnostics(ds []Diagnostic) []Diagnostic {
	sort.Slice(ds, func(i, j int) bool {
		a, b := ds[i], ds[j]
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		if a.Function != b.Function {
			return a.Function < b.Function
		}
		return a.Message < b.Message
	})
	if len(ds) <= 1 {
		return ds
	}
	out := ds[:1]
	for _, d := range ds[1:] {
		if d != out[len(out)-1] {
			out = append(out, d)
		}
	}
	return out
}
