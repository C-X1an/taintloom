// Package incremental implements content-addressed, checksum-verified,
// crash-safe summary caching and union old+new reverse-dependency invalidation
// (FR-007, REL-002, ADR-004, AC-013, AC-014, AC-015).
package incremental

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/C-X1an/taintloom/internal/frontend"
	"github.com/C-X1an/taintloom/internal/policy"
	"github.com/C-X1an/taintloom/internal/summary"
)

const (
	CacheSchemaVersion = 1
	AnalyzerVersion    = "0.1.0"
	DefaultMaxBytes    = 512 << 20 // 512 MiB (PRD NFR-002)
	MaxObjectBytes     = 16 << 20
	MaxQuarantineFiles = 32
	markerFilename     = "MARKER"
	markerContent      = "taintloom-cache-v1\n"
)

var (
	ErrCachePathUnsafe = errors.New("unsafe cache directory path")
	ErrCacheLocked     = errors.New("cache is locked by another writer")
	ErrNotOwnedCache   = errors.New("directory is not an initialized TaintLoom cache")
)

// EnvDescriptor defines the complete semantic identity of an analysis run.
// Changing ANY field changes EnvIdentity and conservatively invalidates cache reuse (AC-014).
type EnvDescriptor struct {
	CacheSchemaVersion  int      `json:"cache_schema_version"`
	AnalyzerVersion     string   `json:"analyzer_version"`
	GoVersion           string   `json:"go_version"`
	XToolsVersion       string   `json:"x_tools_version"`
	GOOS                string   `json:"goos"`
	GOARCH              string   `json:"goarch"`
	BuildTags           []string `json:"build_tags"`
	ModulePath          string   `json:"module_path"`
	GoModSHA256         string   `json:"go_mod_sha256"`
	GoSumSHA256         string   `json:"go_sum_sha256"`
	PolicySHA256        string   `json:"policy_sha256"`
	DynamicUniverseHash string   `json:"dynamic_universe_hash"`
	GlobalsInitHash     string   `json:"globals_init_hash"`
	MaxWork             int      `json:"max_work"`
}

// ComputeEnvIdentity hashes the canonical JSON serialization of EnvDescriptor.
func ComputeEnvIdentity(lp *frontend.LoweredProgram, pol policy.Policy, maxWork int) (EnvDescriptor, string) {
	tags := append([]string(nil), lp.Toolchain.BuildTags...)
	sort.Strings(tags)
	if tags == nil {
		tags = []string{}
	}
	desc := EnvDescriptor{
		CacheSchemaVersion:  CacheSchemaVersion,
		AnalyzerVersion:     AnalyzerVersion,
		GoVersion:           lp.Toolchain.GoVersion,
		XToolsVersion:       lp.Toolchain.XToolsVersion,
		GOOS:                lp.Toolchain.GOOS,
		GOARCH:              lp.Toolchain.GOARCH,
		BuildTags:           tags,
		ModulePath:          lp.Snapshot.ModulePath,
		GoModSHA256:         lp.Snapshot.GoModSHA256,
		GoSumSHA256:         lp.Snapshot.GoSumSHA256,
		PolicySHA256:        pol.SHA256(),
		DynamicUniverseHash: lp.DynamicUniverseHash,
		GlobalsInitHash:     lp.GlobalsInitHash,
		MaxWork:             maxWork,
	}
	b, _ := json.Marshal(desc)
	sum := sha256.Sum256(b)
	return desc, hex.EncodeToString(sum[:])
}

// CacheObject is the immutable, checksum-verified on-disk summary object.
type CacheObject struct {
	SchemaVersion int                  `json:"schema_version"`
	EnvIdentity   string               `json:"env_identity"`
	FunctionID    string               `json:"function_id"`
	BodyHash      string               `json:"body_hash"`
	DepsOut       []string             `json:"deps_out"`
	Summary       *summary.FuncSummary `json:"summary"`
	PayloadSHA256 string               `json:"payload_sha256"`
}

// IndexEntry is a non-authoritative hint for one function in index.json.
type IndexEntry struct {
	ObjectHash string   `json:"object_hash"`
	BodyHash   string   `json:"body_hash"`
	DepsOut    []string `json:"deps_out"`
}

// CacheIndex maps function IDs to object hashes for one EnvIdentity.
type CacheIndex struct {
	SchemaVersion int                   `json:"schema_version"`
	EnvIdentity   string                `json:"env_identity"`
	Functions     map[string]IndexEntry `json:"functions"`
}

// InspectReport describes the on-disk state of a cache directory.
type InspectReport struct {
	CacheDir       string `json:"cache_dir"`
	Initialized    bool   `json:"initialized"`
	SchemaVersion  int    `json:"schema_version"`
	EnvIdentity    string `json:"env_identity,omitempty"`
	IndexedFuncs   int    `json:"indexed_funcs"`
	ObjectFiles    int    `json:"object_files"`
	ValidObjects   int    `json:"valid_objects"`
	CorruptObjects int    `json:"corrupt_objects"`
	Quarantined    int    `json:"quarantined"`
	TotalBytes     int64  `json:"total_bytes"`
}

// CrashHook is invoked at publication boundaries during fault-injection tests (AC-015).
// Returning a non-nil error aborts publication at that exact stage.
type CrashHook func(stage string) error

// Store manages an owned, single-writer, content-addressed cache directory.
type Store struct {
	RootDir   string
	V1Dir     string
	ObjDir    string
	TmpDir    string
	QuarDir   string
	MaxBytes  int64
	CrashHook CrashHook

	lockFile *os.File
}

// Open validates cacheDir (rejecting symlinks and overlap with sourceRoot) and initializes
// the v1 cache layout with an exclusive non-blocking file lock.
func Open(cacheDir, sourceRoot string, maxBytes int64) (*Store, error) {
	if cacheDir == "" {
		return nil, ErrCachePathUnsafe
	}
	absCache, err := filepath.Abs(cacheDir)
	if err != nil {
		return nil, err
	}
	if sourceRoot != "" {
		absSrc, err := filepath.Abs(sourceRoot)
		if err == nil {
			if evalSrc, err := filepath.EvalSymlinks(absSrc); err == nil {
				absSrc = evalSrc
			}
			// Cache must never overlap or reside inside source root (nor contain source root).
			if pathOverlaps(absCache, absSrc) || pathOverlaps(absSrc, absCache) {
				return nil, fmt.Errorf("%w: cache directory overlaps source root", ErrCachePathUnsafe)
			}
		}
	}
	// Reject existing symlink at cacheDir.
	if info, err := os.Lstat(absCache); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("%w: cache path is symlink or non-directory", ErrCachePathUnsafe)
		}
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	v1 := filepath.Join(absCache, "v1")
	s := &Store{
		RootDir:  absCache,
		V1Dir:    v1,
		ObjDir:   filepath.Join(v1, "objects"),
		TmpDir:   filepath.Join(v1, "tmp"),
		QuarDir:  filepath.Join(v1, "quarantine"),
		MaxBytes: maxBytes,
	}
	for _, d := range []string{absCache, s.V1Dir, s.ObjDir, s.TmpDir, s.QuarDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			return nil, err
		}
		if info, err := os.Lstat(d); err != nil || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink in cache path %s", ErrCachePathUnsafe, d)
		}
	}

	// Acquire single-writer flock without auto-deleting any active lock.
	lockPath := filepath.Join(s.V1Dir, "LOCK")
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lf.Close()
		return nil, ErrCacheLocked
	}
	_ = lf.Truncate(0)
	_, _ = fmt.Fprintf(lf, "pid=%d\n", os.Getpid())
	_ = lf.Sync()
	s.lockFile = lf

	// Write ownership sentinel marker.
	markerPath := filepath.Join(s.V1Dir, markerFilename)
	if _, err := os.Lstat(markerPath); os.IsNotExist(err) {
		_ = os.WriteFile(markerPath, []byte(markerContent), 0600)
	}
	return s, nil
}

// Close releases the exclusive cache lock and cleans up abandoned temp files.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	// Clean up any leftover owned tmp files.
	if entries, err := os.ReadDir(s.TmpDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				_ = os.Remove(filepath.Join(s.TmpDir, e.Name()))
			}
		}
	}
	if s.lockFile != nil {
		_ = syscall.Flock(int(s.lockFile.Fd()), syscall.LOCK_UN)
		err := s.lockFile.Close()
		s.lockFile = nil
		return err
	}
	return nil
}

// LoadIndex reads and validates index.json. Any missing, corrupt, or wrong-schema
// index returns nil (caller treats as cold cache miss).
func (s *Store) LoadIndex(expectedEnv string) *CacheIndex {
	idxPath := filepath.Join(s.V1Dir, "index.json")
	b, err := readRegularSafe(idxPath, MaxObjectBytes)
	if err != nil {
		return nil
	}
	var idx CacheIndex
	if err := json.Unmarshal(b, &idx); err != nil {
		return nil
	}
	if idx.SchemaVersion != CacheSchemaVersion || idx.EnvIdentity != expectedEnv || idx.Functions == nil {
		return nil
	}
	return &idx
}

// LoadObject strictly validates checksum, filename digest, schema, env identity,
// function ID, and body hash. Corrupt objects are quarantined and never reused (AC-015).
func (s *Store) LoadObject(objectHash, expectedEnv, expectedFuncID, expectedBodyHash string) (*CacheObject, bool) {
	if !isHexSHA256(objectHash) {
		return nil, false
	}
	objPath := filepath.Join(s.ObjDir, objectHash+".json")
	raw, err := readRegularSafe(objPath, MaxObjectBytes)
	if err != nil {
		return nil, false
	}
	// Verify file content matches content-addressed filename hash.
	fileSum := sha256.Sum256(raw)
	if hex.EncodeToString(fileSum[:]) != objectHash {
		s.quarantine(objPath, objectHash)
		return nil, false
	}
	var obj CacheObject
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&obj); err != nil {
		s.quarantine(objPath, objectHash)
		return nil, false
	}
	if obj.SchemaVersion != CacheSchemaVersion ||
		obj.EnvIdentity != expectedEnv ||
		obj.FunctionID != expectedFuncID ||
		obj.BodyHash != expectedBodyHash ||
		obj.Summary == nil ||
		obj.Summary.Version != summary.SummarySchemaVersion ||
		obj.Summary.FunctionID != expectedFuncID ||
		obj.Summary.BodyHash != expectedBodyHash {
		return nil, false
	}
	if payloadHash(obj.Summary, obj.DepsOut) != obj.PayloadSHA256 {
		s.quarantine(objPath, objectHash)
		return nil, false
	}
	obj.Summary.Canonicalize()
	return &obj, true
}

// PublishObject atomically writes a checksummed immutable CacheObject and returns its SHA256.
// Callers publishing multiple objects in one batch should call SyncObjectsDir once before PublishIndex.
func (s *Store) PublishObject(envID string, sum *summary.FuncSummary, depsOut []string) (string, error) {
	if sum == nil {
		return "", errors.New("summary is nil")
	}
	deps := append([]string(nil), depsOut...)
	sort.Strings(deps)
	sum.Canonicalize()
	obj := CacheObject{
		SchemaVersion: CacheSchemaVersion,
		EnvIdentity:   envID,
		FunctionID:    sum.FunctionID,
		BodyHash:      sum.BodyHash,
		DepsOut:       deps,
		Summary:       sum,
		PayloadSHA256: payloadHash(sum, deps),
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	if int64(len(raw)) > MaxObjectBytes {
		return "", errors.New("cache object exceeds size limit")
	}
	digestBytes := sha256.Sum256(raw)
	objHash := hex.EncodeToString(digestBytes[:])
	finalPath := filepath.Join(s.ObjDir, objHash+".json")

	// Already exists and verified? Keep immutable object untouched.
	if _, ok := s.LoadObject(objHash, envID, sum.FunctionID, sum.BodyHash); ok {
		return objHash, nil
	}

	if err := s.atomicWrite(finalPath, raw, "object", false); err != nil {
		return "", err
	}
	return objHash, nil
}

// SyncObjectsDir fsyncs the objects directory once after publishing a batch of objects.
func (s *Store) SyncObjectsDir() error {
	return syncDir(s.ObjDir)
}

// PublishIndex atomically replaces index.json after all referenced objects exist.
func (s *Store) PublishIndex(idx *CacheIndex) error {
	if idx == nil {
		return errors.New("index is nil")
	}
	idx.SchemaVersion = CacheSchemaVersion
	raw, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return s.atomicWrite(filepath.Join(s.V1Dir, "index.json"), raw, "index", true)
}

// Evict enforces MaxBytes by removing oldest-unused objects (never touches source).
func (s *Store) Evict(keepHashes map[string]bool) error {
	entries, err := os.ReadDir(s.ObjDir)
	if err != nil {
		return err
	}
	type fileInfo struct {
		path  string
		hash  string
		size  int64
		mtime int64
	}
	var all []fileInfo
	var total int64
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(s.ObjDir, e.Name())
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		h := strings.TrimSuffix(e.Name(), ".json")
		all = append(all, fileInfo{path: p, hash: h, size: info.Size(), mtime: info.ModTime().UnixNano()})
		total += info.Size()
	}
	if total <= s.MaxBytes {
		return nil
	}
	sort.Slice(all, func(i, j int) bool { return all[i].mtime < all[j].mtime })
	for _, f := range all {
		if total <= s.MaxBytes {
			break
		}
		if keepHashes[f.hash] {
			continue
		}
		if os.Remove(f.path) == nil {
			total -= f.size
		}
	}
	return nil
}

func (s *Store) atomicWrite(finalPath string, data []byte, kind string, syncParent bool) error {
	if s.CrashHook != nil {
		if err := s.CrashHook("before_" + kind + "_write"); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(s.TmpDir, kind+"-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return err
	}
	// Write first half to test partial-write crashpoint if configured.
	mid := len(data) / 2
	if _, err := tmp.Write(data[:mid]); err != nil {
		return err
	}
	if s.CrashHook != nil {
		if err := s.CrashHook("after_" + kind + "_partial_write"); err != nil {
			return err
		}
	}
	if _, err := tmp.Write(data[mid:]); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if s.CrashHook != nil {
		if err := s.CrashHook("before_" + kind + "_rename"); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return err
	}
	if syncParent {
		_ = syncDir(filepath.Dir(finalPath))
	}
	success = true
	return nil
}

func (s *Store) quarantine(objPath, hash string) {
	entries, _ := os.ReadDir(s.QuarDir)
	if len(entries) >= MaxQuarantineFiles {
		_ = os.Remove(objPath)
		return
	}
	dst := filepath.Join(s.QuarDir, hash+".corrupt")
	if err := os.Rename(objPath, dst); err != nil {
		_ = os.Remove(objPath)
	}
}

// Inspect reads metadata and validates objects in cacheDir without mutating it.
func Inspect(cacheDir string) (InspectReport, error) {
	rep := InspectReport{CacheDir: cacheDir, SchemaVersion: CacheSchemaVersion}
	absCache, err := filepath.Abs(cacheDir)
	if err != nil {
		return rep, err
	}
	v1 := filepath.Join(absCache, "v1")
	if b, err := os.ReadFile(filepath.Join(v1, markerFilename)); err == nil && string(b) == markerContent {
		rep.Initialized = true
	} else {
		return rep, nil
	}
	if idxBytes, err := readRegularSafe(filepath.Join(v1, "index.json"), MaxObjectBytes); err == nil {
		var idx CacheIndex
		if json.Unmarshal(idxBytes, &idx) == nil && idx.SchemaVersion == CacheSchemaVersion {
			rep.EnvIdentity = idx.EnvIdentity
			rep.IndexedFuncs = len(idx.Functions)
		}
	}
	objDir := filepath.Join(v1, "objects")
	if entries, err := os.ReadDir(objDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			p := filepath.Join(objDir, e.Name())
			raw, err := readRegularSafe(p, MaxObjectBytes)
			if err != nil {
				rep.CorruptObjects++
				continue
			}
			rep.ObjectFiles++
			rep.TotalBytes += int64(len(raw))
			h := strings.TrimSuffix(e.Name(), ".json")
			sum := sha256.Sum256(raw)
			var obj CacheObject
			if hex.EncodeToString(sum[:]) == h && json.Unmarshal(raw, &obj) == nil &&
				obj.SchemaVersion == CacheSchemaVersion && obj.Summary != nil &&
				payloadHash(obj.Summary, obj.DepsOut) == obj.PayloadSHA256 {
				rep.ValidObjects++
			} else {
				rep.CorruptObjects++
			}
		}
	}
	if qentries, err := os.ReadDir(filepath.Join(v1, "quarantine")); err == nil {
		rep.Quarantined = len(qentries)
	}
	return rep, nil
}

// Clear safely removes cached contents ONLY from a verified owned TaintLoom cache
// directory (refuses any directory containing go.mod/.git or lacking the v1 marker).
func Clear(cacheDir string) error {
	absCache, err := filepath.Abs(cacheDir)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(absCache); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return ErrCachePathUnsafe
	}
	// Refuse if directory looks like a Go source tree or Git repo.
	for _, sentinel := range []string{"go.mod", ".git"} {
		if _, err := os.Lstat(filepath.Join(absCache, sentinel)); err == nil {
			return fmt.Errorf("%w: refusing to clear directory containing %s", ErrNotOwnedCache, sentinel)
		}
	}
	v1 := filepath.Join(absCache, "v1")
	b, err := os.ReadFile(filepath.Join(v1, markerFilename))
	if err != nil || string(b) != markerContent {
		return ErrNotOwnedCache
	}
	// Acquire non-blocking exclusive lock before clearing to prevent races with active writers (F-003).
	lockPath := filepath.Join(v1, "LOCK")
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return ErrCacheLocked
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	for _, sub := range []string{"objects", "tmp", "quarantine"} {
		_ = os.RemoveAll(filepath.Join(v1, sub))
		_ = os.MkdirAll(filepath.Join(v1, sub), 0700)
	}
	_ = os.Remove(filepath.Join(v1, "index.json"))
	return nil
}

func payloadHash(sum *summary.FuncSummary, depsOut []string) string {
	b, _ := json.Marshal(struct {
		Summary *summary.FuncSummary `json:"summary"`
		DepsOut []string             `json:"deps_out"`
	}{Summary: sum, DepsOut: depsOut})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func readRegularSafe(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("not a regular non-symlink file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		return nil, errors.New("cache file read/size error")
	}
	return b, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func pathOverlaps(child, parent string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

// Keep unused import check satisfied for io/fs if needed.
var _ fs.FileMode = 0600
