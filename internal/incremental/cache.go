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
	"time"

	"github.com/C-X1an/taintloom/internal/frontend"
	"github.com/C-X1an/taintloom/internal/policy"
	"github.com/C-X1an/taintloom/internal/summary"
)

const (
	CacheSchemaVersion = 1
	AnalyzerVersion    = "0.1.0"
	DefaultMaxBytes    = 512 << 20 // 512 MiB (PRD NFR-002)
	DefaultTTL         = 7 * 24 * time.Hour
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
	ManifestHash  string                `json:"manifest_hash,omitempty"`
	Functions     map[string]IndexEntry `json:"functions"`
}

// ManifestObject is a checksummed on-disk wrapper around frontend.FrontendManifest.
type ManifestObject struct {
	SchemaVersion int                        `json:"schema_version"`
	EnvIdentity   string                     `json:"env_identity"`
	Manifest      *frontend.FrontendManifest `json:"manifest"`
	PayloadSHA256 string                     `json:"payload_sha256"`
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
	RootDir     string
	V1Dir       string
	ObjDir      string
	ManifestDir string
	TmpDir      string
	QuarDir     string
	MaxBytes    int64
	TTL         time.Duration
	NowFunc     func() time.Time
	CrashHook   CrashHook

	lockFile *os.File
}

func (s *Store) now() time.Time {
	if s != nil && s.NowFunc != nil {
		return s.NowFunc()
	}
	return time.Now()
}

func (s *Store) ttl() time.Duration {
	if s != nil && s.TTL > 0 {
		return s.TTL
	}
	return DefaultTTL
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
	resolvedCache, err := resolveWithAncestors(absCache)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCachePathUnsafe, err)
	}
	if sourceRoot != "" {
		absSrc, err := filepath.Abs(sourceRoot)
		if err == nil {
			if evalSrc, err := filepath.EvalSymlinks(absSrc); err == nil {
				absSrc = evalSrc
			}
			// Cache must never overlap or reside inside source root (nor contain source root),
			// even when reached indirectly through an ancestor symlink (TH-003).
			if pathOverlaps(resolvedCache, absSrc) || pathOverlaps(absSrc, resolvedCache) ||
				pathOverlaps(absCache, absSrc) || pathOverlaps(absSrc, absCache) {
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

	v1 := filepath.Join(resolvedCache, "v1")
	s := &Store{
		RootDir:     resolvedCache,
		V1Dir:       v1,
		ObjDir:      filepath.Join(v1, "objects"),
		ManifestDir: filepath.Join(v1, "manifests"),
		TmpDir:      filepath.Join(v1, "tmp"),
		QuarDir:     filepath.Join(v1, "quarantine"),
		MaxBytes:    maxBytes,
	}
	for _, d := range []string{resolvedCache, s.V1Dir, s.ObjDir, s.ManifestDir, s.TmpDir, s.QuarDir} {
		if err := rejectIfSymlinkOrNonDir(d); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(d, 0700); err != nil {
			return nil, err
		}
		if info, err := os.Lstat(d); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("%w: symlink or non-directory in cache path %s", ErrCachePathUnsafe, d)
		}
	}

	// Acquire single-writer flock without following symlinks or truncating arbitrary targets (NEW-02 / AUD-03).
	lockPath := filepath.Join(s.V1Dir, "LOCK")
	lf, err := openLockFileSafe(lockPath)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lf.Close()
		return nil, ErrCacheLocked
	}
	_ = lf.Truncate(0)
	_, _ = fmt.Fprintf(lf, "pid=%d\n", os.Getpid())
	s.lockFile = lf

	// Write or strictly verify ownership sentinel marker without following symlinks (AUD-03).
	markerPath := filepath.Join(s.V1Dir, markerFilename)
	if info, err := os.Lstat(markerPath); os.IsNotExist(err) {
		mf, merr := os.OpenFile(markerPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
		if merr != nil {
			_ = s.Close()
			return nil, fmt.Errorf("%w: cannot create MARKER: %v", ErrCachePathUnsafe, merr)
		}
		_, werr := mf.WriteString(markerContent)
		cerr := mf.Close()
		if werr != nil || cerr != nil {
			_ = s.Close()
			return nil, fmt.Errorf("cannot write cache MARKER")
		}
	} else if err != nil {
		_ = s.Close()
		return nil, err
	} else if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		_ = s.Close()
		return nil, fmt.Errorf("%w: MARKER is a symlink or non-regular file", ErrCachePathUnsafe)
	} else {
		b, rerr := readRegularSafe(markerPath, 1024)
		if rerr != nil || string(b) != markerContent {
			_ = s.Close()
			return nil, ErrNotOwnedCache
		}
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
	// Refresh mtime on cache hit so Evict enforces true oldest-unused (LRU) and TTL (AUD-12).
	now := s.now()
	_ = os.Chtimes(objPath, now, now)
	return &obj, true
}

// BatchPublisher stages multiple immutable cache objects and an optional manifest
// as bounded temp files, flushes all staged files to durable storage in a single
// filesystem barrier (Linux syncfs with per-file fsync fallback), atomically renames
// them into place, and syncs parent directories BEFORE index publication (AC-015).
type BatchPublisher struct {
	store       *Store
	staged      []stagedFile
	touchedDirs map[string]bool
}

type stagedFile struct {
	tmpPath   string
	finalPath string
	kind      string
}

// NewBatch begins a batched durable publication transaction on s.
func (s *Store) NewBatch() *BatchPublisher {
	return &BatchPublisher{
		store:       s,
		touchedDirs: map[string]bool{},
	}
}

// StageObject serializes and stages an immutable CacheObject in v1/tmp/ without
// renaming it yet. Returns its content-addressed SHA-256.
func (bp *BatchPublisher) StageObject(envID string, sum *summary.FuncSummary, depsOut []string) (string, error) {
	if sum == nil {
		return "", errors.New("summary is nil")
	}
	raw, objHash, finalPath, err := bp.store.encodeObject(envID, sum, depsOut)
	if err != nil {
		return "", err
	}
	if _, ok := bp.store.LoadObject(objHash, envID, sum.FunctionID, sum.BodyHash); ok {
		return objHash, nil
	}
	tmpPath, err := bp.store.stageTempFile(raw, "object")
	if err != nil {
		return "", err
	}
	bp.staged = append(bp.staged, stagedFile{tmpPath: tmpPath, finalPath: finalPath, kind: "object"})
	bp.touchedDirs[filepath.Dir(finalPath)] = true
	return objHash, nil
}

// StageManifest serializes and stages an immutable FrontendManifest in v1/tmp/.
func (bp *BatchPublisher) StageManifest(envID string, m *frontend.FrontendManifest) (string, error) {
	if m == nil {
		return "", nil
	}
	raw, hash, finalPath, err := bp.store.encodeManifest(envID, m)
	if err != nil {
		return "", err
	}
	if _, ok := bp.store.LoadManifest(hash, envID); ok {
		return hash, nil
	}
	tmpPath, err := bp.store.stageTempFile(raw, "manifest")
	if err != nil {
		return "", err
	}
	bp.staged = append(bp.staged, stagedFile{tmpPath: tmpPath, finalPath: finalPath, kind: "manifest"})
	bp.touchedDirs[filepath.Dir(finalPath)] = true
	return hash, nil
}

// Commit flushes all staged temp files durably to disk, atomically renames each
// to its content-addressed path, and synchronizes target directories.
func (bp *BatchPublisher) Commit() error {
	if len(bp.staged) == 0 {
		return nil
	}
	// 1. Flush all staged temp file data & metadata before ANY rename.
	if err := syncFilesystem(bp.store.TmpDir); err != nil {
		for _, st := range bp.staged {
			if serr := syncPath(st.tmpPath); serr != nil {
				return serr
			}
		}
	}
	// 2. Atomically rename all flushed temp files into final content-addressed paths.
	for i, st := range bp.staged {
		if bp.store.CrashHook != nil {
			if err := bp.store.CrashHook("before_" + st.kind + "_rename"); err != nil {
				return err
			}
		}
		if err := os.Rename(st.tmpPath, st.finalPath); err != nil {
			return err
		}
		bp.staged[i].tmpPath = ""
	}
	// 3. Synchronize parent directories before caller publishes index.json.
	if err := syncFilesystem(bp.store.V1Dir); err != nil {
		for d := range bp.touchedDirs {
			_ = syncDir(d)
		}
	}
	bp.staged = nil
	return nil
}

// Abort deletes any unrenamed staged temp files left in v1/tmp/.
func (bp *BatchPublisher) Abort() {
	for _, st := range bp.staged {
		if st.tmpPath != "" {
			_ = os.Remove(st.tmpPath)
		}
	}
	bp.staged = nil
}

func (s *Store) encodeObject(envID string, sum *summary.FuncSummary, depsOut []string) ([]byte, string, string, error) {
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
		return nil, "", "", err
	}
	raw = append(raw, '\n')
	if int64(len(raw)) > MaxObjectBytes {
		return nil, "", "", errors.New("cache object exceeds size limit")
	}
	digestBytes := sha256.Sum256(raw)
	objHash := hex.EncodeToString(digestBytes[:])
	return raw, objHash, filepath.Join(s.ObjDir, objHash+".json"), nil
}

func (s *Store) encodeManifest(envID string, m *frontend.FrontendManifest) ([]byte, string, string, error) {
	mb, err := json.Marshal(m)
	if err != nil {
		return nil, "", "", err
	}
	mh := sha256.Sum256(mb)
	obj := ManifestObject{
		SchemaVersion: CacheSchemaVersion,
		EnvIdentity:   envID,
		Manifest:      m,
		PayloadSHA256: hex.EncodeToString(mh[:]),
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, "", "", err
	}
	raw = append(raw, '\n')
	if int64(len(raw)) > MaxObjectBytes {
		return nil, "", "", errors.New("manifest object exceeds size limit")
	}
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	return raw, hash, filepath.Join(s.ManifestDir, hash+".json"), nil
}

func (s *Store) stageTempFile(data []byte, kind string) (string, error) {
	if s.CrashHook != nil {
		if err := s.CrashHook("before_" + kind + "_write"); err != nil {
			return "", err
		}
	}
	tmp, err := os.CreateTemp(s.TmpDir, kind+"-*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return "", err
	}
	mid := len(data) / 2
	if _, err := tmp.Write(data[:mid]); err != nil {
		return "", err
	}
	if s.CrashHook != nil {
		if err := s.CrashHook("after_" + kind + "_partial_write"); err != nil {
			return "", err
		}
	}
	if _, err := tmp.Write(data[mid:]); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	ok = true
	return tmpPath, nil
}

// PublishObject atomically writes a checksummed immutable CacheObject and returns its SHA256.
// Callers publishing multiple objects should prefer NewBatch() for single-barrier durability.
func (s *Store) PublishObject(envID string, sum *summary.FuncSummary, depsOut []string) (string, error) {
	if sum == nil {
		return "", errors.New("summary is nil")
	}
	raw, objHash, finalPath, err := s.encodeObject(envID, sum, depsOut)
	if err != nil {
		return "", err
	}
	// Already exists and verified? Keep immutable object untouched.
	if _, ok := s.LoadObject(objHash, envID, sum.FunctionID, sum.BodyHash); ok {
		return objHash, nil
	}
	if err := s.atomicWrite(finalPath, raw, "object", true, false); err != nil {
		return "", err
	}
	return objHash, nil
}

// PublishManifest atomically writes a checksummed immutable FrontendManifest object.
func (s *Store) PublishManifest(envID string, m *frontend.FrontendManifest) (string, error) {
	if m == nil {
		return "", nil
	}
	raw, hash, finalPath, err := s.encodeManifest(envID, m)
	if err != nil {
		return "", err
	}
	if _, ok := s.LoadManifest(hash, envID); ok {
		return hash, nil
	}
	if err := s.atomicWrite(finalPath, raw, "manifest", true, true); err != nil {
		return "", err
	}
	return hash, nil
}

// LoadManifest strictly verifies checksum, schema, and env identity for a cached FrontendManifest.
func (s *Store) LoadManifest(hash, expectedEnv string) (*frontend.FrontendManifest, bool) {
	if !isHexSHA256(hash) {
		return nil, false
	}
	p := filepath.Join(s.ManifestDir, hash+".json")
	raw, err := readRegularSafe(p, MaxObjectBytes)
	if err != nil {
		return nil, false
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != hash {
		s.quarantine(p, "manifest-"+hash)
		return nil, false
	}
	var obj ManifestObject
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&obj); err != nil {
		s.quarantine(p, "manifest-"+hash)
		return nil, false
	}
	if obj.SchemaVersion != CacheSchemaVersion || obj.EnvIdentity != expectedEnv || obj.Manifest == nil ||
		obj.Manifest.Version != frontend.FrontendManifestVersion {
		return nil, false
	}
	mb, err := json.Marshal(obj.Manifest)
	if err != nil {
		return nil, false
	}
	mh := sha256.Sum256(mb)
	if hex.EncodeToString(mh[:]) != obj.PayloadSHA256 {
		s.quarantine(p, "manifest-"+hash)
		return nil, false
	}
	return obj.Manifest, true
}

// PruneManifests removes superseded manifest files other than keepHash.
func (s *Store) PruneManifests(keepHash string) {
	entries, err := os.ReadDir(s.ManifestDir)
	if err != nil {
		return
	}
	keepName := keepHash + ".json"
	for _, e := range entries {
		if e.IsDir() || e.Name() == keepName {
			continue
		}
		_ = os.Remove(filepath.Join(s.ManifestDir, e.Name()))
	}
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
	return s.atomicWrite(filepath.Join(s.V1Dir, "index.json"), raw, "index", true, true)
}

// Evict enforces the 7-day TTL retention policy (PRD.md) and MaxBytes budget across
// objects, manifests, and quarantine by removing expired then oldest-unused entries (AUD-12).
func (s *Store) Evict(keepHashes map[string]bool) error {
	cutoffNano := s.now().Add(-s.ttl()).UnixNano()
	entries, err := os.ReadDir(s.ObjDir)
	if err != nil {
		return err
	}
	type fileInfo struct {
		path  string
		key   string
		size  int64
		mtime int64
	}
	var allObjs []fileInfo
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
		mt := info.ModTime().UnixNano()
		if !keepHashes[h] && mt < cutoffNano {
			_ = os.Remove(p)
			continue
		}
		allObjs = append(allObjs, fileInfo{path: p, key: h, size: info.Size(), mtime: mt})
		total += info.Size()
	}

	// Include manifests/ sizes in total cache budget accounting (AUD-12).
	if mentries, merr := os.ReadDir(s.ManifestDir); merr == nil {
		for _, e := range mentries {
			if e.IsDir() {
				continue
			}
			p := filepath.Join(s.ManifestDir, e.Name())
			if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() {
				total += info.Size()
			}
		}
	}

	// Prune expired quarantine files and include remaining quarantine/ sizes in budget accounting.
	var allQuar []fileInfo
	if qentries, qerr := os.ReadDir(s.QuarDir); qerr == nil {
		for _, e := range qentries {
			if e.IsDir() {
				continue
			}
			p := filepath.Join(s.QuarDir, e.Name())
			info, err := os.Lstat(p)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			mt := info.ModTime().UnixNano()
			if mt < cutoffNano {
				_ = os.Remove(p)
				continue
			}
			allQuar = append(allQuar, fileInfo{path: p, key: e.Name(), size: info.Size(), mtime: mt})
			total += info.Size()
		}
	}

	if total <= s.MaxBytes {
		return nil
	}
	sort.Slice(allObjs, func(i, j int) bool {
		if allObjs[i].mtime != allObjs[j].mtime {
			return allObjs[i].mtime < allObjs[j].mtime
		}
		return allObjs[i].key < allObjs[j].key
	})
	for _, f := range allObjs {
		if total <= s.MaxBytes {
			break
		}
		if keepHashes[f.key] {
			continue
		}
		if os.Remove(f.path) == nil {
			total -= f.size
		}
	}
	if total > s.MaxBytes && len(allQuar) > 0 {
		sort.Slice(allQuar, func(i, j int) bool {
			if allQuar[i].mtime != allQuar[j].mtime {
				return allQuar[i].mtime < allQuar[j].mtime
			}
			return allQuar[i].key < allQuar[j].key
		})
		for _, f := range allQuar {
			if total <= s.MaxBytes {
				break
			}
			if os.Remove(f.path) == nil {
				total -= f.size
			}
		}
	}
	return nil
}

func (s *Store) atomicWrite(finalPath string, data []byte, kind string, syncFile, syncParent bool) error {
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
	if syncFile {
		if err := tmp.Sync(); err != nil {
			return err
		}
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
	if cacheDir == "" {
		return rep, ErrCachePathUnsafe
	}
	absCache, err := filepath.Abs(cacheDir)
	if err != nil {
		return rep, err
	}
	resolvedCache, err := resolveWithAncestors(absCache)
	if err != nil {
		return rep, fmt.Errorf("%w: %v", ErrCachePathUnsafe, err)
	}
	if info, err := os.Lstat(absCache); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return rep, fmt.Errorf("%w: cache path is symlink or non-directory", ErrCachePathUnsafe)
		}
	} else if !os.IsNotExist(err) {
		return rep, err
	}
	v1 := filepath.Join(resolvedCache, "v1")
	if err := rejectIfSymlinkOrNonDir(v1); err != nil {
		return rep, err
	}
	for _, sub := range []string{"objects", "manifests", "tmp", "quarantine"} {
		if err := rejectIfSymlinkOrNonDir(filepath.Join(v1, sub)); err != nil {
			return rep, err
		}
	}
	markerPath := filepath.Join(v1, markerFilename)
	if minfo, err := os.Lstat(markerPath); os.IsNotExist(err) {
		return rep, nil
	} else if err != nil {
		return rep, err
	} else if minfo.Mode()&os.ModeSymlink != 0 || !minfo.Mode().IsRegular() {
		return rep, fmt.Errorf("%w: MARKER is symlink or non-regular file", ErrCachePathUnsafe)
	}
	if b, err := readRegularSafe(markerPath, 1024); err == nil && string(b) == markerContent {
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
	if mentries, err := os.ReadDir(filepath.Join(v1, "manifests")); err == nil {
		for _, e := range mentries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			p := filepath.Join(v1, "manifests", e.Name())
			if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() {
				rep.TotalBytes += info.Size()
			}
		}
	}
	if qentries, err := os.ReadDir(filepath.Join(v1, "quarantine")); err == nil {
		rep.Quarantined = len(qentries)
		for _, e := range qentries {
			if e.IsDir() {
				continue
			}
			p := filepath.Join(v1, "quarantine", e.Name())
			if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() {
				rep.TotalBytes += info.Size()
			}
		}
	}
	return rep, nil
}

// Clear safely removes cached contents ONLY from a verified owned TaintLoom cache
// directory (refuses any directory containing go.mod/.git, symlinks, or lacking the v1 marker).
func Clear(cacheDir string) error {
	if cacheDir == "" {
		return ErrCachePathUnsafe
	}
	absCache, err := filepath.Abs(cacheDir)
	if err != nil {
		return err
	}
	resolvedCache, err := resolveWithAncestors(absCache)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCachePathUnsafe, err)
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
	for _, root := range []string{absCache, resolvedCache} {
		for _, sentinel := range []string{"go.mod", ".git"} {
			if _, err := os.Lstat(filepath.Join(root, sentinel)); err == nil {
				return fmt.Errorf("%w: refusing to clear directory containing %s", ErrNotOwnedCache, sentinel)
			}
		}
	}
	v1 := filepath.Join(resolvedCache, "v1")
	if info, err := os.Lstat(v1); err != nil {
		if os.IsNotExist(err) {
			return ErrNotOwnedCache
		}
		return err
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: v1 is symlink or non-directory", ErrCachePathUnsafe)
	}
	markerPath := filepath.Join(v1, markerFilename)
	if minfo, err := os.Lstat(markerPath); err != nil {
		if os.IsNotExist(err) {
			return ErrNotOwnedCache
		}
		return err
	} else if minfo.Mode()&os.ModeSymlink != 0 || !minfo.Mode().IsRegular() {
		return fmt.Errorf("%w: MARKER is symlink or non-regular file", ErrCachePathUnsafe)
	}
	b, err := readRegularSafe(markerPath, 1024)
	if err != nil || string(b) != markerContent {
		return ErrNotOwnedCache
	}
	// Validate every cache subdirectory before acquiring lock or removing anything (AUD-03).
	for _, sub := range []string{"objects", "manifests", "tmp", "quarantine"} {
		if err := rejectIfSymlinkOrNonDir(filepath.Join(v1, sub)); err != nil {
			return err
		}
	}
	idxPath := filepath.Join(v1, "index.json")
	if iinfo, err := os.Lstat(idxPath); err == nil && (iinfo.Mode()&os.ModeSymlink != 0 || !iinfo.Mode().IsRegular()) {
		return fmt.Errorf("%w: index.json is symlink or non-regular file", ErrCachePathUnsafe)
	}
	// Acquire non-blocking exclusive lock without following symlinks (NEW-02 / F-003).
	lockPath := filepath.Join(v1, "LOCK")
	lf, err := openLockFileSafe(lockPath)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return ErrCacheLocked
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	for _, sub := range []string{"objects", "manifests", "tmp", "quarantine"} {
		subPath := filepath.Join(v1, sub)
		if err := rejectIfSymlinkOrNonDir(subPath); err != nil {
			return err
		}
		_ = os.RemoveAll(subPath)
		_ = os.MkdirAll(subPath, 0700)
	}
	_ = os.Remove(idxPath)
	return nil
}

func rejectIfSymlinkOrNonDir(p string) error {
	info, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: symlink or non-directory at %s", ErrCachePathUnsafe, p)
	}
	return nil
}

func openLockFileSafe(lockPath string) (*os.File, error) {
	if info, err := os.Lstat(lockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: LOCK is symlink or non-regular file", ErrCachePathUnsafe)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: LOCK is a symlink", ErrCachePathUnsafe)
		}
		return nil, err
	}
	st, err := lf.Stat()
	if err != nil {
		_ = lf.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		_ = lf.Close()
		return nil, fmt.Errorf("%w: LOCK is not a regular file", ErrCachePathUnsafe)
	}
	return lf, nil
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
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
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

// resolveWithAncestors resolves symlinks along the longest existing ancestor prefix
// of absPath so non-existent child paths beneath a symlinked parent cannot escape checks.
func resolveWithAncestors(absPath string) (string, error) {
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

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func syncPath(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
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
