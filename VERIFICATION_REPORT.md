# Verification report · 10 December 2026

[All docs](docs/README.md) · [Repeat the checks](VERIFICATION.md) · [Benchmarks](BENCHMARKS.md) · [Claims and evidence](CLAIMS_EVIDENCE.md)

> [!NOTE]
> This report preserves the results for the recorded toolchain and dependencies. Use the [workflow history](https://github.com/C-X1an/taintloom/actions/workflows/verify.yml) to check a different revision.

Recorded 2026-12-10 on **Go 1.27.4 linux/amd64** (exact `.go-version` release target) running in WSL2 Linux 6.18.58.1 (`x86_64`, `GOMAXPROCS=2`, native WSL2 Linux ext4 filesystem for build/tmp/benchmark execution). All executable statuses below derive from actual captured commands; historical Go 1.23.2 seed records in `docs/evidence/seed_runs.json` are preserved unmodified.

## Summary matrix

[Raw evidence](#raw-public-evidence) · [Review findings](#review-findings-resolved-ac-028)

<details>
<summary><strong>Build, correctness, source analysis and reports</strong></summary>


| Check | Result | Scope & measured evidence |
|---|---|---|
| Exact toolchain gate (`make toolchain-check`) | **PASS** | `go1.27.4` matches `.go-version` (`1.27.4`) |
| Locked contract & phase guards | **PASS** | 28 locked ACs (`spec/contract.lock.json` unmodified), 8 immutable phases / 25-task DAG hash verified (`7cbd431f...`), 5/5 negative-control guard tests pass |
| Format, vet, compile, all Go unit/integration tests | **PASS** | All 7 packages (`cmd/taintloom`, `internal/{flow,policy,frontend,summary,incremental,report}`) pass on Go 1.27.4, including adversarial Go language construct regressions (`for range` map/string + map keys, `min`/`max`, multi-closure `Phi`, embedded pointer structs / `ssa:wrapnilchk`, `SliceToArrayPointer`, interproc map/slice of structs & `copy`, nested pointer getters & reverse alias, generics, init globals, defer closures, dual sanitizers, `panic`/`recover` fail-closed `unsupported:recover`, in-module `source` body preservation) |
| Independent IR oracle & permutations (B01) | **PASS** | 4,096 exhaustive 4-node edge subsets + 1,000 seeded graphs + 1,000 shuffled permutations (`5,096` total cases) |
| Kernel fuzz smoke (`FuzzDecode`) | **PASS** | 10-second bounded fuzz campaign on Go 1.27.4; zero panics/crashes (not exhaustive) |
| Go source eval corpus (B04, AC-009/010/011/012/017) | **PASS** | 21 original Go source cases: 8/8 TP, 7/7 TN, 0 FP, 0 FN, 6/6 unsupported (`reflect`, `unsafe`, `cgo`, `assembly`, `channel`, `goroutine`) -> `INCOMPLETE` exit 3, with independent category, source location, and witness verification |
| Incremental edits, env invalidation, crashpoints & corruption (AC-013/014/015) | **PASS** | 1,000 seeded random edit traces, real Go source edits (Phase 1 early-cutoff, Phase 2 semantic edits, unused-import & `//line` & realized-`FuncID` & tight-`maxWork` fallback, sibling-caller/closure/line-shift), policy/build-tag/globals-init invalidation, 9 durable publication crashpoints (object, manifest, index via batched `syncfs(2)`/fallback), real subprocess `SIGKILL` & dual-process concurrent cache lock recovery, `index.json` + object + manifest tamper quarantine, 7-day TTL & LRU eviction |
| Hostile-source ingestion & cache/CLI security canaries (AC-016) | **PASS** | `GOPACKAGESDRIVER`, `GOFLAGS=-toolexec`, `//go:generate`, `init()`, `cgo` (incl. backtick ``import `C` ``), root & nested `replace` escapes, symlink escape, root & nested `go.work`, `v1/LOCK` `O_NOFOLLOW` + `MARKER`/`Clear`/`Inspect` symlink rejection, ancestor-symlink `--output`/`--cache-dir` rejection, `CanonicalSymbol` strict identifier & `[null]` array rejection, localhost HTTP egress blocked by read-only `bwrap --unshare-net` (with `--ro-bind` `GOMODCACHE`) / `unshare -r -n` — 0 forbidden events |
| JSON / SARIF v2.1.0 / escaped HTML & 16 MiB cap (AC-018/025/027) | **PASS** | Offline validation against pinned official OASIS SARIF v2.1.0 Errata 01 JSON Schema (`spec/sarif-schema-2.1.0.json`, SHA-256 `c3b4bb2d...`, RFC 3986 percent-encoded URIs, pre-strip control-char `SafeRelativeURI`, `maximum`/`exclusiveMaximum` validator bounds), XSS tag/attribute audit, strict CSP, deterministic byte capping across JSON/SARIF/HTML + IR (exact serialized/returned diagnostic match + clean exit 2 on impossibly small budgets), real post-`F-004` headless Chrome renders verified |
| Real 30s kernel demo & 2m/5m Go source demo (AC-025) | **PASS** | `make demo` (strict-CSP HTML) and `make demo-source` execute real compiled binary offline |

</details>

<details>
<summary><strong>Mutation checks, dependency scan and reproduction</strong></summary>

| Check | Result | Scope & measured evidence |
|---|---|---|
| Targeted mutation campaign (AC-024) | **PASS** | 13/13 enumerated mutants (`M01`–`M05` kernel + `M06`–`M13` incremental/early-cutoff/fastload/policy/URI/cache-symlink security): baseline PASS -> expected failure -> exact SHA-256 restore -> PASS |
| Dependency vulnerability scan (`make security-online`) | **PASS** | `govulncheck@v1.10.0` (Go vuln DB updated 2026-12-04) on Go 1.27.4 + `golang.org/x/tools v0.53.0` -> 0 vulnerabilities |
| Clean public-only reproduction (`make clean-verify`, AC-021) | **PASS** | Fresh public copy, isolated empty `GOCACHE`/`GOMODCACHE`/`GOPATH`/`XDG_CACHE_HOME`/`TMPDIR`, verifying `go.sum` offline via local `file://` archive, full v1 gates including `property` (5,096-graph oracle), `fuzz`, and demos pass |
| Public allowlist & secret preflight (`make security-local`, AC-022) | **PASS** | 138 public files checked against directory/root allowlist and secret regexes, plus OASIS SARIF schema license notice in `NOTICE` and `DEPENDENCIES.md` (scanners are preflight, not proof) |

</details>

<details>
<summary><strong>Benchmark measurements and host configuration</strong></summary>

| Check | Result | Scope & measured evidence |
|---|---|---|
| Controlled cold IR scale benchmark (B02, PERF-001 / AC-019) | **PASS** | 5 seeds x 10 runs (50 samples), 100k nodes / 200k edges / 1 origin, `GOMAXPROCS=2`, commit `b7589ab` (`source_git_dirty: false`), reproducible binary `90b0e57c...`: **p50 0.5775s**, **p95 0.6762s** (target `<=10s`), **p99 0.6886s**, **max 0.6941s**, **peak RSS 188.39 MiB** (target `<=1 GB`). Observed on WSL2 20-vCPU/16GB host (`13th Gen Intel Core i9-13900H`) on native ext4 with `GOMAXPROCS=2` (disclosed vs 2vCPU/4GB reference target). |
| Controlled incremental benchmark (B03, PERF-002 / AC-020) | **PASS (WITH DISCLOSED HOST SCOPE)** | 5 seeds x 10 paired runs (50 samples, randomized order), 200 leaves, 10% leaf edits (alternating 25 body-constant early-cutoff + 25 semantic flow-removing edits), native WSL2 Linux ext4, `GOMAXPROCS=2`: **50/50 exact warm == cold semantic equality (PASS)**, **90.1%–90.6% summary reuse (`192–193/213`)**, median cold **0.3224s**, median warm **0.1096s**, **combined median warm/cold ratio 0.3525** (target `<=0.50` **MET**; bootstrap 95% CI **`[0.3337, 0.3750]`**, `body_constant_edit` median `0.3020`, `semantic_flow_change` median `0.3658`, p95 `0.5196`). Structural/signature/add/delete/rename fallback equality is verified separately in `internal/incremental/incremental_test.go`. Running on Windows NTFS via WSL2 9p `/mnt/c` remains slower due to 9p virtual-disk overhead. |

</details>

### Verification limits

| Check | Result | Scope & measured evidence |
|---|---|---|
| Go race detector (`make race`) | **NOT RUN LOCALLY (CI)** | Local WSL2 lacks `gcc`; executed and verified on GitHub Actions `ubuntu-latest` CI. |
| Hard OS filesystem quota (`<=15 GB`, AC-023) | **MONITORED ONLY (HA-004)** | Conservative multi-root `scripts/disk_budget.py` accounts workspace + owned WSL2 cache/tools + installed Go 1.27.4 toolchain at `1,125,539,982` bytes (`~1.13 GB`, `40,473` entries, `<< 12 GB` stop `<< 15 GB` cap), but polling is not an OS-enforced filesystem quota. |
| Independent external security audit (AC-028) | **CORRELATED AGENT REVIEW ONLY** | Three dated read-only adversarial reviews recorded before fixes (`2026-12-08`: `F-001`–`F-004`; `2026-12-09`: `F-007`–`F-012`; `2026-12-09 Round 3`: independent read-only audit `AUD-01`–`AUD-20` & `NEW-01`–`NEW-14`) — all Critical/High/Medium findings fixed and regression-tested; autonomous agent reviews are explicitly disclosed as correlated, not an external third-party audit. |

## Raw public evidence

- [Benchmark summary](benchmarks/raw/summary.json) · [Cold samples](benchmarks/raw/cold.jsonl) · [Incremental pairs](benchmarks/raw/incremental.jsonl)
- [Original Go 1.23.2 compatibility records](docs/evidence/seed_runs.json)

## Review findings resolved (AC-028)

### Round 1 (2026-12-08, `F-001`–`F-004`)
1. **F-001 (High):** Extended `CreateSnapshot` to validate `replace` directives across all nested `go.mod` files (relative to each file's directory) and reject `go.work` anywhere in the source tree; added regression tests.
2. **F-002 (Medium):** Qualified multi-return `*ssa.Extract` call-allocation sites by return index (`callalloc:<idx>@<ridx>`) so multi-struct returns (`(*T, *T)`) do not alias fields across return slots; added regression test.
3. **F-003 (Medium):** Acquired non-blocking exclusive `flock` on `v1/LOCK` inside `incremental.Clear` to prevent concurrent cache clear/write races; added regression test.
4. **F-004 (Low):** Adjusted HTML report `.grid` column sizing (`minmax(145px, 1fr)`) after visual inspection of real Chrome screenshots so all 6 summary cards align evenly at 1280px.
5. **Mutation test hardening (M06):** Decoupled `BodyHash` from `DepsOut` in the 1,000-trace test so M06 (missing `DepsOut` diff) and M07 (missing reverse BFS) both fail expected assertions cleanly.

### Round 2 (2026-12-09, `F-007`–`F-012`)
6. **F-007 (High):** Restored mandatory file flushing on cache object/manifest publication and implemented `BatchPublisher` using Linux `syncfs(2)` (with automatic per-file `fsync` fallback) so all staged objects and manifests flush in a single durable barrier before atomic renames and parent directory sync prior to `PublishIndex`; added 3 manifest crashpoints (9 total).
7. **F-008 (High):** Added mandatory OASIS Open copyright notice, IPR policy terms, as-is warranty disclaimer, source URL, and pinned SHA-256 to `NOTICE` and `DEPENDENCIES.md` for `spec/sarif-schema-2.1.0.json`.
8. **F-009 (Medium):** Hardened incremental fast-path (`internal/frontend/fastload.go`, `internal/incremental/invalidate.go`) to fail closed to full isolated load on `*ssa.MakeClosure`, `*ssa.ChangeInterface`, `*ssa.TypeAssert`, concurrency SSA ops, anonymous closures/non-init synthetics, non-`//go:build` compiler directives (`//go:linkname`, `//go:embed`, `//go:cgo_*`), and prior summary diagnostics; added regression tests for sibling callers, closures, and line-shift witness updates.
9. **F-010 (Medium):** Eliminated map-mutation-during-iteration on `allMemLocs` in `instantiateSummary` and sorted `initOrigins` deterministically in `collectInitGlobalFindings`.
10. **F-011 / F-012 (Low):** Isolated `GOPATH` and `XDG_CACHE_HOME` inside `scripts/clean_verify.py` and included `v1/manifests/*.json` in `incremental.Inspect` `TotalBytes`.

### Round 3 (2026-12-09/10, independent read-only audit `AUD-01`–`AUD-20`, `NEW-01`–`NEW-14`)
11. **Security & Cache Hardening (`NEW-02`, `AUD-02`, `AUD-03`, `AUD-06`, `AUD-09`, `AUD-11`, `AUD-12`, `NEW-12`):** Enforced `syscall.O_NOFOLLOW` + regular-file verification on `v1/LOCK` in `Open`/`Clear`, rejected symlinked `MARKER` and symlinked cache subdirs in `Open`/`Clear`/`Inspect`, added 7-day TTL + `mtime` LRU refresh + `manifests`/`quarantine` budget accounting; fixed `SafeRelativeURI` control-char pre-stripping and `renderCapped` diagnostic/byte consistency; enforced `validIdent(method)` in `policy.CanonicalSymbol` and rejected `[null]` array elements; preferred read-only `bwrap --unshare-net` with `--ro-bind` `GOMODCACHE` and `EvalSymlinks` cache/output path validation.
12. **Incremental Fast-Path & Work-Budget Equality (`AUD-01`, `NEW-01`, `AUD-10`):** Set `DisableUnusedImportCheck: false`, rejected `//line`/`/*line` directives and verified every expected `FuncID` is realized in `StartFastSession`; persisted per-function work costs and fell back cleanly to cold analysis whenever tight `--max-work` budget exhaustion is reached on a warm run.
13. **Go SSA Semantic Soundness & Determinism (`NEW-03`–`NEW-11`, `AUD-04`, `AUD-05`, `AUD-07`, `AUD-08`, `NEW-14`):** Implemented `*ssa.Range`/`*ssa.Next`/map-key propagation, `min`/`max`/`complex`/`real`/`imag`/`ssa:wrapnilchk`, multi-closure `closureOf` across `Phi`/locals, `*ssa.SliceToArrayPointer`, interprocedural struct sub-fields in `*ssa.MapUpdate` and `copy`, nested struct-pointer getter & reverse aliasing, depth-neutral `"^"` pointer-deref representation + `isExternalSlot` + fail-closed `unsupported:closure_capture` & `unsupported:recover`, dual-sanitizer category union, deterministic `allMemLocs` snapshotting in `*ssa.Store`, in-module `source` body preservation, `strconv.Unquote` for backtick ``import `C` ``, real `.go` file paths in frontend diagnostics, and dead-code removal.
14. **Verification, Evals, Mutants, Benchmarks & Hygiene (`AUD-13`–`AUD-20`, `NEW-13`):** Added `index.json` corruption, real subprocess `SIGKILL`, concurrent dual-process cache locking, `MaxNodes+1`/`MaxEdges+1`, snapshot limit, and source cancellation tests; added `E21_unsupported_assembly_inc` + independent category/location/witness assertions in `evals/`; added `maximum`/`exclusiveMaximum` to `scripts/validate_sarif.py`; expanded `scripts/mutation.py` to 13 mutants (`M01`–`M13`); added `property` + `fuzz` to `scripts/clean_verify.py` and `Makefile` `verify-release`; defaulted `--b03-leaves 200` with full git/host metadata; removed `scripts/not_ready.py`; added strict CSP to `scripts/demo.py`, quoted Mermaid labels in `README.md`, added `bubblewrap` to `DEPENDENCIES.md`, and refreshed post-`F-004` Chrome renders.
