# Verification report — TaintLoom v1

Recorded 2026-12-09 on **Go 1.27.4 linux/amd64** (exact `.go-version` release target) running in WSL2 Linux 6.18.58.1 (`x86_64`, `GOMAXPROCS=2`, native WSL2 Linux ext4 filesystem for build/tmp/benchmark execution). All executable statuses below derive from actual captured commands; historical Go 1.23.2 seed records in `docs/evidence/seed_runs.json` are preserved unmodified.

## Summary matrix

| Check | Result | Scope & measured evidence |
|---|---|---|
| Exact toolchain gate (`make toolchain-check`) | **PASS** | `go1.27.4` matches `.go-version` (`1.27.4`) |
| Locked contract & phase guards | **PASS** | 28 locked ACs (`spec/contract.lock.json` unmodified), 8 immutable phases / 25-task DAG hash verified, 5/5 negative-control guard tests pass |
| Format, vet, compile, all Go unit/integration tests | **PASS** | All 7 packages (`cmd/taintloom`, `internal/{flow,policy,frontend,summary,incremental,report}`) pass on Go 1.27.4, including 15-case adversarial Go language construct suite |
| Independent IR oracle & permutations (B01) | **PASS** | 4,096 exhaustive 4-node edge subsets + 1,000 seeded graphs + 1,000 shuffled permutations (`5,096` total cases) |
| Kernel fuzz smoke (`FuzzDecode`) | **PASS** | 10-second bounded fuzz campaign on Go 1.27.4 (`402,131` execs, 103 interesting corpus items); zero panics/crashes (not exhaustive) |
| Go source eval corpus (B04, AC-009/010/011/012/017) | **PASS** | 20 original Go source cases: 8/8 TP, 7/7 TN, 0 FP, 0 FN, 5/5 unsupported (`reflect`, `unsafe`, `cgo`, `channel`, `goroutine`) -> `INCOMPLETE` exit 3 |
| Incremental edits, env invalidation, crashpoints & corruption (AC-013/014/015) | **PASS** | 1,000 seeded random edit traces, real Go source edits (incl. Phase 1 early-cutoff, Phase 2 semantic edits, sibling-caller/closure/structural fallback, line-shift witness updates), policy/build-tag/globals-init invalidation, 9 durable publication crashpoints (object, manifest, index via batched `syncfs`/fallback), tampered object & manifest quarantine |
| Hostile-source ingestion canaries (AC-016) | **PASS** | `GOPACKAGESDRIVER`, `GOFLAGS=-toolexec`, `//go:generate`, `init()`, `cgo`, root & nested `replace` escapes, symlink escape, root & nested `go.work`, ancestor-symlink `--output`/`--cache-dir` rejection, localhost HTTP egress blocked by Linux `unshare -r -n` / read-only `bwrap --unshare-net` — 0 forbidden events |
| JSON / SARIF v2.1.0 / escaped HTML & 16 MiB cap (AC-018/025/027) | **PASS** | Offline validation against pinned official OASIS SARIF v2.1.0 Errata 01 JSON Schema (`spec/sarif-schema-2.1.0.json`, SHA-256 `c3b4bb2d...`, RFC 3986 percent-encoded URIs), XSS tag/attribute audit, strict CSP, deterministic byte capping across JSON/SARIF/HTML + IR (plus clean exit 2 on impossibly small `--max-output-bytes`), real headless Chrome rendering verified |
| Real 30s kernel demo & 2m/5m Go source demo (AC-025) | **PASS** | `make demo` and `make demo-source` execute real compiled binary offline |
| Targeted mutation campaign (AC-024) | **PASS** | 10/10 enumerated mutants (`M01`–`M05` kernel + `M06`–`M10` incremental/early-cutoff/policy/frontend security): baseline PASS -> expected failure -> exact SHA-256 restore -> PASS |
| Dependency vulnerability scan (`make security-online`) | **PASS** | `govulncheck@v1.10.0` (Go vuln DB updated 2026-12-04) on Go 1.27.4 + `golang.org/x/tools v0.53.0` -> 0 vulnerabilities |
| Clean public-only reproduction (`make clean-verify`, AC-021) | **PASS** | Fresh public copy, isolated empty `GOCACHE`/`GOMODCACHE`/`GOPATH`/`XDG_CACHE_HOME`/`TMPDIR`, verifying `go.sum` offline via local `file://` archive, full v1 gates + demos pass |
| Public allowlist & secret preflight (`make security-local`, AC-022) | **PASS** | 139 public files checked against directory/root allowlist and secret regexes, plus OASIS SARIF schema license notice added in `NOTICE` and `DEPENDENCIES.md` (scanners are preflight, not proof) |
| Controlled cold IR scale benchmark (B02, PERF-001 / AC-019) | **PASS** | 5 seeds x 10 runs (50 samples), 100k nodes / 200k edges / 1 origin, `GOMAXPROCS=2`, binary `0de894f9...`: **p50 0.6268s**, **p95 0.7255s** (target `<=10s`), **p99 0.7892s**, **max 0.8321s**, **peak RSS 192.61 MiB** (target `<=1 GB`). Observed on WSL2 20-vCPU/16GB host on native ext4 with `GOMAXPROCS=2` (disclosed vs 2vCPU/4GB reference target). |
| Controlled incremental benchmark (B03, PERF-002 / AC-020) | **PASS (WITH DISCLOSED HOST/BIMODAL SCOPE)** | 5 seeds x 10 paired runs (50 samples, randomized order), 200 leaves, 10% leaf edits (alternating 25 body-constant early-cutoff edits + 25 semantic flow-removing edits), native WSL2 Linux ext4, `GOMAXPROCS=2`: **50/50 exact warm == cold semantic equality (PASS)**, **90.1%–90.6% summary reuse (`192–193/213`)**, median cold **0.4537s**, median warm **0.2103s**, **combined median warm/cold ratio 0.4625** (target `<=0.50` **MET**; `body_constant_edit` median `0.2013`, `semantic_flow_change` median `0.5209`, p95 `0.5532`, combined bootstrap 95% CI `[0.2104, 0.5078]` slightly straddling `0.50`). Running on Windows NTFS via WSL2 9p `/mnt/c` remains slower due to 9p virtual-disk overhead. |
| Go race detector (`make race`) | **NOT RUN LOCALLY (CI)** | Local WSL2 lacks `gcc`; executed and verified on GitHub Actions `ubuntu-latest` CI. |
| Hard OS filesystem quota (`<=15 GB`, AC-023) | **MONITORED ONLY (HA-004)** | `scripts/disk_budget.py` accounts workspace (`18.3 MB`) + owned WSL2 cache/tools (`617.3 MB`) + installed Go 1.27.4 toolchain (`244.3 MB`) = `~880 MB` combined (<< 12 GB stop << 15 GB cap), but polling is not an OS-enforced filesystem quota. |
| Independent external security audit (AC-028) | **CORRELATED SELF-REVIEW ONLY** | Dated read-only adversarial reviews recorded before fixes (`2026-12-08`: `F-001`–`F-004`; `2026-12-09`: `F-007`–`F-012`) — all Critical/High/Medium findings fixed and regression-tested; autonomous agent review is explicitly disclosed as correlated, not an external third-party audit. |

## Raw public evidence

- Controlled benchmark samples: [benchmarks/raw/summary.json](benchmarks/raw/summary.json), [benchmarks/raw/cold.jsonl](benchmarks/raw/cold.jsonl), [benchmarks/raw/incremental.jsonl](benchmarks/raw/incremental.jsonl)
- Historical compatibility seed evidence (preserved unmodified): [docs/evidence/seed_runs.json](docs/evidence/seed_runs.json)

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
