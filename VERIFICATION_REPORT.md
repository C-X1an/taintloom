# Verification report — TaintLoom v1

Recorded 2026-12-08 on **Go 1.27.4 linux/amd64** (exact `.go-version` release target) running in WSL2 Linux 6.18.58.1 (`x86_64`, `GOMAXPROCS=2`). All executable statuses below derive from actual captured commands; historical Go 1.23.2 seed records in `docs/evidence/seed_runs.json` are preserved unmodified.

## Summary matrix

| Check | Result | Scope & measured evidence |
|---|---|---|
| Exact toolchain gate (`make toolchain-check`) | **PASS** | `go1.27.4` matches `.go-version` (`1.27.4`) |
| Locked contract & phase guards | **PASS** | 28 locked ACs (`spec/contract.lock.json` unmodified), 8 immutable phases / 25-task DAG hash verified |
| Format, vet, compile, all Go unit/integration tests | **PASS** | All 7 packages (`cmd/taintloom`, `internal/{flow,policy,frontend,summary,incremental,report}`) pass on Go 1.27.4 |
| Independent IR oracle & permutations (B01) | **PASS** | 4,096 exhaustive 4-node edge subsets + 1,000 seeded graphs + 1,000 shuffled permutations |
| Kernel fuzz smoke (`FuzzDecode`) | **PASS** | 10-second bounded fuzz campaign on Go 1.27.4; zero panics/crashes (not exhaustive) |
| Go source eval corpus (B04, AC-009/010/011/012/017) | **PASS** | 20 original Go source cases: 8/8 TP, 7/7 TN, 0 FP, 0 FN, 5/5 unsupported (`reflect`, `unsafe`, `cgo`, `channel`, `goroutine`) -> `INCOMPLETE` exit 3 |
| Incremental edits, env invalidation, crashpoints & corruption (AC-013/014/015) | **PASS** | 1,000 seeded random edit traces (body/add/delete/rename/call-edge-delete), real Go source edits, policy & build-tag invalidation, 6 atomic publication crashpoints, tampered-object quarantine |
| Hostile-source ingestion canaries (AC-016) | **PASS** | `GOPACKAGESDRIVER`, `GOFLAGS=-toolexec`, `//go:generate`, `init()`, `cgo`, root & nested `replace` escapes, symlink escape, root & nested `go.work`, localhost HTTP egress blocked by Linux `unshare -r -n` — 0 forbidden events |
| JSON / SARIF v2.1.0 / escaped HTML & 16 MiB cap (AC-018/025/027) | **PASS** | XSS tag/attribute audit, strict CSP, OASIS SARIF 2.1.0 structure & URI sanitization, deterministic byte capping across JSON/SARIF/HTML + IR, real headless Chrome rendering verified |
| Real 30s kernel demo & 2m/5m Go source demo (AC-025) | **PASS** | `make demo` and `make demo-source` execute real compiled binary offline |
| Targeted mutation campaign (AC-024) | **PASS** | 9/9 enumerated mutants (`M01`–`M05` kernel + `M06`–`M09` incremental/policy/frontend security): baseline PASS -> expected failure -> exact SHA-256 restore -> PASS |
| Dependency vulnerability scan (`make security-online`) | **PASS** | `govulncheck@v1.10.0` (Go vuln DB 2026-12-04) on Go 1.27.4 + `golang.org/x/tools v0.53.0` -> 0 vulnerabilities |
| Clean public-only reproduction (`make clean-verify`, AC-021) | **PASS** | Fresh public copy, empty `GOCACHE`, empty `GOMODCACHE` verifying `go.sum` offline via local `file://` archive, full v1 gates + demos pass |
| Public allowlist & secret preflight (`make security-local`, AC-022) | **PASS** | All public files checked against directory/root allowlist and secret regexes (scanners are preflight, not proof) |
| Controlled cold IR scale benchmark (B02, PERF-001 / AC-019) | **PASS** | 5 seeds x 10 runs (50 samples), 100k nodes / 200k edges / 1 origin, `GOMAXPROCS=2`: **p50 2.87s**, **p95 3.93s** (target `<=10s`), **peak RSS 197.97 MiB** (target `<=1 GB`). Observed on WSL2 20-vCPU/16GB host with `GOMAXPROCS=2` (disclosed vs 2vCPU/4GB reference target). |
| Controlled incremental benchmark (B03, PERF-002 / AC-020) | **PARTIAL / SPEED TARGET NOT MET** | 5 seeds x 10 paired runs (50 samples, randomized order), 200 leaves, 10% leaf edits: **50/50 exact warm == cold semantic equality (PASS)**, **90.1% summary reuse (`192/213`)**, median cold **0.623s**, median warm **0.672s**, median warm/cold ratio **0.998** (bootstrap 95% CI `[0.971, 1.068]`, target `<=0.50` **NOT MET** at 200-function scale because whole-module `packages.Load` + per-object `fsync` on WSL2 virtual disk exceed summary recomputation savings). |
| Go race detector (`make race`) | **NOT RUN LOCALLY (CI)** | Local WSL2 lacks `gcc`; executed on GitHub Actions `ubuntu-latest` CI after public push. |
| Hard OS filesystem quota (`<=15 GB`, AC-023) | **MONITORED ONLY (HA-004)** | `scripts/disk_budget.py` accounts all project roots at ~350 MB (<< 12 GB stop << 15 GB cap), but polling is not an OS-enforced filesystem quota. |
| Independent external security audit (AC-028) | **CORRELATED SELF-REVIEW ONLY** | Read-only adversarial review written before T061 fixes (`F-001` nested `go.mod`/`go.work` escape, `F-002` multi-return struct separation, `F-003` locked `Clear`, `F-004` HTML card grid) — all 4 fixed and regression-tested; same-session/same-model review is explicitly disclosed as correlated, not an external audit. |

## Raw public evidence

- Controlled benchmark samples: [benchmarks/raw/summary.json](benchmarks/raw/summary.json), [benchmarks/raw/cold.jsonl](benchmarks/raw/cold.jsonl), [benchmarks/raw/incremental.jsonl](benchmarks/raw/incremental.jsonl)
- Historical compatibility seed evidence (preserved unmodified): [docs/evidence/seed_runs.json](docs/evidence/seed_runs.json)

## Review findings resolved in T061 (AC-028)

1. **F-001 (High):** Extended `CreateSnapshot` to validate `replace` directives across all nested `go.mod` files (relative to each file's directory) and reject `go.work` anywhere in the source tree; added regression tests.
2. **F-002 (Medium):** Qualified multi-return `*ssa.Extract` call-allocation sites by return index (`callalloc:<idx>@<ridx>`) so multi-struct returns (`(*T, *T)`) do not alias fields across return slots; added regression test.
3. **F-003 (Medium):** Acquired non-blocking exclusive `flock` on `v1/LOCK` inside `incremental.Clear` to prevent concurrent cache clear/write races; added regression test.
4. **F-004 (Low):** Adjusted HTML report `.grid` column sizing (`minmax(145px, 1fr)`) after visual inspection of real Chrome screenshots so all 6 summary cards align evenly at 1280px.
5. **Mutation test hardening (M06):** Initial M06 mutant survived because the 1,000-trace test coupled `BodyHash` to `DepsOut`; decoupled `BodyHash` from `DepsOut` so M06 (missing `DepsOut` diff) and M07 (missing reverse BFS) both fail expected assertions cleanly.
