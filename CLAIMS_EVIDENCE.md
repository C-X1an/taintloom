# Claims and evidence

[All docs](docs/README.md) · [Evaluation](EVALUATION.md) · [Verification report](VERIFICATION_REPORT.md) · [Acceptance criteria](ACCEPTANCE_SPEC.md)

These are the results recorded on **10 December 2026**. Each status applies to its own cases and environment. For the current branch, check the [latest workflow runs](https://github.com/C-X1an/taintloom/actions/workflows/verify.yml).

## Graph analysis

| Claim | Requirement / acceptance | Evidence | Status and scope |
|---|---|---|---|
| Kernel detects category-labelled graph flows | FR-001/002, AC-001/002/004 | `make unit integration property` on Go 1.27.4 | **PASS** for tested explicit IR cases |
| Witnesses are canonical and structurally valid | FR-003, AC-003/008 | 5,096-graph Floyd-Warshall oracle + 1,000 permutations + `evals/run_eval.py` witness/location checks | **PASS** for declared corpus; abstract paths, not exploit feasibility |
| Unknown/budget/cancel/cap conditions never claim safety | FR-006/REL-001/SEC-002, AC-005/006/026/027 | Unit + CLI exit 3 tests + 16 MiB cap & tiny-budget rejection + source cancellation tests | **PASS** in both IR and Go source modes |
| Strict bounded IR and policy decoding rejects malformed input | SEC-003, AC-007/017 | Contract tests (`MaxNodes+1`/`MaxEdges+1`, `[null]` arrays, strict `CanonicalSymbol`) + `FuzzDecode` smoke | **PASS** for tested inputs; not exhaustive proof |

## Source analysis and reports

| Claim | Requirement / acceptance | Evidence | Status and scope |
|---|---|---|---|
| Bounded Go source loading, SSA lowering, unsupported diagnostics | FR-004/006, AC-009/012 | `internal/frontend` tests + 21-case B04 eval corpus (incl. `assembly`, backtick ``import `C` ``) | **PASS** on declared Go v1 subset; unsupported features explicitly mark `INCOMPLETE` |
| Interprocedural SCC summaries, depth-2 heap, generics, ranges, closures, init globals & bounded RTA | FR-005, AC-010/011 | `internal/summary` tests + B04 corpus + adversarial Go suite (`Range`/`Next`/map-key, `min`/`max`, multi-closure `Phi`, `ssa:wrapnilchk`, `SliceToArrayPointer`, interproc struct-in-map/slice `copy`, nested getters, dual sanitizers, `recover` fail-closed) | **PASS** on declared abstraction; path/context-insensitive |
| Exact symbol/signature policy without basename confusion | FR-009, AC-017 | `internal/policy` + `internal/summary` + B04 corpus (strict `validIdent` + in-module `source` body preservation) | **PASS** for exact symbols; signature mismatch -> `INCOMPLETE`, no sanitize |
| Deletion-safe incremental cache, env identity & durable crash recovery | FR-007/REL-002, AC-013/014/015 | 1,000 seeded traces, real Go edits (incl. unused-import, `//line`, tight-`maxWork` fallback), 9 crashpoints + real subprocess `SIGKILL` + dual-process concurrency, `index.json`/object/manifest quarantine, 7-day TTL/LRU | **PASS** exact warm == cold semantic equality with batched `syncfs(2)`/fallback durability |
| Hostile-source OS ingestion & cache/CLI isolation | SEC-001, AC-016 | OS-observed canaries in read-only `bwrap --unshare-net` (`--ro-bind` `GOMODCACHE`) / `unshare -r -n`, `v1/LOCK` `O_NOFOLLOW` + `MARKER`/`Clear`/`Inspect` symlink rejection, ancestor-symlink `--output`/`--cache-dir` rejection | **PASS** on Linux host with bwrap/userns; zero forbidden events observed |
| Escaped HTML, OASIS SARIF v2.1.0 schema validation, offline 30s/2m/5m demos & output cap | FR-008/UX-001, AC-018/025/027 | `internal/report` XSS/SARIF/URI/cap tests + `scripts/validate_sarif.py` (with `maximum`/`exclusiveMaximum`) against pinned `spec/sarif-schema-2.1.0.json` + `make demo demo-source` + fresh post-`F-004` Chrome renders | **PASS** offline; static CSP HTML, RFC 3986 artifact URIs, OASIS attribution in `NOTICE` |

## Performance

[Recorded host and raw samples](BENCHMARKS.md#measurement-conditions)

| Claim | Requirement / acceptance | Evidence | Status and scope |
|---|---|---|---|
| Cold IR capacity target (`<=10s`, `<=1 GB` peak RSS) | PERF-001, AC-019 | B02 50 raw runs (`benchmarks/raw/cold.jsonl`, binary `90b0e57c...`, commit `b7589ab`) | **PASS** (p95 `0.6762s`, peak RSS `188.39 MiB`, `GOMAXPROCS=2` on WSL2 Linux ext4 host) |
| Incremental speed target (`median warm/cold <= 0.50`) | PERF-002, AC-020 | B03 50 paired runs (`benchmarks/raw/incremental.jsonl`, 200 leaves, binary `90b0e57c...`) | **PASS (WITH DISCLOSED HOST SCOPE)** — 50/50 exact warm == cold equality, 90.1%–90.6% summary reuse, combined median ratio `0.3525` (`<=0.50`, bootstrap 95% CI `[0.3337, 0.3750]`; `body_constant_edit` `0.3020`, `semantic_flow_change` `0.3658`; slower on 9p `/mnt/c`) |

## Reproduction and review

| Claim | Requirement / acceptance | Evidence | Status and scope |
|---|---|---|---|
| Clean public-only reproduction on Go 1.27.4 | NFR-003, AC-021 | `make clean-verify` with isolated empty build/mod/GOPATH/XDG caches + `go.sum` + `property` + `fuzz` + fresh public clone | **PASS** on Go 1.27.4 linux/amd64 |
| Critical tests detect declared defects | NFR-003, AC-024 | 13/13 mutants (`M01`–`M13`) baseline/fail/restore | **PASS** for 13 enumerated mutants only |
| Vulnerability scan on recorded dependencies | SEC-004, AC-021 | `govulncheck@v1.10.0` (Go 1.27.4, `x/tools v0.53.0`) | **PASS** (0 vulnerabilities as of DB 2026-12-04) |
| Race detector (`go test -race ./...`) | NFR-003 | GitHub Actions `ubuntu-latest` CI | **NOT RUN LOCALLY** (no local `gcc` in WSL2); verified via CI |
| Hard OS storage quota `<=15 GB` | NFR-002, AC-023 | Multi-root `scripts/disk_budget.py` (`1,125,539,982` bytes / `~1.13 GB` conservative accounting across workspace, cache, Go 1.27.4 toolchain) | **INVENTORY PASS; HARD OS QUOTA NOT RUN (HA-004)** |
| Adversarial reviews before release fixes | NFR-003, AC-028 | Three dated read-only review logs (`2026-12-08`, `2026-12-09`, `2026-12-09 Round 3`) — all Critical/High/Medium findings fixed & regression-tested | **CORRELATED AGENT REVIEW ONLY** (autonomous agent sessions; not an external audit) |
