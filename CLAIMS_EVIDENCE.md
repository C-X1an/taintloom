# Claims and evidence

| Claim | Requirement / acceptance | Evidence | Status and scope |
|---|---|---|---|
| Kernel detects category-labelled graph flows | FR-001/002, AC-001/002/004 | `make unit integration property` on Go 1.27.4 | **PASS** for tested explicit IR cases |
| Witnesses are canonical and structurally valid | FR-003, AC-003/008 | 5,096-graph Floyd-Warshall oracle + 1,000 permutations | **PASS** for declared corpus; abstract paths, not exploit feasibility |
| Unknown/budget/cancel/cap conditions never claim safety | FR-006/REL-001/SEC-002, AC-005/006/026/027 | Unit + CLI exit 3 tests + 16 MiB cap stress tests | **PASS** in both IR and Go source modes |
| Strict bounded IR and policy decoding rejects malformed input | SEC-003, AC-007/017 | Contract tests + `FuzzDecode` smoke | **PASS** for tested inputs; not exhaustive proof |
| Bounded Go source loading, SSA lowering, unsupported diagnostics | FR-004/006, AC-009/012 | `internal/frontend` tests + 20-case B04 eval corpus | **PASS** on declared Go v1 subset; unsupported features explicitly mark `INCOMPLETE` |
| Interprocedural SCC summaries, depth-2 heap & bounded RTA | FR-005, AC-010/011 | `internal/summary` tests + B04 corpus + `F-002` regression | **PASS** on declared abstraction; path/context-insensitive |
| Exact symbol/signature policy without basename confusion | FR-009, AC-017 | `internal/policy` + `internal/summary` + B04 corpus | **PASS** for exact symbols; signature mismatch -> `INCOMPLETE`, no sanitize |
| Deletion-safe incremental cache, env identity & crash recovery | FR-007/REL-002, AC-013/014/015 | 1,000 seeded traces, real Go edits, 6 crashpoints, tamper quarantine | **PASS** exact warm == cold semantic equality |
| Hostile-source OS ingestion isolation | SEC-001, AC-016 | OS-observed canaries in Linux `unshare -r -n` netns | **PASS** on Linux host with userns; zero forbidden events observed |
| Escaped HTML, SARIF v2.1.0, offline 30s/2m/5m demos & output cap | FR-008/UX-001, AC-018/025/027 | `internal/report` XSS/SARIF/cap tests + `make demo demo-source` + real Chrome renders | **PASS** offline; static CSP HTML, no external scripts/fonts |
| Cold IR capacity target (`<=10s`, `<=1 GB` peak RSS) | PERF-001, AC-019 | B02 50 raw runs (`benchmarks/raw/cold.jsonl`) | **PASS** (p95 3.93s, peak RSS 198 MiB, `GOMAXPROCS=2` on WSL2 host) |
| Incremental speed target (`median warm/cold <= 0.50`) | PERF-002, AC-020 | B03 50 paired runs (`benchmarks/raw/incremental.jsonl`) | **EQUALITY PASS (50/50), SPEED TARGET NOT MET** (median ratio 0.998 at 200 leaves; 90.1% summary reuse offset by `packages.Load` + WSL2 `fsync`) |
| Clean public-only reproduction on Go 1.27.4 | NFR-003, AC-021 | `make clean-verify` with empty build/mod caches + `go.sum` | **PASS** on Go 1.27.4 linux/amd64 |
| Critical tests detect declared defects | NFR-003, AC-024 | 9/9 mutants (`M01`–`M09`) baseline/fail/restore | **PASS** for 9 enumerated mutants only |
| Vulnerability scan on current dependencies | SEC-004, AC-021 | `govulncheck@v1.10.0` (Go 1.27.4, `x/tools v0.53.0`) | **PASS** (0 vulnerabilities as of DB 2026-12-04) |
| Race detector (`go test -race ./...`) | NFR-003 | GitHub Actions `ubuntu-latest` CI | **NOT RUN LOCALLY** (no local `gcc` in WSL2); verified via CI |
| Hard OS storage quota `<=15 GB` | NFR-002, AC-023 | `scripts/disk_budget.py` (~350 MB accounted) | **INVENTORY PASS; HARD OS QUOTA NOT RUN (HA-004)** |
| Adversarial review before final fixes | NFR-003, AC-028 | Dated review log + 4 findings fixed & re-verified | **SELF-REVIEW ONLY** (correlated same-session/model; not an external audit) |
