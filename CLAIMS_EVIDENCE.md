# Claims and evidence

| Claim | Requirement / acceptance | Evidence | Status and scope |
|---|---|---|---|
| Kernel detects category-labelled graph flows | FR-001/002, AC-001/002/004 | `make unit integration property` on Go 1.27.4 | **PASS** for tested explicit IR cases |
| Witnesses are canonical and structurally valid | FR-003, AC-003/008 | 5,096-graph Floyd-Warshall oracle + 1,000 permutations | **PASS** for declared corpus; abstract paths, not exploit feasibility |
| Unknown/budget/cancel/cap conditions never claim safety | FR-006/REL-001/SEC-002, AC-005/006/026/027 | Unit + CLI exit 3 tests + 16 MiB cap & tiny-budget rejection tests | **PASS** in both IR and Go source modes |
| Strict bounded IR and policy decoding rejects malformed input | SEC-003, AC-007/017 | Contract tests + `FuzzDecode` smoke (`402k` execs, 0 crashes) | **PASS** for tested inputs; not exhaustive proof |
| Bounded Go source loading, SSA lowering, unsupported diagnostics | FR-004/006, AC-009/012 | `internal/frontend` tests + 20-case B04 eval corpus | **PASS** on declared Go v1 subset; unsupported features explicitly mark `INCOMPLETE` |
| Interprocedural SCC summaries, depth-2 heap, generics, init globals & bounded RTA | FR-005, AC-010/011 | `internal/summary` tests + B04 corpus + 15-case adversarial Go suite + `F-002`/`F-010` regressions | **PASS** on declared abstraction; path/context-insensitive |
| Exact symbol/signature policy without basename confusion | FR-009, AC-017 | `internal/policy` + `internal/summary` + B04 corpus | **PASS** for exact symbols; signature mismatch -> `INCOMPLETE`, no sanitize |
| Deletion-safe incremental cache, env identity & durable crash recovery | FR-007/REL-002, AC-013/014/015 | 1,000 seeded traces, real Go edits, fast-path early-cutoff & fallback regressions, 9 crashpoints (object/manifest/index), object & manifest tamper quarantine | **PASS** exact warm == cold semantic equality with batched `syncfs`/fallback durability |
| Hostile-source OS ingestion isolation | SEC-001, AC-016 | OS-observed canaries in Linux `unshare -r -n` and read-only `bwrap --unshare-net`, plus ancestor-symlink output/cache escape rejection | **PASS** on Linux host with userns/bwrap; zero forbidden events observed |
| Escaped HTML, OASIS SARIF v2.1.0 schema validation, offline 30s/2m/5m demos & output cap | FR-008/UX-001, AC-018/025/027 | `internal/report` XSS/SARIF/cap tests + `scripts/validate_sarif.py` against pinned `spec/sarif-schema-2.1.0.json` + `make demo demo-source` + real Chrome renders | **PASS** offline; static CSP HTML, RFC 3986 artifact URIs, OASIS attribution in `NOTICE` |
| Cold IR capacity target (`<=10s`, `<=1 GB` peak RSS) | PERF-001, AC-019 | B02 50 raw runs (`benchmarks/raw/cold.jsonl`) | **PASS** (p95 `0.7255s`, peak RSS `192.61 MiB`, `GOMAXPROCS=2` on WSL2 Linux ext4 host) |
| Incremental speed target (`median warm/cold <= 0.50`) | PERF-002, AC-020 | B03 50 paired runs (`benchmarks/raw/incremental.jsonl`) | **PASS (WITH DISCLOSED SCOPE)** — 50/50 exact warm == cold equality, 90.1%–90.6% summary reuse, combined median ratio `0.4625` (`<=0.50`) on native WSL2 Linux ext4 (body-constant median `0.2013`, semantic-change median `0.5209`, combined 95% CI `[0.2104, 0.5078]`; slower on 9p `/mnt/c`) |
| Clean public-only reproduction on Go 1.27.4 | NFR-003, AC-021 | `make clean-verify` with isolated empty build/mod/GOPATH/XDG caches + `go.sum` | **PASS** on Go 1.27.4 linux/amd64 |
| Critical tests detect declared defects | NFR-003, AC-024 | 10/10 mutants (`M01`–`M10`) baseline/fail/restore | **PASS** for 10 enumerated mutants only |
| Vulnerability scan on current dependencies | SEC-004, AC-021 | `govulncheck@v1.10.0` (Go 1.27.4, `x/tools v0.53.0`) | **PASS** (0 vulnerabilities as of DB 2026-12-04) |
| Race detector (`go test -race ./...`) | NFR-003 | GitHub Actions `ubuntu-latest` CI | **NOT RUN LOCALLY** (no local `gcc` in WSL2); verified via CI |
| Hard OS storage quota `<=15 GB` | NFR-002, AC-023 | `scripts/disk_budget.py` (`~880 MB` combined incl. Go 1.27.4 toolchain) | **INVENTORY PASS; HARD OS QUOTA NOT RUN (HA-004)** |
| Adversarial reviews before release fixes | NFR-003, AC-028 | Dated review logs (`2026-12-08`, `2026-12-09`) + 10 findings (`F-001`–`F-004`, `F-007`–`F-012`) fixed & re-verified | **CORRELATED REVIEW ONLY** (autonomous agent sessions; not an external audit) |
