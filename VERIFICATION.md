# Verification guide

TaintLoom v1 verification commands cover both the dependency-free IR graph kernel (`analyze-ir`) and the full Go source analyzer, interprocedural summaries, incremental cache, SARIF/HTML reports, security canaries, and clean public-only reproduction. See [VERIFICATION_REPORT.md](VERIFICATION_REPORT.md) and [spec/acceptance.json](spec/acceptance.json) for current measured results and locked acceptance criteria.

```sh
make toolchain-check
make bootstrap
make build fmt-check lint typecheck unit integration
make race                # requires gcc / cgo (executed in GitHub Actions CI when absent locally)
make property
make fuzz
make acceptance-full
make mutation
make security-local
make security-online     # requires pinned govulncheck + Go vuln DB access
make demo demo-source
make clean-verify
make benchmark           # runs controlled B02 (100k-node IR) and B03 (200-leaf paired cold/warm)
make verify-release      # full release gate (toolchain-check..clean-verify)
```

Exit `3` from `toolchain-check` or `security-online` denotes `NOT RUN` / `BLOCKED` (not success); Make may surface it as exit `2`. `make security-local` scans public files, contracts, and the Git staging index as a preflight check — it is not proof of zero secrets or vulnerabilities.

Capture meaningful runs with `python3 scripts/run_evidence.py --label NAME --req AC-001 -- make unit`. Status is derived from process exit plus timeout/log bounds; stdout saying PASS cannot change it. Default expected exit is `0`. Expected nonzero exits are used only for explicitly tested failure/finding/incomplete semantics, never to hide failed release checks. Logs are bounded to 1 MiB each by default and process groups are terminated on timeout or overflow. Capture records platform/compiler/Git identity and output hashes; raw capture is provenance, not tamper-proof attestation.

Kernel property oracle (`make property`) enumerates all 4,096 directed non-self-loop edge subsets for a fixed-labelled four-node graph, then 1,000 seeded varied graphs plus 1,000 shuffled permutations (`5,096` cases). The independent reference algorithm uses category-filtered Floyd-Warshall, whereas production uses BFS. Every witness checks real edges, endpoints, shortest length, and absence of traversed category sanitizers.

Targeted mutation controls (`make mutation`) cover 13 enumerated critical defects (`M01`–`M05` kernel + `M06`–`M13` incremental invalidation, early cutoff, unused-import fast-path guard, policy digest, replace-escape, SafeRelativeURI control-char stripping, and `O_NOFOLLOW` lock symlink guard). Each mutant runs in an isolated temporary copy: baseline PASS -> expected assertion FAIL (compilation failure does not count) -> exact SHA-256 restore -> PASS. No mutation score is claimed beyond the 13 enumerated mutants.

Adversarial reviews are recorded before remediation (`AC-028`) with concrete reproductions and severities, followed by regression tests and full gate re-verification. Reviews performed within autonomous agent sessions are explicitly disclosed as correlated review, never claimed as an independent external audit.

New failures preserve seeds/logs; investigate before narrowing scope. Refusing unsupported behavior is valid only when explicitly represented in `INCOMPLETE` coverage. Target program execution is forbidden during analysis.
