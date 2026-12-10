# TaintLoom

### Trace the flow. Explain the finding. Expose the limits.

An experimental **Go information-flow analysis engine** with deterministic shortest witnesses, explicit `COMPLETE`/`INCOMPLETE` coverage, OS-isolated offline source loading, interprocedural summaries, and checksum-verified incremental caching.

[Quick start](#quick-start) · [Architecture](ARCHITECTURE.md) · [Verification](VERIFICATION_REPORT.md) · [Acceptance](ACCEPTANCE_SPEC.md) · [Limitations](LIMITATIONS.md)

> **Experimental research prototype (v0.1.0).** TaintLoom analyzes both explicit JSON IR graphs (`analyze-ir`) and bounded offline Go modules (`analyze`) within a declared v1 subset. `COMPLETE` applies strictly to the declared snapshot, supported Go subset, and operator policy model — **never** a vulnerability-free claim.

## Why this exists

A static-analysis finding should explain how a value can flow from source to sink. An empty result should never hide unsupported constructs like `reflect`, `unsafe`, `cgo`, channels, goroutines, or unmodelled calls. An incremental cache should agree exactly with a clean cold analysis after edits, deletions, and crashes.

| Capability | What it establishes |
|---|---|
| Finite IR graph kernel (`internal/flow`) | Possible category-labelled source-to-sink flows, category-specific sanitizers, cycles, deterministic witnesses, bounded work/output |
| Hardened Go frontend (`internal/frontend`) | Immutable read-only module snapshot, symlink/`replace`/`go.work` escape rejection, Linux `unshare -r -n` / read-only `bwrap --unshare-net` isolation, typed SSA + RTA, incremental declaration-stub fast loader, explicit unsupported diagnostics |
| Exact symbol policy (`internal/policy`) | Fully qualified canonical symbol matching (`pkg.Func`, `(*pkg.Type).Method`), zero basename guessing, signature mismatch -> `INCOMPLETE` without sanitization |
| Interprocedural summaries (`internal/summary`) | Tarjan SCC fixed-point summaries without cross-return confusion, depth-2 + wildcard allocation-site heap abstraction, generics, package-init globals, closures/defers, field-sensitive structs, slices/maps, bounded RTA interfaces |
| Incremental cache (`internal/incremental`) | Content-addressed SHA-256 objects & verified manifests, single-writer `flock`, batched `syncfs`/atomic publish, Phase 1 early-cutoff + Phase 2 union old+new reverse-dependency invalidation, corrupt object/manifest quarantine and cold fallback |
| Reports & CLI (`internal/report`, `cmd/taintloom`) | Versioned JSON, OASIS SARIF v2.1.0 (validated offline against pinned OASIS schema), context-escaped static HTML (strict CSP, zero external assets), deterministic 16 MiB byte cap, `explain`, `cache inspect/clear` |

## Quick start

Linux x86-64 (or WSL2 on a Linux filesystem), **Go 1.27.4** (pinned in `.go-version`), Python 3.11+, Make, and Git. No API keys, model downloads, databases, or network services are required during analysis.

```sh
# 1. One-time trusted offline dependency preparation (checksum-verified via go.sum)
GOPROXY=https://proxy.golang.org,direct GOSUMDB=sum.golang.org go mod download

# 2. Build and run the 30-second IR kernel demo (offline)
make bootstrap build demo

# 3. Run the 2-minute real Go source demo (offline)
make demo-source
```

Open `.work/demo-source.html` and `.work/demo-source-incomplete.html` locally in any browser (no network or external scripts required). Inspect a finding witness directly from the CLI:

```sh
.work/bin/taintloom analyze \
  --root examples/agent_tool \
  --policy examples/agent_tool_policy.json \
  --cache-dir .work/demo-cache \
  --format json --output .work/demo-source.json
```

Exit codes:
- `0` — `COMPLETE` with zero modelled findings (**not proof that source code is safe**)
- `1` — `COMPLETE` with one or more modelled findings
- `2` — invalid arguments, policy, graph, or rejected/failed load (JSON error object on stderr)
- `3` — `INCOMPLETE` (unsupported construct, budget, cancellation, or output cap), even when findings are empty

## Architecture

```mermaid
flowchart LR
    Src["Untrusted Go module"] --> Snap["Immutable bounded snapshot + escape checks"]
    Snap --> Load["Offline loader in Linux netns"]
    Load --> SSA["Typed SSA + RTA + unsupported diagnostics"]
    SSA --> Inc["Union old+new invalidation & SHA256 cache"]
    Pol["Operator exact-symbol policy"] --> Sum["Tarjan SCC summaries & depth-2 heap"]
    Inc <--> Sum
    Sum --> Rep["Bounded JSON / SARIF 2.1.0 / escaped HTML"]
```

See [ARCHITECTURE.md](ARCHITECTURE.md) and [API_SPEC.md](API_SPEC.md) for exact contracts.

## Verification

```sh
make toolchain-check
make verify-kernel
make acceptance-full
make fuzz mutation security-local demo demo-source
make clean-verify
make security-online    # requires pinned govulncheck + vuln DB access
make benchmark          # runs B02 (100k-node IR) and B03 (paired cold/warm edits)
```

Summary of measured Go 1.27.4 linux/amd64 results (full raw scope and residual gaps in [VERIFICATION_REPORT.md](VERIFICATION_REPORT.md) and [CLAIMS_EVIDENCE.md](CLAIMS_EVIDENCE.md)):
- **Kernel & oracle**: 5,096 graph cases against independent Floyd-Warshall oracle + 1,000 input permutations + 10s fuzz smoke (0 crashes) — PASS.
- **Go source eval corpus (B04) & semantics**: 21 original paired positive/negative/unsupported Go source cases — 8/8 TP, 7/7 TN, 0 FP, 0 FN, 6/6 unsupported constructs (`reflect`, `unsafe`, `cgo`, `assembly`, `channel`, `goroutine`) flagged `INCOMPLETE` (exit 3) with independent witness/location verification, plus adversarial Go language construct regressions (`for range` map/string + map keys, `min`/`max`, multi-closure `Phi`, embedded pointer structs / `ssa:wrapnilchk`, `SliceToArrayPointer`, interproc struct-in-map/slice `copy`, nested getters, generics, init globals, defer closures, dual sanitizers, `recover` fail-closed) — PASS (scoped strictly to declared synthetic fixtures).
- **Incremental correctness (AC-013/014/015)**: 1,000 seeded random edit traces, real Go edits (add/delete/rename/sanitizer/call-edge-delete/sibling-caller/closure/line-shift/unused-import/`//line`/tight-`maxWork` fallback), policy/build-tag/globals-init env invalidation, 9 durable publication crashpoints (batched `syncfs(2)`/fallback) + real subprocess `SIGKILL` & concurrent dual-process cache locking, `index.json`/object/manifest tamper quarantine, and 7-day TTL/LRU eviction — PASS.
- **Security ingestion & report checks (AC-016/018/027)**: `GOPACKAGESDRIVER`, `GOFLAGS=-toolexec`, `//go:generate`, `init()`, `cgo` (incl. backtick ``import `C` ``), root & nested `replace`/`go.work`/symlink escapes, `v1/LOCK` `O_NOFOLLOW` + `MARKER`/`Clear`/`Inspect` symlink rejection, ancestor-symlink `--output`/`--cache-dir` rejection, strict `CanonicalSymbol` & `[null]` array rejection, localhost HTTP network egress blocked inside read-only `bwrap --unshare-net` (`--ro-bind` `GOMODCACHE`) / `unshare -r -n` (0 forbidden events), and offline validation against pinned OASIS SARIF v2.1.0 JSON Schema (`spec/sarif-schema-2.1.0.json`) — PASS.
- **Targeted mutation campaign (AC-024)**: 13/13 enumerated critical mutants (`M01`–`M05` kernel + `M06`–`M13` incremental/early-cutoff/fastload/policy/URI/cache-symlink security) caught with baseline PASS -> expected failure -> exact restore PASS — PASS.
- **Vulnerability scan**: `govulncheck@v1.10.0` (DB 2026-12-04) on Go 1.27.4 + `golang.org/x/tools v0.53.0` — 0 vulnerabilities — PASS.
- **Controlled benchmarks (WSL2 Linux ext4, `GOMAXPROCS=2`, binary `90b0e57c...`)**: B02 (50 runs, 100k nodes / 200k edges / 1 origin) achieved p95 **0.68s** (`0.6762s`, target `<=10s`) and peak RSS **188 MiB** (`188.39 MiB`, target `<=1 GB`) — **PASS**. B03 (50 paired runs, 200 leaves, 10% leaf edits alternating 25 body-constant early-cutoff + 25 semantic flow-removing edits) achieved **50/50 exact warm == cold semantic equality**, **90.1%–90.6% summary reuse (`192–193/213`)**, and combined median warm/cold ratio **0.3525** (`<=0.50` **PASS**; bootstrap 95% CI **`[0.3337, 0.3750]`**, `body_constant_edit` `0.3020`, `semantic_flow_change` `0.3658`, host vs 2vCPU/4GB target & ext4 vs 9p disclosed).

## Boundaries & residual gaps

- Path-insensitive, context-insensitive possible-flow analysis; witnesses are abstract paths, not confirmed exploits.
- Reflection, `unsafe`, `cgo`, assembly, channels, goroutines, `recover()`, unbounded dynamic calls, unresolvable closure captures, and unmodelled external calls are explicitly marked `INCOMPLETE` (exit 3), never silently treated as safe.
- Local `go test -race` was not executed on the local WSL2 workstation (no local `gcc` installed); race detection runs in GitHub Actions `ubuntu-latest` CI.
- Storage budget monitoring (`scripts/disk_budget.py`) reports `~1.13 GB` (`1,125,539,982` bytes conservative accounting across workspace + owned cache + Go 1.27.4 toolchain) << 12 GB growth stop << 15 GB ceiling, but polling is not a kernel-enforced filesystem quota (`HA-004`).
- Adversarial reviews were performed within autonomous agent sessions (disclosed correlated review), not by an independent external auditor.

See [SECURITY.md](SECURITY.md) and [LIMITATIONS.md](LIMITATIONS.md).

## Repository map

```text
cmd/taintloom/     CLI (analyze-ir, analyze, explain, cache inspect/clear)
internal/flow/     Dependency-free finite IR graph kernel & deterministic output cap
internal/policy/   Strict exact-symbol JSON policy parser & signature validator
internal/frontend/ Immutable snapshot, escape checks, Linux netns offline loader, SSA & RTA
internal/summary/  Tarjan SCC interprocedural summaries & depth-2 heap abstraction
internal/incremental/ Content-addressed SHA-256 cache, flock, atomic publish, union invalidation
internal/report/   Bounded JSON, OASIS SARIF v2.1.0, and CSP-escaped accessible HTML
evals/             Independent labelled 21-case Go source corpus and runner (B04)
benchmarks/        Controlled B02/B03 benchmark runner and raw JSONL samples
examples/          Original synthetic IR graph and Go agent-tool fixtures
tests/             Real CLI kernel integration and full v1 acceptance suites
scripts/           Oracle, 13-mutant control, SARIF schema validator, evidence capture, clean-verify, public audit
spec/              Locked v1 acceptance criteria (28 ACs), contract hashes, pinned OASIS SARIF 2.1.0 schema
docs/              ADRs, demo flows, and reproducible evidence records
```

Original code, fixtures, and documentation are [MIT-licensed](LICENSE); third-party Go modules retain their own licenses (see [DEPENDENCIES.md](DEPENDENCIES.md)).
