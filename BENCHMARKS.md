# Evaluation and benchmark plan

Every result has two axes: the test command status and the product coverage. PASS means the test met its assertions; it does not mean all product requirements passed. Target performance is not observed performance. Design capacity, tested capacity and real production usage remain separate.

| ID | Claim | Workload | Protocol | Summary/interpretation | Raw output |
| --- | --- | --- | --- | --- | --- |
| B01 | Kernel fixed-point correctness | all 4096 directed non-self edge subsets on one fixed-labelled four-node graph plus1000 seeded varied graphs | independent Python DFS/simple-path oracle; all edge/category paths | exact finding equality; validate each witness; no latency claim | verification/raw; oracle JSON |
| B02 | Cold scale target | 100k nodes/200k edges/one source; 5 published seeds | 2vCPU4GB Linux; warm binary once, then10 measured runs/seed; separate process; perf_counter + OS RSS | p50/p95/p99 descriptive, peak RSS, all failures; 50 samples insufficient for robust extreme-tail SLA | benchmarks/raw/cold.jsonl |
| B03 | Incremental speed/correctness | Go fixture corpus;10% leaf edits; add/delete/rename/model edits | 5 seeds x10 paired cold/warm, randomized order; same binary/environment; discard no slow runs | exact normalized equality then median ratio; report distribution/CI bootstrap | benchmarks/raw/incremental.jsonl |
| B04 | Precision on declared corpus | original paired positive/negative source fixtures, per rule | labels reviewed independently from implementation; category-stratified | TP/FP/FN/TN; denominator and unsupported count; not real-world accuracy | evals/labels.json + raw results |
| B05 | Recovery and invalidation | crash publication stages; corrupt object/index; stale policy | bounded isolated subprocesses; deterministic crashpoints; real filesystem | recover/recompute or explicit failure; no stale success | verification/raw/recovery |
| B06 | Resource denial | max+1 byte/node/edge/depth; long witness; concurrent cache | OS-observed peak process tree usage; deadline/cancel | bounded rejection and honest incomplete; no global host safety claim | verification/raw/security |

## Independent reference and tests-that-can-fail

Kernel oracle enumerates reachable simple paths independently, not by calling production transfer code. Validate finding tuples and witness endpoints/edges/category sanitizers. Permute graph input order and compare output bytes. Cycles, multiple origins, mixed sanitizer categories and unknown nodes need explicit tests.

Targeted mutations: remove sanitizer category check, suppress unknown incompleteness, bypass work-budget handling, remove source seed, and invert sink category filter. In an isolated copy: baseline test PASS; mutate one line; same targeted test FAIL for expected assertion (compilation failure does not count); restore exact bytes; same test PASS. Capture all commands/hashes. Full frontend/cache mutations later cover missing old-dependency invalidation and ignored model digest. No mutation score claim beyond enumerated mutants.

Fuzzing: strict graph decoder and solver under fixed limits; seed corpus valid/malformed; 10-second smoke per PR, 60-second scheduled/manual campaign. A crash or panic fails; a clean bounded campaign is not proof of total robustness. Property tests record seeds.

Source-level corpus must be genuine Go files loaded by the real frontend. A handcrafted IR demo cannot pass source integration. Include positive and negative variants for direct/cross-function flows, recursion, fields/aliases, interfaces, same-name functions, supported sanitizer wrapper, unsupported reflection/cgo and deleted calls. Maintain labels outside implementation.

Independent verifier initially read-only: receive locked specs/source/claims/commands, identify ways tests could pass while code is wrong, write dated findings before edits. Separate author/test/verifier roles where the runtime allows. Same-model reviewers are correlated; disclose this, do not call it independent external audit. Integrator fixes validated issues then reruns affected and full gates. At seed generation only self-review is possible; full independent gate NOT RUN.

## Machine evidence

`scripts/run_evidence.py` wraps argv without a shell. Captures UUID run ID, UTC timestamps, monotonic duration, cwd, git commit/dirty state, command, runtime/platform fingerprint, allowlisted environment keys, exit code, bounded stdout/stderr files and SHA256, category, requirement IDs, expected exits and derived status. Logs reside `.work/evidence/`; vetted synthetic summaries may be exported. Secrets must never be supplied via argv/environment capture. Capture is provenance, not tamper-proof attestation.

Benchmarks publish all seeds, raw samples, host description, toolchain/binary/source hashes, warmup/repetition policy and errors. Use a simple standalone Python standard-library HTML/table renderer; optional plots must derive from raw data. Never choose the fastest run as representative. Noise: fixed concurrency1, no background installs, report CPU scaling/VM status, repeated baseline. If variance remains high, report inconclusive rather than changing the workload secretly.

Clean environment: new isolated public-only copy; empty owned caches or explicitly separate cold/warm caches; exact pinned toolchain; bootstrap/fmt/build/vet/unit/contract/integration/acceptance/security/fuzz/demo. The current sandbox's old Go compiler only establishes seed compatibility, not target-release verification.
