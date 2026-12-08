# Verification guide

Current seed checks are real but scoped to explicit graph IR. Full-source/product completion remains NOT RUN. See VERIFICATION_REPORT.md and spec/acceptance.json.

```sh
make bootstrap
make build fmt-check lint typecheck unit integration
make race
make property
make fuzz
make mutation
make demo
make clean-verify
make toolchain-check
make verify-release
```

The first groups exercise kernel code; the last release gate intentionally fails until the exact current toolchain and full-source/security gates exist. Exit3 from a NOT RUN script is not success; Make may wrap it as exit2. `make benchmark` is a two-node microbenchmark, not100k-node capacity. `make security-local` scans current files/contracts, not a vulnerability database or hostile-source ingestion proof.

Capture meaningful runs with `python3 scripts/run_evidence.py --label NAME --req AC-001 -- make unit`. Status is derived from process exit plus timeout/log bounds; stdout saying PASS cannot change it. Default expected exit0. Expected nonzero is used only for explicitly tested failure semantics, never to hide failed release checks. Logs are bounded1MiB each by default and process groups terminated on timeout/overflow. Capture platform/compiler/Git identity and output hashes. Raw capture is not tamper-proof attestation.

Kernel property oracle enumerates4096 directed non-self-loop edge subsets for one fixed-labelled four-node graph, then1000 seeded varied graphs plus their permutations. This is not exhaustive over all programs or all labels. Independent algorithm uses category-filtered Floyd-Warshall, production uses BFS. Every witness checks real edges, endpoints, shortest length and no traversed category sanitizer.

Five kernel mutations target category sanitizer, unknown coverage, work budget, source seed and sink acceptance. Each must pass baseline, fail expected assertion (compilation failure does not count), restore identical bytes and pass again. Full frontend/cache critical mutations are still required.

Read-only verifier before fixes: inspect requirements/source/evidence without editing; write findings with concrete reproduction and severity. Then integrator fixes and reruns. This seed has self-review and independent algorithmic tests, not an external or separate-agent audit. Full AC-028 remains NOT RUN.

New failures preserve seeds/logs; investigate before narrowing scope. Refusing unsupported behavior is valid only when explicitly represented in coverage. Target program execution is forbidden. Final release requires source-level fixtures, real cache edits/corruption, schema/HTML tests and supported-toolchain clean reproduction.
