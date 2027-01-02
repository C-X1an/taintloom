# Evaluation methods

[All docs](docs/README.md) · [Benchmarks](BENCHMARKS.md) · [Run the checks](VERIFICATION.md) · [Claims and evidence](CLAIMS_EVIDENCE.md)

Two questions guide the evaluation. Did the analyzer find the expected paths? Did it say where it could not finish? A test can pass because the analyzer correctly reported `INCOMPLETE`.

## Graph oracle

**B01 · `make property`**

The [independent Python oracle](scripts/oracle.py) computes category-specific reachability with Floyd–Warshall. The [Go solver](internal/flow/solve.go) uses breadth-first search with ordered neighbors. The check compares findings and verifies witness endpoints, edges, shortest length and sanitizer behavior.

- 4,096 graphs enumerate every subset of the 12 directed edges between distinct nodes in one fixed four-node graph.
- 1,000 seeded graphs vary the inputs for a total of **5,096 cases**.
- 1,000 additional permutations test whether input order changes the result.

## Go examples

**B04 · `make acceptance-full`**

The [corpus labels](evals/labels.json) declare expected findings, coverage and exit codes. The [runner](evals/run_eval.py) generates original Go fixtures and checks the CLI output, including witness locations. The [recorded run](VERIFICATION_REPORT.md) covers 21 cases.

| Cases | Expected | Observed |
| --- | --- | --- |
| 8 positive | A flow to the specified sink | 8 true positives, 0 missed |
| 7 negative | No finding under the supplied policy | 7 true negatives, 0 false positives |
| 6 unsupported | An explicit gap in coverage | 6 reported `INCOMPLETE` with exit `3` |

Reflection, `unsafe`, cgo, assembly, channels and goroutines account for the six unsupported cases. They are counted separately from the positive and negative cases. These fixtures do not estimate accuracy on arbitrary Go projects.

## Performance

**B02 and B03 · [Reproduce the benchmarks](BENCHMARKS.md#repeat-the-benchmarks)**

The [graph workload](BENCHMARKS.md#cold-graph-analysis) measures latency and peak memory. The [edit workload](BENCHMARKS.md#incremental-edits) first requires semantic equality between cold and warm reports, then compares elapsed time. The raw samples include every measured run.

## Recovery and resource limits

| Check | What the tests exercise | Evidence |
| --- | --- | --- |
| **B05** · Cache recovery | Deleted dependencies, changes in policy or environment, interrupted writes, competing writers and damaged objects | [Incremental tests](internal/incremental/incremental_test.go) · [CLI tests](tests/test_acceptance_full.py) |
| **B06** · Limits | Oversized input, nesting, work exhaustion, cancellation and report caps | [Graph tests](internal/flow/flow_test.go) · [Report tests](internal/report/report_test.go) · [Source acceptance](tests/test_acceptance_full.py) |

Budget tests require an explicit rejection or an incomplete report, depending on the contract. The [storage inventory](OPERATIONS.md#storage-budget) measures usage without enforcing a hard operating-system quota.

## Confidence in the checks

The [mutation controls](VERIFICATION.md#mutation-controls) exercise 13 specific faults. `make fuzz` runs a bounded ten-second decoder smoke test. The [review record](VERIFICATION_REPORT.md#review-findings-resolved-ac-028) documents correlated automated reviews. None of these establishes exhaustive test coverage or an independent external audit.

See [evidence capture](VERIFICATION.md#capture-evidence) for command provenance and [the locked specification](ACCEPTANCE_SPEC.md) for the expected behavior of each criterion.
